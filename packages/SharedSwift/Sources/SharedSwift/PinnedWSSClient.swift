import Combine
import Dispatch
import Foundation
import Network
import Security

@MainActor
public final class PinnedWSSClient: ObservableObject {
    public enum State: Equatable {
        case idle, connecting, reconnecting, verified, authenticating, paired, rejected, expired, closed
        case revoking, revoked, removedUnconfirmed, removedConfirmed
        case failed(Failure)
    }

    public enum Failure: Error, Equatable {
        case invalidEndpoint, serverIdentity, tls, network, localNetworkDenied, timedOut, unexpectedMessage
        case storage, revocationCleanup
    }

    private enum Exchange {
        case transportOnly
        case pair(PairingOffer)
        case resume(SavedSession)
        case pairResult(LocalWSSEndpoint)
        case authResult, snapshot, authenticated, revokeResult
    }

    @Published public private(set) var state: State = .idle
    @Published public private(set) var hasRegistration = false

    private let storage: any SessionStorage
    private var exchange: Exchange = .transportOnly
    private var connection: NWConnection?
    private var deadline: Task<Void, Never>?
    private var retry: Task<Void, Never>?
    private var retries = 0
    private var foreground = false
    private var pathUsable = true
    private var pathMonitor: NWPathMonitor?
    private var lastPath: NWPath?
    private var forgetting = false
    private var localRemovalRequired = false
    private var revocationConfirmed = false

    public convenience init() {
        self.init(storage: SessionKeychain(service: "com.nuguunga.tili.mobile.session"))
    }

    init(storage: any SessionStorage) {
        self.storage = storage
    }

    public func connect(offer: PairingOffer) {
        guard let endpoint = try? LocalWSSEndpoint(offer: offer) else {
            finish(.failed(.invalidEndpoint))
            return
        }
        connect(to: endpoint)
    }

    public func connect(to endpoint: LocalWSSEndpoint) {
        guard connection == nil, !hasRegistration, !forgetting else { return }
        open(endpoint, exchange: .transportOnly, state: .connecting)
    }

    public func pair(offer: PairingOffer) {
        guard connection == nil, !hasRegistration, !forgetting else { return }
        do {
            guard try storage.read() == nil else {
                hasRegistration = true
                return
            }
        } catch {
            finish(.failed(.storage))
            return
        }
        guard let endpoint = try? LocalWSSEndpoint(offer: offer) else {
            finish(.failed(.invalidEndpoint))
            return
        }
        open(endpoint, exchange: .pair(offer), state: .connecting)
    }

    public func restoreSession() {
        retry?.cancel()
        retry = nil
        retries = 0
        reconnect()
    }

    public func setForeground(_ active: Bool) {
        guard foreground != active else { return }
        foreground = active
        if active {
            if pathMonitor == nil { monitorPath() }
            restoreSession()
        } else {
            retry?.cancel()
            retry = nil
            if connection != nil { finish(.closed, sendClose: true) }
        }
    }

    private func monitorPath() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            MainActor.assumeIsolated {
                guard let self else { return }
                let usable = path.status == .satisfied
                let changed = self.lastPath.map { $0 != path } ?? false
                let recovered = !self.pathUsable && usable
                self.lastPath = path
                self.pathUsable = usable
                guard self.foreground, self.hasRegistration, !self.forgetting else { return }
                if !usable && self.connection != nil {
                    self.finish(.failed(.network))
                } else if usable && (changed || recovered) {
                    if self.state == .paired { self.finish(.closed, retryEligible: false) }
                    self.restoreSession()
                }
            }
        }
        pathMonitor = monitor
        monitor.start(queue: .main)
    }

    private func reconnect() {
        guard connection == nil, !forgetting, !localRemovalRequired,
              state != .revoked, state != .rejected, state != .failed(.serverIdentity) else { return }
        do {
            guard let data = try storage.read() else { hasRegistration = false; return }
            hasRegistration = true
            let saved = try JSONDecoder().decode(SavedSession.self, from: data)
            let endpoint = try saved.endpoint()
            guard pathUsable else { state = .failed(.network); return }
            open(endpoint, exchange: .resume(saved), state: .reconnecting)
        } catch {
            hasRegistration = true // Allow explicit removal of an unreadable local registration.
            state = .failed(.storage)
        }
    }

    private func scheduleRetry() {
        guard foreground, pathUsable, hasRegistration, !forgetting, retries < 5 else { return }
        let delay = 1 << retries
        retries += 1
        retry?.cancel()
        retry = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(delay)) } catch { return }
            guard !Task.isCancelled, let self else { return }
            self.retry = nil
            self.reconnect()
        }
    }

    private func open(_ endpoint: LocalWSSEndpoint, exchange: Exchange, state: State) {
        var components = URLComponents()
        components.scheme = "wss"
        components.host = endpoint.host
        components.port = Int(endpoint.port)
        components.path = "/"
        guard let url = components.url else { finish(.failed(.invalidEndpoint)); return }
        retry?.cancel()
        retry = nil
        self.state = state
        self.exchange = exchange
        let trustCheck = TrustCheck()
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
            MainActor.assumeIsolated {
                let trust = sec_trust_copy_ref(trust).takeRetainedValue()
                let accepted = WSSParameters.verify(trust, endpoint: endpoint)
                trustCheck.accepted = accepted
                complete(accepted)
            }
        }, .main)

        let connection = NWConnection(to: .url(url), using: WSSParameters.parameters(tls: tls))
        self.connection = connection
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            MainActor.assumeIsolated {
                guard let self, let connection, self.connection === connection else { return }
                switch state {
                case .ready:
                    guard trustCheck.accepted == true else {
                        self.finish(.failed(.serverIdentity))
                        return
                    }
                    self.transportReady(endpoint, on: connection)
                case .failed(let error), .waiting(let error):
                    let failure = self.failure(for: error, trustCheck: trustCheck, connection: connection)
                    self.finish(.failed(failure))
                case .cancelled:
                    self.finish(.closed)
                default:
                    break
                }
            }
        }
        startDeadline()
        connection.start(queue: .main)
    }

    private func transportReady(_ endpoint: LocalWSSEndpoint, on connection: NWConnection) {
        deadline?.cancel()
        deadline = nil
        switch exchange {
        case .transportOnly:
            state = .verified
        case .pair(let offer):
            state = .authenticating
            exchange = .pairResult(endpoint)
            send(PairingRequest(offer: offer), on: connection)
        case .resume(let saved):
            authenticate(saved.credentials, on: connection)
        default:
            finish(.failed(.unexpectedMessage))
        }
        if self.connection === connection { receive(on: connection) }
    }

    private func authenticate(_ credentials: SessionCredentials, on connection: NWConnection) {
        state = .authenticating
        exchange = .authResult
        send(SessionMessage(.authenticate, credentials: credentials), on: connection)
    }

    private func startDeadline() {
        deadline?.cancel()
        deadline = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(10)) } catch { return }
            guard !Task.isCancelled else { return }
            self?.finish(.failed(.timedOut))
        }
    }

    private func send(_ message: some Encodable, on connection: NWConnection) {
        guard let data = try? JSONEncoder().encode(message) else {
            finish(.failed(.unexpectedMessage))
            return
        }
        startDeadline()
        WSSParameters.sendPairingMessage(data, on: connection) { [weak self, weak connection] error in
            MainActor.assumeIsolated {
                guard let self, let connection, self.connection === connection, error != nil else { return }
                self.finish(.failed(.network))
            }
        }
    }

    public func disconnect() {
        retry?.cancel()
        retry = nil
        finish(.closed, sendClose: connection != nil, retryEligible: false)
    }

    public func forgetRegistration() {
        guard hasRegistration, !forgetting else { return }
        retry?.cancel()
        retry = nil
        forgetting = true
        if state == .paired, let connection {
            state = .revoking
            exchange = .revokeResult
            send(SessionMessage(.revoke), on: connection)
        } else {
            finish(.closed, sendClose: connection != nil)
        }
    }

    private func receive(on connection: NWConnection) {
        connection.receiveMessage { [weak self, weak connection] data, context, complete, error in
            MainActor.assumeIsolated {
                guard let self, let connection, self.connection === connection else { return }
                switch WSSParameters.incomingFrame(context, complete: complete, error: error) {
                case .control:
                    self.receive(on: connection)
                case .closed:
                    self.finish(.closed, sendClose: true)
                case .failed:
                    self.finish(.failed(.network))
                case .binary:
                    guard let data else { self.finish(.failed(.unexpectedMessage)); return }
                    self.handle(data, on: connection)
                    if self.connection === connection { self.receive(on: connection) }
                case .unsupported:
                    self.finish(.failed(.unexpectedMessage))
                }
            }
        }
    }

    private func handle(_ data: Data, on connection: NWConnection) {
        if case .pairResult(let endpoint) = exchange {
            guard let result = PairingReply.decode(data) else { finish(.failed(.unexpectedMessage)); return }
            switch result.result {
            case .accepted:
                guard let credentials = result.credentials else { finish(.failed(.unexpectedMessage)); return }
                do {
                    let saved = SavedSession(credentials: credentials, endpoint: endpoint)
                    try storage.write(JSONEncoder().encode(saved))
                    hasRegistration = true
                    authenticate(credentials, on: connection)
                } catch {
                    // The Agent has only a pending, same-connection registration. Closing abandons it.
                    finish(.failed(.storage), sendClose: true)
                }
            case .rejected: finish(.rejected, sendClose: true)
            case .expired: finish(.expired, sendClose: true)
            case .storageUnavailable: finish(.failed(.storage), sendClose: true)
            }
            return
        }
        guard let message = SessionMessage.decode(data) else { finish(.failed(.unexpectedMessage)); return }
        switch (exchange, message.type, message.result) {
        case (.authResult, .authResult, .accepted):
            exchange = .snapshot
            send(SessionMessage(.snapshot), on: connection)
        case (.authResult, .authResult, .revoked):
            finish(.revoked, sendClose: true)
        case (.authResult, .authResult, .rejected):
            finish(.rejected, sendClose: true)
        case (.authResult, .authResult, .storageUnavailable):
            finish(.failed(.storage), sendClose: true)
        case (.snapshot, .snapshotResult, .accepted):
            deadline?.cancel()
            deadline = nil
            retries = 0
            exchange = .authenticated
            state = .paired
        case (.revokeResult, .revokeResult, .revoked):
            finish(.removedConfirmed, sendClose: true)
        case (.authenticated, .revokeResult, .revoked):
            finish(.revoked, sendClose: true)
        case (.revokeResult, .revokeResult, .storageUnavailable):
            finish(.removedUnconfirmed, sendClose: true)
        default:
            finish(.failed(.unexpectedMessage))
        }
    }

    private func finish(_ outcome: State, sendClose: Bool = false, retryEligible: Bool = true) {
        deadline?.cancel()
        deadline = nil
        exchange = .transportOnly
        let previous = connection
        connection = nil
        if let previous {
            if sendClose { WSSParameters.close(previous) } else { previous.cancel() }
        }
        if forgetting {
            forgetting = false
            revocationConfirmed = revocationConfirmed || outcome == .removedConfirmed
            do {
                try storage.remove()
                hasRegistration = false
                localRemovalRequired = false
                state = revocationConfirmed ? .removedConfirmed : .removedUnconfirmed
                revocationConfirmed = false
            } catch {
                localRemovalRequired = true
                state = revocationConfirmed ? .failed(.revocationCleanup) : .failed(.storage)
            }
            return
        }
        state = outcome
        guard retryEligible else { return }
        switch outcome {
        case .closed, .failed(.network), .failed(.timedOut):
            scheduleRetry()
        default:
            break
        }
    }

    private func failure(for error: NWError, trustCheck: TrustCheck, connection: NWConnection) -> Failure {
        if trustCheck.accepted == false { return .serverIdentity }
        if connection.currentPath?.unsatisfiedReason == .localNetworkDenied { return .localNetworkDenied }
        if case .tls = error { return .tls }
        return .network
    }

    @MainActor private final class TrustCheck {
        var accepted: Bool?
    }
}
