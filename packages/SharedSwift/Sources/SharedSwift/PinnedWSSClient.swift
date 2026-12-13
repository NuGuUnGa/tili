import Combine
import Dispatch
import Foundation
import Network
import Security

/// Establishes a certificate-verified WebSocket. Application messages belong to the pairing layer.
@MainActor
public final class PinnedWSSClient: ObservableObject {
    public enum State: Equatable {
        case idle, connecting, verified, authenticating, paired, rejected, expired, closed
        case failed(Failure)
    }

    public enum Failure: Error, Equatable {
        case invalidEndpoint, serverIdentity, tls, network, localNetworkDenied, timedOut, unexpectedMessage
    }

    @Published public private(set) var state: State = .idle

    private var pendingOffer: PairingOffer?
    private var connection: NWConnection?
    private var deadline: Task<Void, Never>?

    public init() {}

    public func connect(offer: PairingOffer) {
        guard let endpoint = try? LocalWSSEndpoint(offer: offer) else {
            finish(.failed(.invalidEndpoint))
            return
        }
        connect(to: endpoint)
    }

    public func pair(offer: PairingOffer) {
        guard state != .connecting, state != .authenticating, state != .paired else { return }
        guard let endpoint = try? LocalWSSEndpoint(offer: offer) else {
            finish(.failed(.invalidEndpoint))
            return
        }
        open(endpoint, pairingOffer: offer)
    }

    public func connect(to endpoint: LocalWSSEndpoint) {
        open(endpoint, pairingOffer: nil)
    }

    private func open(_ endpoint: LocalWSSEndpoint, pairingOffer: PairingOffer?) {
        var components = URLComponents()
        components.scheme = "wss"
        components.host = endpoint.host
        components.port = Int(endpoint.port)
        components.path = "/"
        guard let url = components.url else {
            finish(.failed(.invalidEndpoint))
            return
        }
        finish(.connecting)
        pendingOffer = pairingOffer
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

        let connection = NWConnection(to: .url(url),
                                      using: WSSParameters.parameters(tls: tls))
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
                    self.deadline?.cancel()
                    self.deadline = nil
                    self.state = .verified
                    if let offer = self.pendingOffer {
                        self.pendingOffer = nil
                        self.sendPairingRequest(for: offer, on: connection)
                    }
                    self.receive(on: connection)
                case .failed(let error), .waiting(let error):
                    self.finish(.failed(self.failure(for: error, trustCheck: trustCheck, connection: connection)))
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

    private func startDeadline() {
        deadline = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(10)) }
            catch { return }
            guard !Task.isCancelled else { return }
            self?.finish(.failed(.timedOut))
        }
    }

    private func sendPairingRequest(for offer: PairingOffer, on connection: NWConnection) {
        guard state == .verified, let data = try? JSONEncoder().encode(PairingRequest(offer: offer)) else {
            finish(.failed(.unexpectedMessage))
            return
        }
        state = .authenticating
        startDeadline()
        WSSParameters.sendPairingMessage(data, on: connection) { [weak self, weak connection] error in
            MainActor.assumeIsolated {
                guard let self, let connection, self.connection === connection, error != nil else { return }
                self.finish(.failed(.network))
            }
        }
    }

    public func disconnect() {
        finish(.closed, sendClose: state == .verified || state == .authenticating)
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
                    guard self.state == .authenticating, let data, let result = PairingReply.decode(data) else {
                        self.finish(.failed(.unexpectedMessage))
                        return
                    }
                    switch result {
                    case .accepted: self.finish(.paired, sendClose: true)
                    case .rejected: self.finish(.rejected, sendClose: true)
                    case .expired: self.finish(.expired, sendClose: true)
                    }
                case .unsupported:
                    self.finish(.failed(.unexpectedMessage))
                }
            }
        }
    }

    private func finish(_ state: State, sendClose: Bool = false) {
        deadline?.cancel()
        deadline = nil
        pendingOffer = nil
        let previous = connection
        connection = nil
        if let previous {
            if sendClose { WSSParameters.close(previous) }
            else { previous.cancel() }
        }
        self.state = state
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
