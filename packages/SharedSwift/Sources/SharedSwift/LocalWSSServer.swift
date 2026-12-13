#if os(macOS)
import Combine
import Dispatch
import Foundation
import Network
import Security

@MainActor
public final class LocalWSSServer: ObservableObject {
    public enum State: Equatable {
        case stopped, starting, listening(LocalWSSEndpoint), failed(Failure)
    }

    public enum Failure: Error, Equatable {
        case noLocalAddress, identity, listener
    }

    @Published public private(set) var state: State = .stopped
    @Published public private(set) var peerConnected = false

    @Published public private(set) var pairingOffer: PairingOffer?
    @Published public private(set) var pairingState: PairingState = .inactive

    public enum PairingState: Equatable {
        case inactive, issuing, offering, accepted, expired, unavailable
    }

    public private(set) var pairingDeadline: ContinuousClock.Instant?
    private var offerExpiry: Task<Void, Never>?
    private var authority: PairingOffers?
    private var attemptTimes: [ContinuousClock.Instant] = []
    private var listener: NWListener?
    private var peer: NWConnection?
    private var peerDeadline: Task<Void, Never>?

    public init() {}

    /// Bind to the selected Wi-Fi interface's IPv4 address and accept only peers on its subnet.
    public func start(interfaceName: String?) {
        guard listener == nil else { return }
        guard let interfaceName, let subnet = LocalIPv4Subnet.active(interfaceName: interfaceName) else {
            state = .failed(.noLocalAddress)
            return
        }
        do {
            try start(on: subnet, identity: WSSIdentity(address: subnet.address))
        } catch is WSSIdentity.Failure {
            state = .failed(.identity)
        } catch {
            state = .failed(.listener)
        }
    }

    func start(on subnet: LocalIPv4Subnet, identity: WSSIdentity) throws {
        guard listener == nil else { return }
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, identity.tlsIdentity)
        let parameters = WSSParameters.parameters(tls: tls)
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(subnet.address), port: .any)
        let listener = try NWListener(using: parameters)
        let fingerprint = WSSParameters.fingerprint(of: identity.certificate)
        self.listener = listener
        state = .starting
        listener.stateUpdateHandler = { [weak self, weak listener] state in
            MainActor.assumeIsolated {
                guard let self, let listener, self.listener === listener else { return }
                switch state {
                case .ready:
                    guard let port = listener.port,
                          let endpoint = try? LocalWSSEndpoint(host: subnet.address.debugDescription,
                            port: port.rawValue, certificateSHA256: fingerprint) else {
                        self.stop(with: .failed(.listener))
                        return
                    }
                    self.state = .listening(endpoint)
                case .failed, .waiting:
                    self.stop(with: .failed(.listener))
                case .cancelled:
                    self.stop(with: .stopped)
                default:
                    break
                }
            }
        }
        listener.newConnectionHandler = { [weak self, weak listener] connection in
            MainActor.assumeIsolated {
                guard let self, let listener, self.listener === listener,
                      subnet.contains(connection.endpoint), self.peer == nil else {
                    connection.cancel()
                    return
                }
                self.accept(connection)
            }
        }
        listener.start(queue: .main)
    }

    public func stop() {
        stop(with: .stopped)
    }

    public func issuePairingOffer() async {
        await issuePairingOffer(using: PairingOffers())
    }

    func issuePairingOffer(using issuer: PairingOffers) async {
        guard case .listening(let endpoint) = state else { return }
        cancelPairing()
        let deadline = ContinuousClock.now + .seconds(PairingOffers.lifetimeSeconds)
        authority = issuer
        pairingState = .issuing
        do {
            let offer = try await issuer.issue(host: endpoint.host, port: endpoint.port,
                                               certificateSHA256: endpoint.certificateSHA256)
            guard authority === issuer else { return }
            pairingDeadline = deadline
            pairingOffer = offer
            pairingState = .offering
            offerExpiry = Task { [weak self, weak issuer] in
                do { try await ContinuousClock().sleep(until: deadline) }
                catch { return }
                guard let self, let issuer, self.authority === issuer, !Task.isCancelled else { return }
                self.markOfferExpired()
            }
        } catch {
            guard authority === issuer else { return }
            cancelPairing()
            pairingState = .unavailable
        }
    }

    public func cancelPairing() {
        offerExpiry?.cancel()
        offerExpiry = nil
        authority = nil
        pairingDeadline = nil
        pairingOffer = nil
        pairingState = .inactive
    }

    private func markOfferExpired() {
        pairingDeadline = nil
        pairingOffer = nil
        pairingState = .expired
    }

    private func stop(with state: State) {
        cancelPairing()
        attemptTimes.removeAll()

        let previous = listener
        listener = nil
        previous?.cancel()
        finishPeer(sendClose: peerConnected)
        self.state = state
    }

    private func accept(_ connection: NWConnection) {
        peer = connection
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            MainActor.assumeIsolated {
                guard let self, let connection, self.peer === connection else { return }
                switch state {
                case .ready:
                    self.peerConnected = true
                    self.receive(on: connection)
                case .failed, .waiting, .cancelled:
                    self.finishPeer()
                default:
                    break
                }
            }
        }
        peerDeadline = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(10)) }
            catch { return }
            guard !Task.isCancelled else { return }
            self?.finishPeer()
        }
        connection.start(queue: .main)
    }

    private func receive(on connection: NWConnection) {
        connection.receiveMessage { [weak self, weak connection] data, context, complete, error in
            MainActor.assumeIsolated {
                guard let self, let connection, self.peer === connection else { return }
                switch WSSParameters.incomingFrame(context, complete: complete, error: error) {
                case .control:
                    self.receive(on: connection)
                case .closed:
                    self.finishPeer(sendClose: true)
                case .binary:
                    self.handlePairing(data, on: connection)
                case .failed, .unsupported:
                    self.finishPeer()
                }
            }
        }
    }

    private func handlePairing(_ data: Data?, on connection: NWConnection) {
        // One request per WSS connection, at most five frames reaching the pairing handler in any ten seconds.
        let now = ContinuousClock.now
        attemptTimes.removeAll { $0.duration(to: now) >= .seconds(10) }
        guard attemptTimes.count < PairingOffers.maximumAttempts else {
            finishPeer()
            return
        }
        attemptTimes.append(now)
        guard let data, let request = PairingRequest.decode(data) else {
            finishPeer()
            return
        }

        let issuer = authority
        Task { [weak self, weak connection] in
            let redemption = await issuer?.authenticate(offerID: request.offerID, secret: request.secret)
            guard let self else { return }
            var result: PairingResult = .rejected
            if let issuer, self.authority === issuer {
                switch redemption {
                case .accepted:
                    self.cancelPairing()
                    self.pairingState = .accepted
                    result = .accepted
                case .expired:
                    self.markOfferExpired()
                    result = .expired
                case .exhausted:
                    self.cancelPairing()
                default: break
                }
            }
            guard let connection, self.peer === connection else { return }
            guard let reply = try? JSONEncoder().encode(PairingReply(result: result)) else {
                self.finishPeer()
                return
            }
            WSSParameters.sendPairingMessage(reply, on: connection) { [weak self, weak connection] error in
                MainActor.assumeIsolated {
                    guard let self, let connection, self.peer === connection else { return }
                    self.finishPeer(sendClose: error == nil)
                }
            }
        }
    }

    private func finishPeer(sendClose: Bool = false) {
        peerDeadline?.cancel()
        peerDeadline = nil
        let previous = peer
        peer = nil
        peerConnected = false
        if let previous {
            if sendClose { WSSParameters.close(previous) }
            else { previous.cancel() }
        }
    }
}
#endif
