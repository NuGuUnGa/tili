import Combine
import Dispatch
import Foundation
import Network
import Security

/// Establishes a certificate-verified WebSocket. Application messages belong to the pairing layer.
@MainActor
public final class PinnedWSSClient: ObservableObject {
    public enum State: Equatable {
        case idle, connecting, verified, closed
        case failed(Failure)
    }

    public enum Failure: Error, Equatable {
        case invalidEndpoint, serverIdentity, tls, network, timedOut, unexpectedMessage
    }

    @Published public private(set) var state: State = .idle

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

    public func connect(to endpoint: LocalWSSEndpoint) {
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
                    self.receive(on: connection)
                case .failed(let error), .waiting(let error):
                    self.finish(.failed(self.failure(for: error, trustCheck: trustCheck)))
                case .cancelled:
                    self.finish(.closed)
                default:
                    break
                }
            }
        }
        deadline = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(10)) }
            catch { return }
            guard !Task.isCancelled else { return }
            self?.finish(.failed(.timedOut))
        }
        connection.start(queue: .main)
    }

    public func disconnect() {
        finish(.closed, sendClose: state == .verified)
    }

    private func receive(on connection: NWConnection) {
        connection.receiveMessage { [weak self, weak connection] _, context, complete, error in
            MainActor.assumeIsolated {
                guard let self, let connection, self.connection === connection else { return }
                switch WSSParameters.incomingFrame(context, complete: complete, error: error) {
                case .control:
                    self.receive(on: connection)
                case .closed:
                    self.finish(.closed, sendClose: true)
                case .failed:
                    self.finish(.failed(.network))
                case .unsupported:
                    self.finish(.failed(.unexpectedMessage))
                }
            }
        }
    }

    private func finish(_ state: State, sendClose: Bool = false) {
        deadline?.cancel()
        deadline = nil
        let previous = connection
        connection = nil
        if let previous {
            if sendClose { WSSParameters.close(previous) }
            else { previous.cancel() }
        }
        self.state = state
    }

    private func failure(for error: NWError, trustCheck: TrustCheck) -> Failure {
        if trustCheck.accepted == false { return .serverIdentity }
        if case .tls = error { return .tls }
        return .network
    }

    @MainActor private final class TrustCheck {
        var accepted: Bool?
    }
}
