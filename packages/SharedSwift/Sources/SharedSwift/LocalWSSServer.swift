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

    private func stop(with state: State) {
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
                    self.peerDeadline?.cancel()
                    self.peerDeadline = nil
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
        connection.receiveMessage { [weak self, weak connection] _, context, complete, error in
            MainActor.assumeIsolated {
                guard let self, let connection, self.peer === connection else { return }
                switch WSSParameters.incomingFrame(context, complete: complete, error: error) {
                case .control:
                    self.receive(on: connection)
                case .closed:
                    self.finishPeer(sendClose: true)
                case .failed, .unsupported:
                    self.finishPeer()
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
