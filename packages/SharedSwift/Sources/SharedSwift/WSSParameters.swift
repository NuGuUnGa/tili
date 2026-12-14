import CryptoKit
import Foundation
import Network
import Security

enum WSSParameters {
    static let messageLimit = 1024
    static func fingerprint(of certificate: SecCertificate) -> String {
        SHA256.hash(data: SecCertificateCopyData(certificate) as Data)
            .map { String(format: "%02x", $0) }.joined()
    }

    static func parameters(tls: NWProtocolTLS.Options) -> NWParameters {
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_tls_resumption_enabled(options, false)

        let webSocket = NWProtocolWebSocket.Options()
        webSocket.autoReplyPing = true
        // Bound incoming frames before decoding the pairing envelope.
        webSocket.maximumMessageSize = messageLimit
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        parameters.preferNoProxies = true
        parameters.defaultProtocolStack.applicationProtocols.insert(webSocket, at: 0)
        return parameters
    }

    static func verify(_ trust: SecTrust, endpoint: LocalWSSEndpoint) -> Bool {
        guard let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first,
              fingerprint(of: leaf) == endpoint.certificateSHA256 else { return false }

        // The out-of-band QR pin establishes the only trusted anchor. Apple's SSL policy still
        // evaluates the leaf for the requested IP, TLS server use and validity.
        return SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, endpoint.host as CFString)) == errSecSuccess
            && SecTrustSetAnchorCertificates(trust, [leaf] as CFArray) == errSecSuccess
            && SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess
            && SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess
            && SecTrustEvaluateWithError(trust, nil)
    }
}

extension WSSParameters {
    enum Frame {
        case control, closed, binary, unsupported, failed
    }

    static func incomingFrame(_ context: NWConnection.ContentContext?, complete: Bool, error: NWError?) -> Frame {
        if let metadata = context?.protocolMetadata(definition: NWProtocolWebSocket.definition)
            as? NWProtocolWebSocket.Metadata {
            switch metadata.opcode {
            case .close: return .closed
            case .ping, .pong: return .control
            case .binary: return complete && error == nil ? .binary : .failed
            default: return .unsupported
            }
        }
        if error != nil { return .failed }
        return complete ? .closed : .unsupported
    }

    static func sendPairingMessage(_ data: Data, on connection: NWConnection,
                                   completion: @escaping @Sendable (NWError?) -> Void) {
        let frame = NWProtocolWebSocket.Metadata(opcode: .binary)
        let context = NWConnection.ContentContext(identifier: "pairing", metadata: [frame])
        connection.send(content: data, contentContext: context, isComplete: true,
                        completion: .contentProcessed(completion))
    }

    static func close(_ connection: NWConnection) {
        let frame = NWProtocolWebSocket.Metadata(opcode: .close)
        frame.closeCode = .protocolCode(.normalClosure)
        let context = NWConnection.ContentContext(identifier: "close", metadata: [frame])
        connection.send(content: nil, contentContext: context, isComplete: true,
                        completion: .contentProcessed { _ in connection.cancel() })
    }
}
