import Foundation
import Network
import Testing
@testable import SharedSwift

struct WSSEndpointTests {
    @Test func rejectsInvalidOrNonLocalTargets() throws {
        let pin = String(repeating: "a", count: 64)
        for host in ["127.0.0.1", "0.0.0.0", "example.org", "8.8.8.8", "::1", "224.0.0.1", "192.168.2.256"] {
            #expect(throws: PairingOfferError.invalidEndpoint) {
                try LocalWSSEndpoint(host: host, port: 443, certificateSHA256: pin)
            }
        }
        #expect(throws: PairingOfferError.invalidEndpoint) {
            try LocalWSSEndpoint(host: "192.168.0.10", port: 0, certificateSHA256: pin)
        }
        #expect(throws: PairingOfferError.invalidFingerprint) {
            try LocalWSSEndpoint(host: "192.168.0.10", port: 443, certificateSHA256: "invalid")
        }
        #expect(try LocalWSSEndpoint(host: "192.168.0.10", port: 443, certificateSHA256: pin).host == "192.168.0.10")
    }
}

#if os(macOS)
import Security

@Suite(.serialized)
@MainActor
struct WSSIntegrationTests {
    @Test func matchingQROfferOpensWSSAndClosesWithServer() async throws {
        let (server, endpoint) = try await startServer()
        defer { server.stop() }
        let client = PinnedWSSClient()
        defer { client.disconnect() }

        // Exercise the existing QR encoder/decoder and random one-time offer issuer.
        let offer = try await PairingOffers().issue(host: endpoint.host, port: endpoint.port,
                                                   certificateSHA256: endpoint.certificateSHA256)
        client.connect(offer: try PairingOffer.decodeQR(try offer.encodeQR()))
        try await eventually { client.state != .connecting }
        #expect(client.state == .verified)
        try await eventually { server.peerConnected }

        server.stop()
        try await eventually { client.state != .verified }
        #expect(client.state == .closed)
    }

    @Test func disconnectClosesPeerAndAllowsAnotherVerifiedConnection() async throws {
        let (server, endpoint) = try await startServer()
        defer { server.stop() }
        let client = PinnedWSSClient()
        defer { client.disconnect() }

        client.connect(to: endpoint)
        try await eventually { client.state == .verified && server.peerConnected }
        client.disconnect()
        #expect(client.state == .closed)
        try await eventually { !server.peerConnected }

        client.connect(to: endpoint)
        try await eventually { client.state == .verified && server.peerConnected }
    }

    @Test func wrongPinAndReissuedIdentityNeverReachWebSocketUpgrade() async throws {
        let subnet = try testSubnet()
        let first = try WSSIdentity(address: subnet.address)
        let actual = try WSSIdentity(address: subnet.address)
        let otherPin = WSSParameters.fingerprint(of: first.certificate)
        let actualPin = WSSParameters.fingerprint(of: actual.certificate)
        #expect(otherPin != actualPin)
        try await assertIdentityRejected(identity: actual, subnet: subnet, pins: [
            String(repeating: "0", count: 64), otherPin,
        ])
    }

    @Test func matchingPinDoesNotAcceptWrongIPOrExpiredCertificate() async throws {
        let subnet = try testSubnet()
        let otherIP = try #require(IPv4Address(subnet.address.debugDescription == "10.0.0.1" ? "10.0.0.2" : "10.0.0.1"))
        let wrongIP = try WSSIdentity(address: otherIP)
        let expired = try WSSIdentity(address: subnet.address, validFrom: .now - 7200, validUntil: .now - 3600)
        for identity in [wrongIP, expired] {
            try await assertIdentityRejected(identity: identity, subnet: subnet,
                pins: [WSSParameters.fingerprint(of: identity.certificate)])
        }
    }

    @Test func plaintextListenerDoesNotBecomeVerifiedWSS() async throws {
        let subnet = try testSubnet()
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(subnet.address), port: .any)
        let listener = try NWListener(using: parameters)
        defer { listener.cancel() }
        let probe = Probe()
        listener.newConnectionHandler = { connection in
            connection.stateUpdateHandler = { [weak connection] state in
                guard case .ready = state, let connection else { return }
                connection.receive(minimumIncompleteLength: 5, maximumLength: 16_384) { bytes, _, _, _ in
                    MainActor.assumeIsolated { probe.initialBytes = bytes }
                    let reply = Data("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".utf8)
                    connection.send(content: reply, completion: .contentProcessed { _ in connection.cancel() })
                }
            }
            MainActor.assumeIsolated { probe.transport = connection }
            connection.start(queue: .main)
        }
        listener.start(queue: .main)
        try await eventually { (listener.port?.rawValue ?? 0) > 0 }
        let client = PinnedWSSClient()
        defer { client.disconnect() }
        let offer = try await PairingOffers().issue(host: subnet.address.debugDescription,
            port: try #require(listener.port).rawValue, certificateSHA256: String(repeating: "a", count: 64))
        client.connect(offer: offer)
        try await eventually { client.state != .connecting }
        #expect(client.state == .failed(.tls))
        let bytes = try #require(probe.initialBytes)
        #expect(bytes.first == 0x16) // TLS Handshake record, before any HTTP Upgrade.
        let secretWasSent = bytes.range(of: offer.secret) != nil
            || bytes.range(of: Data(offer.secret.base64EncodedString().utf8)) != nil
        #expect(!secretWasSent)
    }

    @Test func stoppedListenerReturnsNetworkFailure() async throws {
        let (server, endpoint) = try await startServer()
        server.stop()
        let client = PinnedWSSClient()
        defer { client.disconnect() }
        client.connect(to: endpoint)
        try await eventually { client.state != .connecting }
        #expect(client.state == .failed(.network))
    }

    private func assertIdentityRejected(identity: WSSIdentity, subnet: LocalIPv4Subnet,
                                        pins: [String]) async throws {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, identity.tlsIdentity)
        let parameters = WSSParameters.parameters(tls: tls)
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(subnet.address), port: .any)
        let webSocket = try #require(parameters.defaultProtocolStack.applicationProtocols.first as? NWProtocolWebSocket.Options)
        let probe = Probe()
        webSocket.setClientRequestHandler(.main) { _, _ in
            MainActor.assumeIsolated { probe.upgrades += 1 }
            return .init(status: .accept, subprotocol: nil, additionalHeaders: [])
        }
        let listener = try NWListener(using: parameters)
        listener.newConnectionHandler = { connection in
            MainActor.assumeIsolated { probe.transport = connection }
            connection.start(queue: .main)
        }
        defer {
            listener.cancel()
            probe.transport?.cancel()
        }
        listener.start(queue: .main)
        try await eventually { (listener.port?.rawValue ?? 0) > 0 }
        let port = try #require(listener.port).rawValue
        for pin in pins {
            let offer = try await PairingOffers().issue(host: subnet.address.debugDescription, port: port,
                                                       certificateSHA256: pin)
            let client = PinnedWSSClient()
            client.connect(offer: offer)
            try await eventually { client.state != .connecting }
            #expect(client.state == .failed(.serverIdentity))
            // The server cannot receive WebSocket payloads (including secrets) without a successful upgrade.
            #expect(probe.upgrades == 0)
            client.disconnect()
        }
    }

    private func testSubnet() throws -> LocalIPv4Subnet {
        try #require(LocalIPv4Subnet.active(interfaceName: nil), "A private IPv4 interface is required for local WSS tests.")
    }

    private func startServer() async throws -> (LocalWSSServer, LocalWSSEndpoint) {
        let subnet = try testSubnet()
        let server = LocalWSSServer()
        try server.start(on: subnet, identity: WSSIdentity(address: subnet.address))
        try await eventually { server.state != .starting }
        guard case .listening(let endpoint) = server.state else {
            throw TestFailure.listener
        }
        return (server, endpoint)
    }

    private func eventually(_ condition: () -> Bool) async throws {
        let clock = ContinuousClock()
        let end = clock.now + .seconds(12)
        while !condition() {
            guard clock.now < end else { throw TestFailure.deadline }
            try await Task.sleep(for: .milliseconds(20))
        }
    }

    private enum TestFailure: Error { case deadline, listener }

    @MainActor private final class Probe {
        var upgrades = 0
        var initialBytes: Data?
        var transport: NWConnection?
    }
}
#endif
