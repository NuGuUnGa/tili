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
import os
import Vision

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
        client.pair(offer: offer)
        try await eventually { self.ended(client) }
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

    @Test func renderedQRDecodesAndAuthenticatesOnce() async throws {
        let (server, _) = try await startServer()
        defer { server.stop() }
        await server.issuePairingOffer()
        let offer = try #require(server.pairingOffer)
        let image = try #require(try PairingQRCode.image(for: offer))
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try VNImageRequestHandler(cgImage: image).perform([request])
        let scanned = try #require(request.results?.first?.payloadStringValue)
        let decoded = try PairingOffer.decodeQR(Data(scanned.utf8))
        let roundTrip = decoded.offerID == offer.offerID && decoded.secret == offer.secret
        #expect(roundTrip)
        let client = PinnedWSSClient()
        #expect(try await pair(client, decoded, on: server) == .paired)
        #expect(server.pairingOffer == nil)
        #expect(server.pairingState == .accepted)
        client.pair(offer: decoded)
        #expect(client.state == .paired)
        #expect(try await pair(PinnedWSSClient(), decoded, on: server) == .rejected)
    }

    @Test func cancelledReplacedAndStoppedOffersCannotBeUsed() async throws {
        let (server, _) = try await startServer()
        defer { server.stop() }
        await server.issuePairingOffer()
        let original = try #require(server.pairingOffer)
        await server.issuePairingOffer()
        let replacement = try #require(server.pairingOffer)
        server.cancelPairing()
        #expect(try await pair(PinnedWSSClient(), replacement, on: server) == .rejected)
        await server.issuePairingOffer()
        #expect(try await pair(PinnedWSSClient(), original, on: server) == .rejected)
        let last = try #require(server.pairingOffer)
        server.stop()
        #expect(server.pairingOffer == nil)
        #expect(try await pair(PinnedWSSClient(), last, on: server) == .failed(.network))
    }

    @Test func expiredOfferIsReportedOverVerifiedWSS() async throws {
        let (server, _) = try await startServer()
        defer { server.stop() }
        let start = ContinuousClock.now
        let instant = OSAllocatedUnfairLock(initialState: start)
        await server.issuePairingOffer(using: PairingOffers(clock: { instant.withLock { $0 } }))
        let offer = try #require(server.pairingOffer)
        instant.withLock { $0 = start + .seconds(120) }
        #expect(try await pair(PinnedWSSClient(), offer, on: server) == .expired)
        #expect(server.pairingOffer == nil)
        #expect(try await pair(PinnedWSSClient(), offer, on: server) == .expired)
    }

    @Test func wrongSecretsExhaustOfferAndRateLimitSurvivesReissue() async throws {
        let (server, _) = try await startServer()
        defer { server.stop() }
        await server.issuePairingOffer()
        let offer = try #require(server.pairingOffer)
        var incorrectBytes = offer.secret
        incorrectBytes[0] ^= 0xff
        let incorrect = try PairingOffer(offerID: offer.offerID, host: offer.host, port: offer.port,
                                         certificateSHA256: offer.certificateSHA256,
                                         expirySeconds: Int64(offer.expiresAt.timeIntervalSince1970), secret: incorrectBytes)
        for _ in 0..<PairingOffers.maximumAttempts {
            #expect(try await pair(PinnedWSSClient(), incorrect, on: server) == .rejected)
        }
        #expect(server.pairingOffer == nil)
        await server.issuePairingOffer()
        let fresh = try #require(server.pairingOffer)
        #expect(try await pair(PinnedWSSClient(), fresh, on: server) != .paired)
        #expect(server.pairingOffer?.offerID == fresh.offerID)
    }

    @Test func concurrentClientsCannotBothConsumeAnOffer() async throws {
        let (server, _) = try await startServer()
        defer { server.stop() }
        await server.issuePairingOffer()
        let offer = try #require(server.pairingOffer)
        let first = PinnedWSSClient()
        let second = PinnedWSSClient()
        first.pair(offer: offer)
        second.pair(offer: offer)
        try await eventually { self.ended(first) && self.ended(second) }
        let firstPaired = first.state == .paired
        let secondPaired = second.state == .paired
        #expect(firstPaired != secondPaired)
    }

    private func ended(_ client: PinnedWSSClient) -> Bool {
        ![.connecting, .verified, .authenticating].contains(client.state)
    }

    private func pair(_ client: PinnedWSSClient, _ offer: PairingOffer,
                      on server: LocalWSSServer) async throws -> PinnedWSSClient.State {
        client.pair(offer: offer)
        try await eventually { self.ended(client) && !server.peerConnected }
        return client.state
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
            client.pair(offer: offer)
            try await eventually { self.ended(client) }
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

struct PairingMessageTests {
    @Test func rejectsWrongMessageTypeVersionAndSecretSize() throws {
        let id = UUID().uuidString
        let secret = Data(repeating: 0, count: 32).base64EncodedString()
        func request(_ type: String, _ version: Int, _ secret: String) -> PairingRequest? {
            let json = """
            {"type":"\(type)","version":\(version),"offerID":"\(id)","secret":"\(secret)"}
            """
            return PairingRequest.decode(Data(json.utf8))
        }
        #expect(request("pair.request", 1, secret) != nil)
        #expect(request("action.execute", 1, secret) == nil)
        #expect(request("pair.request", 2, secret) == nil)
        #expect(request("pair.request", 1, "AA==") == nil)
        #expect(PairingReply.decode(Data(#"{"type":"pair.result","version":2,"result":"accepted"}"#.utf8)) == nil)
    }
}
