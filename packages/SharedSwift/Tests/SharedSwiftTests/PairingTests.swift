import Foundation
import os
import Testing
@testable import SharedSwift

struct PairingTests {
    private let fingerprint = String(repeating: "a", count: 64)

    @Test func decodesAndRoundTripsFixture() throws {
        let url = try #require(Bundle.module.url(forResource: "pairing-v1", withExtension: "json", subdirectory: "Fixtures"))
        let offer = try PairingOffer.decodeQR(Data(contentsOf: url))

        #expect(offer.host == "192.0.2.1")
        #expect(offer.port == 8443)
        #expect(offer.secret == Data(repeating: 0, count: 32))
        #expect(Int64(offer.expiresAt.timeIntervalSince1970) == 1_800_000_000)
        #expect(try PairingOffer.decodeQR(offer.encodeQR()) == offer)
    }

    @Test func rejectsInvalidPayloads() async throws {
        let offer = try await issue(using: PairingOffers())
        let data = try offer.encodeQR()
        let original = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let cases: [(String, Any, PairingOfferError)] = [
            ("version", 2, .unsupportedVersion),
            ("host", "attacker.example", .invalidEndpoint),
            ("host", "127.0.0.1", .invalidEndpoint),
            ("host", "224.0.0.1", .invalidEndpoint),
            ("port", 0, .invalidEndpoint),
            ("port", 65_536, .malformedPayload),
            ("certificateSHA256", "bad", .invalidFingerprint),
            ("expiresAt", 0, .invalidExpiry),
            ("secret", "AAAA", .invalidSecret)
        ]

        for (field, value, error) in cases {
            var changed = original
            changed[field] = value
            let mutated = try JSONSerialization.data(withJSONObject: changed)
            #expect(throws: error) { try PairingOffer.decodeQR(mutated) }
        }
        #expect(throws: PairingOfferError.invalidSize) {
            try PairingOffer.decodeQR(Data(repeating: 32, count: 513))
        }
    }

    @Test func redeemSucceedsOnlyOnceConcurrently() async throws {
        let offers = PairingOffers()
        let offer = try await issue(using: offers)
        let results = await withTaskGroup(of: Bool.self, returning: [Bool].self) { group in
            for _ in 0..<2 {
                group.addTask { await offers.redeem(offerID: offer.offerID, secret: offer.secret) }
            }
            return await group.reduce(into: []) { $0.append($1) }
        }
        #expect(results.filter { $0 }.count == 1)
    }

    @Test func enforcesExpiryAtDeadline() async throws {
        let start = ContinuousClock.now
        let instant = OSAllocatedUnfairLock(initialState: start)
        let offers = PairingOffers(clock: { instant.withLock { $0 } })
        let offer = try await issue(using: offers)

        instant.withLock { $0 = start + .seconds(PairingOffers.lifetimeSeconds) }
        #expect(await !offers.redeem(offerID: offer.offerID, secret: offer.secret))
    }

    @Test func limitsInvalidAttempts() async throws {
        let offers = PairingOffers()
        let offer = try await issue(using: offers)
        var wrongSecret = offer.secret
        wrongSecret[0] ^= 1

        for _ in 0..<PairingOffers.maximumAttempts {
            #expect(await !offers.redeem(offerID: offer.offerID, secret: wrongSecret))
        }
        #expect(await !offers.redeem(offerID: offer.offerID, secret: offer.secret))
    }

    @Test func replacesAndCancelsOffers() async throws {
        let offers = PairingOffers()
        let first = try await issue(using: offers)
        let second = try await issue(using: offers)
        #expect(first.secret != second.secret)
        #expect(await !offers.redeem(offerID: first.offerID, secret: first.secret))

        await offers.cancel()
        #expect(await !offers.redeem(offerID: second.offerID, secret: second.secret))
    }

    private func issue(using offers: PairingOffers) async throws -> PairingOffer {
        try await offers.issue(host: "192.0.2.1", port: 8443, certificateSHA256: fingerprint)
    }
}
