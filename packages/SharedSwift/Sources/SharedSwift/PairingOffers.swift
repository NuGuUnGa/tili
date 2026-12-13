import CryptoKit
import Foundation
import Security

public enum PairingOffersError: Error, Equatable {
    case randomGenerationFailed(OSStatus)
}

public actor PairingOffers {
    public static let lifetimeSeconds = 120
    public static let maximumAttempts = 5

    private struct ActiveOffer {
        let id: UUID
        let verifier: HMAC<SHA256>.MAC
        let deadline: ContinuousClock.Instant
        var attemptsRemaining = PairingOffers.maximumAttempts
    }

    private let clock: @Sendable () -> ContinuousClock.Instant
    private let verificationKey = SymmetricKey(size: .bits256)
    private var active: ActiveOffer?
    private var expiredOfferID: UUID?

    public init() {
        clock = { ContinuousClock.now }
    }

    init(clock: @escaping @Sendable () -> ContinuousClock.Instant) {
        self.clock = clock
    }

    public func issue(host: String, port: UInt16, certificateSHA256: String) throws -> PairingOffer {
        var secret = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, secret.count, &secret)
        guard status == errSecSuccess else { throw PairingOffersError.randomGenerationFailed(status) }

        let payload = try PairingOffer(
            offerID: UUID(),
            host: host,
            port: port,
            certificateSHA256: certificateSHA256,
            expirySeconds: Int64(Date.now.timeIntervalSince1970) + Int64(Self.lifetimeSeconds),
            secret: Data(secret)
        )
        expiredOfferID = nil
        active = ActiveOffer(
            id: payload.offerID,
            verifier: HMAC<SHA256>.authenticationCode(for: payload.secret, using: verificationKey),
            deadline: clock() + .seconds(Self.lifetimeSeconds)
        )
        return payload
    }

    public func cancel() {
        expiredOfferID = nil
        active = nil
    }

    public func redeem(offerID: UUID, secret: Data) -> Bool {
        authenticate(offerID: offerID, secret: secret) == .accepted
    }

    enum Redemption {
        case accepted, rejected, expired, exhausted
    }

    func authenticate(offerID: UUID, secret: Data) -> Redemption {
        if expiredOfferID == offerID { return .expired }
        guard var offer = active, offer.id == offerID else { return .rejected }
        guard clock() < offer.deadline else {
            expiredOfferID = offerID
            active = nil
            return .expired
        }

        if secret.count == 32,
           HMAC<SHA256>.isValidAuthenticationCode(offer.verifier, authenticating: secret, using: verificationKey) {
            active = nil
            return .accepted
        }

        offer.attemptsRemaining -= 1
        active = offer.attemptsRemaining == 0 ? nil : offer
        return active == nil ? .exhausted : .rejected
    }
}
