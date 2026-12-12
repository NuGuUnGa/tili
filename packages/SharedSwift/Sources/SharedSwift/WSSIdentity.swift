#if os(macOS)
import Foundation
import Network
import Security

/// A short-lived server identity. The private key is created as a nonpermanent Security item
/// and is held only by the listener and its TLS connections.
struct WSSIdentity {
    let tlsIdentity: sec_identity_t
    let certificate: SecCertificate

    enum Failure: Error {
        case generationFailed
    }

    init(address: IPv4Address, validFrom: Date = .now - 300, validUntil: Date = .now + 86_400) throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrIsPermanent as String: false,
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil),
              let publicKey = SecKeyCopyPublicKey(key),
              let bytes = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw Failure.generationFailed
        }
        let der = try Self.makeCertificate(address: address, publicKey: bytes, signingKey: key,
                                           validFrom: validFrom, validUntil: validUntil)
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData),
              let identity = SecIdentityCreate(nil, certificate, key),
              let tlsIdentity = sec_identity_create(identity) else {
            throw Failure.generationFailed
        }
        self.certificate = certificate
        self.tlsIdentity = tlsIdentity
    }

    private static func makeCertificate(address: IPv4Address, publicKey: Data, signingKey: SecKey,
                                        validFrom: Date, validUntil: Date) throws -> Data {
        let ecdsaSHA256 = DER.sequence(DER.oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]))
        let ecAlgorithm = DER.sequence(
            DER.oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]),        // ecPublicKey
            DER.oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7])      // prime256v1
        )
        let name = DER.sequence(DER.tag(0x31, DER.sequence(
            DER.oid([0x55, 4, 3]), DER.tag(0x0c, Data("tili local agent".utf8))
        )))
        var serial = [UInt8](repeating: 0, count: 16)
        let randomStatus = SecRandomCopyBytes(kSecRandomDefault, serial.count, &serial)
        guard randomStatus == errSecSuccess else { throw Failure.generationFailed }
        serial[0] = (serial[0] & 0x7f) | 0x01    // A positive, nonzero 16-byte INTEGER.

        let extensions = DER.tag(0xa3, DER.sequence(
            DER.sequence(DER.oid([0x55, 0x1d, 0x11]),            // subjectAltName iPAddress
                         DER.tag(0x04, DER.sequence(DER.tag(0x87, address.rawValue)))),
            DER.sequence(DER.oid([0x55, 0x1d, 0x13]),            // basicConstraints CA=false
                         DER.tag(0x01, Data([0xff])), DER.tag(0x04, DER.sequence())),
            DER.sequence(DER.oid([0x55, 0x1d, 0x0f]),            // keyUsage digitalSignature
                         DER.tag(0x01, Data([0xff])), DER.tag(0x04, DER.tag(0x03, Data([7, 0x80])))),
            DER.sequence(DER.oid([0x55, 0x1d, 0x25]),            // extendedKeyUsage serverAuth
                         DER.tag(0x04, DER.sequence(DER.oid([0x2b, 6, 1, 5, 5, 7, 3, 1]))))
        ))
        let signedFields = DER.sequence(
            DER.tag(0xa0, DER.tag(0x02, Data([2]))), DER.tag(0x02, Data(serial)),
            ecdsaSHA256, name, DER.sequence(DER.time(validFrom), DER.time(validUntil)), name,
            DER.sequence(ecAlgorithm, DER.bitString(publicKey)), extensions
        )
        guard let signature = SecKeyCreateSignature(signingKey, .ecdsaSignatureMessageX962SHA256,
                                                    signedFields as CFData, nil) as Data? else {
            throw Failure.generationFailed
        }
        return DER.sequence(signedFields, ecdsaSHA256, DER.bitString(signature))
    }
}

/// Minimal DER encoding for the fixed X.509 certificate fields above.
private enum DER {
    static func tag(_ type: UInt8, _ body: Data) -> Data {
        let count = body.count
        if count < 128 { return Data([type, UInt8(count)]) + body }
        let bytes = withUnsafeBytes(of: count.bigEndian) { Array($0.drop(while: { $0 == 0 })) }
        return Data([type, 0x80 | UInt8(bytes.count)] + bytes) + body
    }

    static func sequence(_ fields: Data...) -> Data { tag(0x30, fields.reduce(into: Data(), +=)) }
    static func oid(_ bytes: [UInt8]) -> Data { tag(0x06, Data(bytes)) }
    static func bitString(_ bytes: Data) -> Data { tag(0x03, Data([0]) + bytes) }

    static func time(_ date: Date) -> Data {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        let year = formatter.calendar.component(.year, from: date)
        let utcTime = (1950..<2050).contains(year)
        formatter.dateFormat = utcTime ? "yyMMddHHmmss'Z'" : "yyyyMMddHHmmss'Z'"
        return tag(utcTime ? 0x17 : 0x18, Data(formatter.string(from: date).utf8))
    }
}
#endif
