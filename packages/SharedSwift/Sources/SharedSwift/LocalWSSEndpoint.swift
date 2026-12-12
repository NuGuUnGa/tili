import Darwin
import Foundation
import Network

/// The public routing and trust material from a QR offer. It never contains the secret or offer ID.
public struct LocalWSSEndpoint: Equatable, Sendable {
    public let host: String
    public let port: UInt16
    public let certificateSHA256: String

    public init(offer: PairingOffer) throws {
        try self.init(host: offer.host, port: offer.port, certificateSHA256: offer.certificateSHA256)
    }

    public init(host: String, port: UInt16, certificateSHA256: String) throws {
        guard let address = IPv4Address(host), address.isLocalWSSAddress, port > 0 else {
            throw PairingOfferError.invalidEndpoint
        }
        guard certificateSHA256.isPairingFingerprint else {
            throw PairingOfferError.invalidFingerprint
        }
        self.host = address.debugDescription
        self.port = port
        self.certificateSHA256 = certificateSHA256
    }
}

extension IPv4Address {
    var isLocalWSSAddress: Bool {
        let bytes = Array(rawValue)
        return switch (bytes[0], bytes[1]) {
        case (10, _), (172, 16...31), (192, 168), (169, 254): true
        default: false
        }
    }
}

extension String {
    var isPairingFingerprint: Bool {
        utf8.count == 64 && utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}

#if os(macOS)
struct LocalIPv4Subnet {
    let address: IPv4Address
    let mask: IPv4Address

    func contains(_ endpoint: NWEndpoint) -> Bool {
        guard case .hostPort(.ipv4(let peer), _) = endpoint, peer.isLocalWSSAddress else { return false }
        return masked(peer) == masked(address)
    }

    private func masked(_ host: IPv4Address) -> [UInt8] {
        zip(host.rawValue, mask.rawValue).map { $0 & $1 }
    }

    static func active(interfaceName: String?) -> Self? {
        var addresses: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&addresses) == 0 else { return nil }
        defer { freeifaddrs(addresses) }

        for pointer in sequence(first: addresses, next: { $0?.pointee.ifa_next }) {
            guard let pointer else { break }
            let item = pointer.pointee
            guard interfaceName == nil || interfaceName == String(cString: item.ifa_name),
                  item.ifa_flags & UInt32(IFF_UP | IFF_RUNNING) == UInt32(IFF_UP | IFF_RUNNING),
                  item.ifa_flags & UInt32(IFF_LOOPBACK | IFF_POINTOPOINT) == 0,
                  let address = ipv4(item.ifa_addr), address.isLocalWSSAddress,
                  let mask = ipv4(item.ifa_netmask), mask.rawValue.contains(where: { $0 != 0 })
            else { continue }
            return Self(address: address, mask: mask)
        }
        return nil
    }

    private static func ipv4(_ socketAddress: UnsafePointer<sockaddr>?) -> IPv4Address? {
        guard let socketAddress, Int32(socketAddress.pointee.sa_family) == AF_INET else { return nil }
        var address = socketAddress.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
            $0.pointee.sin_addr
        }
        return withUnsafeBytes(of: &address) { IPv4Address(Data($0)) }
    }
}
#endif
