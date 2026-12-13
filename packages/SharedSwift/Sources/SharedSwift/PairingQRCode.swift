#if os(macOS)
import CoreImage
import CoreImage.CIFilterBuiltins

public enum PairingQRCode {
    public static func image(for offer: PairingOffer) throws -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = try offer.encodeQR()
        filter.correctionLevel = "M"
        guard let symbol = filter.outputImage else { return nil }
        let canvas = symbol.extent.insetBy(dx: -4, dy: -4)
        let white = CIImage(color: .white).cropped(to: canvas)
        let image = symbol.composited(over: white).transformed(by: .init(scaleX: 6, y: 6))
        return CIContext().createCGImage(image, from: image.extent)
    }
}
#endif
