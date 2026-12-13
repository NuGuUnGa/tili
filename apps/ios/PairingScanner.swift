import AVFoundation
import SwiftUI
import VisionKit

struct PairingScanner: UIViewControllerRepresentable {
    let scan: (String) -> Void
    let fail: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(scan: scan, fail: fail) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
                                               recognizesMultipleItems: false)
        scanner.delegate = context.coordinator
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        guard !scanner.isScanning, !context.coordinator.finished else { return }
        do {
            try scanner.startScanning()
        } catch {
            context.coordinator.unavailable()
        }
    }

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        coordinator.finished = true
        scanner.stopScanning()
    }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let scan: (String) -> Void
        let fail: () -> Void
        var finished = false

        init(scan: @escaping (String) -> Void, fail: @escaping () -> Void) {
            self.scan = scan
            self.fail = fail
        }

        func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem],
                         allItems: [RecognizedItem]) {
            guard !finished else { return }
            for item in addedItems {
                guard case .barcode(let barcode) = item, let value = barcode.payloadStringValue else { continue }
                finished = true
                dataScanner.stopScanning()
                scan(value)
                return
            }
        }

        func dataScanner(_ dataScanner: DataScannerViewController,
                         becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            unavailable()
        }

        func unavailable() {
            guard !finished else { return }
            finished = true
            Task { @MainActor in fail() }
        }
    }
}
