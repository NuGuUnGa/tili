// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SharedSwift",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [.library(name: "SharedSwift", targets: ["SharedSwift"])],
    targets: [
        .target(name: "SharedSwift"),
        .testTarget(
            name: "SharedSwiftTests",
            dependencies: ["SharedSwift"],
            resources: [.copy("Fixtures")]
        )
    ]
)
