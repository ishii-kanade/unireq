// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "Unireq",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "Unireq",
            targets: ["Unireq"]
        ),
    ],
    targets: [
        .target(
            name: "Unireq",
            dependencies: ["unireqFFI"],
            path: "Sources/Unireq",
            linkerSettings: [
                .linkedFramework("Security"),
            ]
        ),
        .binaryTarget(
            name: "unireqFFI",
            url: "https://github.com/ishii-kanade/unireq/releases/download/0.1.0/unireqFFI.xcframework.zip",
            checksum: "9cbc8bf04e899c0c9530a7c5b9028d4de10ebb6f29b4826cbe492ce81bef1615"
        ),
    ]
)
