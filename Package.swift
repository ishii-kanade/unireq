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
            checksum: "88d5b8774a5b20af70735169938aaacbde85fe97873c8e2424be6324c8ad4046"
        ),
    ]
)
