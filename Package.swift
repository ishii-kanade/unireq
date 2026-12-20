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
                .linkedFramework("CoreFoundation"),
            ]
        ),
        .binaryTarget(
            name: "unireqFFI",
            url: "https://github.com/ishii-kanade/unireq/releases/download/0.4.0/unireqFFI.xcframework.zip",
            checksum: "6a575876831376aa694714f00aedc725f8d311199a9496a04e6e16da1773bceb"
        ),
    ]
)
