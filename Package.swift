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
            url: "https://github.com/ishii-kanade/unireq/releases/download/0.3.0/unireqFFI.xcframework.zip",
            checksum: "1fc7fad9d3f15f4c49071ab6d87a3d4c485372c3aaac11dc842f3c8c349d1f60"
        ),
    ]
)
