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
            checksum: "63ae04b57ce95717fad4d4cab8dab6b7b3cf6473a4cd8d72658de39f7cb1edc6"
        ),
    ]
)
