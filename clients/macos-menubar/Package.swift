// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "KwikMenuBar",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "KwikMenuBar", targets: ["KwikMenuBar"])
    ],
    targets: [
        .executableTarget(
            name: "KwikMenuBar",
            path: "Sources"
        )
    ]
)
