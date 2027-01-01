// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "IceKit",
    platforms: [
        .macOS("15.5")
    ],
    products: [
        .library(
            name: "IceKit",
            targets: ["IceKit"]
        ),
        .executable(
            name: "ice-cli",
            targets: ["ice-cli"]
        )
    ],
    targets: [
        .target(
            name: "CPcap",
            publicHeadersPath: "include",
            linkerSettings: [
                .linkedLibrary("pcap")
            ]
        ),
        .target(
            name: "IceKit",
            dependencies: ["CPcap"],
            resources: [
                .copy("Resources/manuf.gz"),
                .copy("Resources/networks.bin")
            ],
            linkerSettings: [
                .linkedLibrary("sqlite3"),
                .linkedLibrary("pcap")
            ]
        ),
        .executableTarget(
            name: "ice-cli",
            dependencies: ["IceKit"]
        ),
        // Writes Resources/networks.bin from the lists in Data. Run it when those change: swift run make-networks
        .executableTarget(
            name: "make-networks",
            dependencies: ["IceKit"]
        ),
        .testTarget(
            name: "IceKitTests",
            dependencies: ["IceKit"]
        )
    ]
)
