# Building Ice

What you need depends on what you want to change.

| You want to | You need |
| :--- | :--- |
| Run the tests, work on `IceKit` or `ice-cli` | macOS 27, Apple silicon, Xcode 27.3 or newer |
| Work on the interface in **Ice Dev** | The same, and [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`) |
| Run all of Ice, with its system extension | The same, and a paid Apple Developer account |

## Tests

```bash
cd IceKit
swift test
swift test -c release -Xswiftc -enable-testing
```

There are about 400 of them, and they are named by what they promise. `FuzzTests` feeds damaged input to everything that reads what others send.

```bash
./scripts/app-check/run.sh              # The app’s stores under heavy made-up traffic
./scripts/app-check/run.sh graph setup  # Only some parts
```

To see how the warnings do on a record of your own, copy `~/Library/Application Support/Ice/ice.sqlite` somewhere and run `ICE_REPLAY=<the copy> swift test --filter replaysOwnRecord`. Don’t add that file to the repository: it says what your Mac talked to.

## Ice Dev

A copy of the interface with its own name and data folder, and no extension. It shows made-up traffic, never talks to an installed Ice, and needs no developer account.

```bash
xcodegen generate
xcodebuild -project Ice.xcodeproj -scheme "Ice Dev" -configuration Debug -derivedDataPath build build
open "build/Build/Products/Debug/Ice Dev.app"
```

[AGENTS.md](../AGENTS.md#checking-a-change) lists the arguments that show it in other states.

## All of Ice

macOS runs a system extension only when it is signed by a team that Apple knows, and Ice and its extension only listen to programs signed by that same team. So put your own team and your own bundle ID in place of `5DSNCS98LH` and `com.mihaicristian.ice`:

| File | What |
| :--- | :--- |
| `project.yml` | `DEVELOPMENT_TEAM`, the bundle IDs of Ice and its extension, and the two app groups. The entitlements are written from it |
| `IceKit/Sources/IceKit/Models/NetworkModels.swift` | `teamID`, `appBundleID`, `extensionBundleID`, `appGroupID`, `keychainService` |
| `IceNetworkExtension/Info.plist` | `NEMachServiceName` |
| `scripts/export.plist` | `teamID`, only for a download |

Then:

```bash
./scripts/install.sh
```

It builds, signs, checks the build, **replaces `/Applications/Ice.app`**, and opens it. macOS loads system extensions only from there. Raise `CURRENT_PROJECT_VERSION` in `project.yml` before you install again, or macOS keeps the old extension.

To only see whether it builds:

```bash
xcodegen generate
xcodebuild -project Ice.xcodeproj -scheme Ice -configuration Release -derivedDataPath build -allowProvisioningUpdates build
```

`AppUpdate.swift` names the address where Ice looks for new versions. It accepts only what is signed by your team, so a copy of yours never installs a release from here. Point it at your own or leave it alone.

## What is where

```
ice/
├── project.yml                         # XcodeGen specification (Ice + IceNetworkExtension)
├── AGENTS.md                           # What must never break, and how to check a change
├── scripts/
│   ├── install.sh                      # Build, sign, install to /Applications, and launch
│   ├── check-build.sh                  # Refuses a build that isn’t safe, or whose parts don’t fit
│   ├── release.sh                      # Developer ID, notarization and disk image: build/release/Ice.dmg
│   ├── publish-download.sh             # Puts that file on download.ice.mihaicristian.dev
│   └── app-check/                      # Puts the app’s stores under heavy made-up traffic
├── docs/
│   ├── GUIDE.md                        # How to use Ice, and how to remove it
│   ├── FEATURES.md                     # Everything it does, in technical words
│   ├── BUILDING.md                     # This page
│   ├── ARCHITECTURE.md                 # Technical architecture & security model
│   ├── media/                          # The pictures in the README. All of them show made-up traffic
│   └── PERFORMANCE_AND_RELIABILITY.md  # Zero-interference contract, optimizations & benchmarks
├── IceKit/                             # Shared Swift 6 library + Swift Testing suite
│   ├── Data/                           # Address lists that networks.bin is made from
│   ├── Sources/
│   │   ├── CPcap/                      # C libpcap bridge (Managed, PKTAP, Monitor, BPF)
│   │   ├── ice-cli/                    # The command line tool, and its server for AI agents (mcp)
│   │   ├── make-networks/              # Writes Resources/networks.bin from Data/
│   │   └── IceKit/
│   │       ├── Models/                 # NetworkModels, FirewallModels
│   │       ├── Filter/                 # What the extension decides: FlowFilter, OpeningReader, ProcessProvenance,
│   │       │                           # EventDelivery + EventSpool (nothing is lost while the app is closed)
│   │       ├── Inspect/                # InspectedConnection: one connection that is read along with
│   │       ├── Parsers/                # TLS, DNS, QUIC Initial, HTTP/1.1, HTTP/2 + HPACK, Protobuf, ReadableText, HAR
│   │       ├── Crypto/                 # Pure-Swift X.509 v3 CertificateAuthority
│   │       ├── Analysis/               # AnomalyDetector, BeaconDetector, FirewallRuleEngine, NetworkAddress,
│   │       │                           # ThreatIntelCatalog, OfflineASNDatabase, SensitiveDataScanner, OpenSockets
│   │       ├── Sniffer/                # PacketCaptureSession, PacketDecoder, DisplayFilterEngine,
│   │       │                           # Radiotap/802.11, OUIRegistry, PCAPFileCodec, StreamReassembler
│   │       ├── Story/                  # A connection in plain words: parties, stops, lines, LiveFlows
│   │       ├── Persistence/            # FlowDatabase (SQLite WAL + FTS5 + 90 days of hourly totals), PrivateFile
│   │       ├── Agent/                  # What ice-cli and AI agents can ask: Question, RecordReader, Answers, AgentServer
│   │       └── IPC/                    # XPC protocol, PeerIdentity, LocalTelemetryExporter
│   └── Tests/IceKitTests/              # Named by what they promise. FuzzTests feeds damaged input to every parser
├── IceNetworkExtension/                # Embedded macOS Network System Extension: translates between macOS and IceKit
│   ├── main.swift
│   ├── IPCServer.swift
│   ├── IceFilterDataProvider.swift
│   └── IceTransparentProxyProvider.swift
└── Ice/                                # Native macOS SwiftUI Desktop App
    ├── IceApp.swift                    # Windows, menus, menu bar item
    ├── Design/                         # Theme (every size, colour and duration) and shared controls
    ├── State/
    │   ├── IceStore.swift              # Connections, policies, persistence
    │   ├── Explorer.swift              # Where the reader is, and what they see there
    │   └── PacketSnifferStore.swift
    ├── Services/                       # Extension, certificate, notifications, network profiles, exports
    ├── Dev/                            # Made-up traffic, compiled into Ice Dev only
    └── Views/
        ├── Explorer/                   # The list, the line, the stops, the panels
        ├── Packets/PacketsWindow.swift
        ├── Settings/
        └── MenuBarView.swift
```

