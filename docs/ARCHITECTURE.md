# Ice Architecture & Design

This document details Ice's internal architecture, process boundaries, capture pipeline, selective TLS decryption design, packet sniffer, and zero-interference security invariants.

For quantitative Release benchmarks and live throughput/latency measurements, see [PERFORMANCE_AND_RELIABILITY.md](PERFORMANCE_AND_RELIABILITY.md).

---

## 1. Process Boundaries & IPC

Ice runs as two cooperating macOS processes built on top of a shared Swift 6 package (`IceKit`):

```
┌─────────────────────────────────────────────────────────────────────────┐
│  Ice.app (user session, SwiftUI, MainActor by default)                  │
│  IceStore               connections in memory, policies, the record     │
│  Explorer               what the window shows, folded off the main actor│
│  PacketSnifferStore     packets, taken apart off the main actor         │
│  ExtensionCoordinator   installs the extension, starts filter and proxy │
│  ExtensionLink          one XPC connection to it                        │
│  LocalFallbackMonitor   the user's own connections, without extension   │
│  LocalCAManager         the certificate for reading along               │
└──────────────────────────────────▲──────────────────────────────────────┘
                                   │ XPC, checked by code requirement on
                                   │ both sides (PeerIdentity)
┌──────────────────────────────────▼──────────────────────────────────────┐
│  com.mihaicristian.ice.network-extension.systemextension (root)         │
│  IceFilterDataProvider       ──▶ IceKit FlowFilter                      │
│  IceTransparentProxyProvider ──▶ IceKit InspectedConnection             │
│  IceIPCServer                ──▶ IceKit EventDelivery, EventSpool       │
│                                  IceKit ProcessProvenance, DNSCache     │
│                                  IceKit PacketCaptureSession (on demand)│
└─────────────────────────────────────────────────────────────────────────┘
```

The files of the extension only translate between macOS and `IceKit`. What they decide is decided in the library, where it can be tested without installing anything.

### Who may talk to whom
`PeerIdentity` holds one code requirement for the app and one for the extension: Apple’s certificates, the team, and the bundle ID. Both ends give the other one’s requirement to `NSXPCConnection`, so macOS checks it against the audit token of every message. A process ID can belong to another process by the time it’s looked up, and a bundle ID can be written into any Info.plist, so neither is used to decide anything.

That is only worth something if nobody can get into Ice itself. A Release build has the hardened runtime and no `get-task-allow`, so no debugger or other program of the user may attach to it. `check-build.sh` refuses a build that has it.

The name of the Mach service contains the build number (`5DSNCS98LH.com.mihaicristian.ice.xpc.v<CURRENT_PROJECT_VERSION>`, from `project.yml`), so an extension that is being replaced doesn’t collide with the new one.

### How events get to the app (`EventDelivery`)
- **In batches, as often as somebody needs them.** Every 60 ms while somebody looks, once a second while the app has no window, every 10 seconds to disk while it’s closed. The timer fires once, for events that are waiting. Nothing runs while nothing happens.
- **Folded.** A connection that opens and closes within one batch is one event. Bytes are added up, everything else is kept.
- **Confirmed.** The app replies to every batch. At most 8 are under way, and at most 8,192 events or 24 MB wait. If the app is slower than that, they go to disk instead of filling the extension’s memory.
- **Kept until they arrived (`EventSpool`).** What happens while the app is closed is written to `headless-spool.jsonl` (16 MB, the older half goes when it is full). The app gets it first, in order, and only then what happens now. Nothing is removed before the app confirmed it, so a crash on either side costs nothing. A batch can arrive twice after one, and the app recognises connections it already has.

Status (memory, counters) is sent when it changed, at most once a second, or every 10 seconds without a window.

### Setting it up (`Setup`, `SetupStage`)
`ExtensionCoordinator` asks macOS for the extension and then for the filter, and notes each answer. `SetupStage` makes one stage of them, and `SetupPage` shows it: a sentence, at most one thing to do, and the line with its four stops.

| Stage | What was said |
| :--- | :--- |
| Move | The app isn’t in `/Applications`, and macOS wouldn’t take its extension |
| Turn on | Nothing yet, or macOS is at it, or the switch in System Settings is off, or it wants a restart, or it refused |
| Allow | macOS asks whether Ice may filter, or somebody said no |
| Watch | The filter is on, and the extension hasn’t answered yet, or hasn’t got its filter yet. After 10 seconds the page says so. When macOS doesn’t start the filter, Ice saves its setting again after 10 seconds, and says so after 10 more |

Whoever ran Ice before this page existed never sees it: the filter is on, and nothing about setup was ever saved. The page comes back after a relaunch until **Done** or **Not now**.

### Taking it off again (`Removal`, `RemovalStep`)
**Remove Ice** in Settings goes through five steps, and stops at the first one that somebody refuses. Another try starts from the beginning, and what is gone already counts as gone.

| Step | What happens |
| :--- | :--- |
| Extension | It deletes what it keeps as root (`forgetEverything`), then macOS takes it out (`ExtensionRemoval`), and its entries in the network settings go |
| Certificate | Every certificate Ice ever made on this Mac loses its trust and leaves the keychain. The key is deleted |
| `ice-cli`, login item | Only if they were set up |
| Files | The app goes to the Trash, then the folder with its record. The settings are deleted |

When macOS isn’t given the password for the extension, the app sends its settings again. The extension writes them down, and everything is as before.

### What the app does with them (`IceStore`)
- `LiveFlows` keeps the newest 1,500 connections, and older ones for as long as they talk.
- Changes are written after 3 seconds while somebody looks, otherwise after 20, and at once when 8 MB of what was said are waiting. Freed memory doesn’t go back to the system, so the highest peak is what Ice keeps occupying.
- What was said on connections that are over stays in memory up to 32 MB, the newest first. The rest is read from the database when somebody opens it. It only leaves memory after it was written.
- The beat (`keepBeat`) ticks once a second while the window with the connections or the menu bar panel can be seen. Otherwise it ticks every 5 seconds after something moved, for the number in the menu bar, and not at all when the reader has turned that number off. It stops by itself, and the next event starts it again.
- Every line of a board carries its bars, and the board says which time they stand for (`BarAxis`). From two of those, `MovingBars` knows whether time moved on, the same time got longer, or somebody asked something else. The system animates the first two.
- When the connection to the extension ends, the app tries once more and then waits. The extension says when it has started (`ReadySignal`), and opening a window asks as well.

---

## 2. Dual-Provider Network Extension Design

Ice embeds two Network Extension providers inside a single `.systemextension` bundle (`IceNetworkExtension/Info.plist`):

### A. `IceFilterDataProvider` and `FlowFilter`
- **Role:** Always-on passive visibility for system TCP & UDP flows at **native kernel speed**, plus opt-in firewall enforcement.
- **Kernel Fast-Allow Rules (`NEFilterSettings`):** Loopback (`127.0.0.0/8`, `::1/128`, allowed by kernel default), IPv4 multicast (`224.0.0.0/4`), IPv4 broadcast (`255.255.255.255/32`), and IPv6 multicast (`ff00::/8`) are fast-allowed directly in the kernel before invoking the extension.
- **What passes at once:** Inbound flows (P2P peers, AirDrop, local servers) and UDP that isn’t a lookup (WebRTC, STUN/ICE, P2P, QUIC, Tailscale/WireGuard, games). No byte of them is looked at. With **Names in HTTP/3** on, the first datagrams to UDP 443 are.
- **Lookups (port 53, UDP and TCP):** The question passes untouched. Up to 4 KB of the answer are read for `DNSCache` (A/AAAA/CNAME and RFC 9460 `HTTPS`/`SVCB`), and the rest passes. Over TCP, an answer that comes in pieces is put together by the length in front of it, while every piece goes on at once; simultaneously, outbound bytes on TCP port 53 are inspected by `OpeningReader` (`OpenVerdict.lookBoth`) so TLS or HTTP tunneled over port 53 cannot bypass domain rules while genuine DNS-over-TCP queries pass on the first piece.
- **Outbound TCP (`OpeningReader`):** What the server sends passes untouched, so protocols where the server speaks first work as always. The app’s first bytes are read until they name the server: the SNI of a TLS ClientHello, or the `Host` of a plain request. That is nearly always one piece. If the name is spread over several, across writes or TLS records, Ice asks for exactly as many bytes as are missing.
  - While Ice only watches, every byte goes on as soon as it was seen.
  - While rules are enforced, the bytes stay until the name is known and the rules have been asked. Otherwise an app could get past a rule by cutting its first bytes in two. They stay for a quarter of a second at most, because they fill the app’s send buffer, and because nobody should notice. After that they pass as they come, and the rules are still asked before the last piece leaves.
  - Something that is neither TLS nor a request passes with its first piece.
- **How much moved** comes from macOS (`handle(_ report:)`), as does the end of a connection. One that never sent anything is given up after 15 seconds and taken back in if it speaks after all.
- **From where, and through which network:** When a connection opens, macOS often doesn’t know its local address yet. Ice names no network then. The address comes with the first bytes or the first report (`FlowFilter.learn`), and `InterfaceResolver` says which network it belongs to. A guess would be wrong on a Mac with a cable, Wi-Fi and a VPN.
- **Questions (Ask mode):** Only an outbound external TCP connection without a rule waits, only while the app is connected, and for 8 seconds at most. Then it goes on, if the rules let it. An answer holds for 5 minutes for the same app, place and port. Questions end when the app goes away or the mode changes.
- **After a restart** the saved rules hold from the first connection on, before anybody logs in. They can’t hold while macOS runs no filter: for a third of a second when it replaces the extension, and for 5 seconds when the extension has died.

`FlowFilter` holds its lock only to look something up or note it down. Parsing, rules and everything that leaves happen outside of it.

### B. `IceTransparentProxyProvider` and `InspectedConnection`
- **Role:** Strictly opt-in, selective **deep TLS & HTTP/WebSocket payload inspection**.
- **Strict Opt-In Lifecycle:** `ExtensionCoordinator` keeps `NETransparentProxyManager` **stopped and disabled** unless `DeepInspectPolicy.hasActiveTargets == true` (`isEnabled == true` AND at least one app or domain is targeted). While nothing is targeted there are no rules in the kernel at all.
- **Starting it:** It is saved and started once, and left alone while it runs. macOS says how it goes (`NEVPNStatusDidChange`), and `ReaderStart` in `IceKit` decides what follows: when macOS ends it with an error, which happens on a new Mac and each time the extension dies, Ice starts it again after 1, 5 and 30 seconds. After that the Reading settings say that it can’t read along right now. When it ends without an error, somebody stopped it in System Settings: the Reading settings say so, and `ice-cli` that nothing is read. If the reader refuses the setting, Ice doesn’t ask again by itself.
- **Active Rules (Only When Opted In):** Outbound TCP on `DeepInspectPolicy.effectiveInspectedPorts` (defaulting to `80, 443, 3000, 5000, 8000, 8080, 8443, 8888`, customizable in Settings) over IPv4 & IPv6, without loopback. Connections that aren’t targeted return `false`, which leaves them to macOS.
- **Opt-In HTTP/3 Fallback (`DeepInspectPolicy.fallbackHTTP3`):** Off by default. When turned on, `FlowFilter` drops outbound UDP/443 only for actively targeted, non-bypassed apps/domains (peeking QUIC Initial SNI first if the domain isn't known yet so bypassed sites like Apple/banks pass untouched) so clients seamlessly fall back to TCP/443 HTTP/2 and are read here. Such a connection is recorded as switched (`NetworkFlow.isSwitchedToHTTP2`) and doesn’t count as blocked.
- **One connection, step by step:**
  1. Ice connects to exactly the address the app chose, with TCP and without a word. Only then does the app hear that it is connected. Many apps try IPv6 and IPv4 at once and take the one that answers, so an early yes would keep them on a way that leads nowhere. A server that refuses, or can’t be reached within 15 seconds, looks to the app as it would without Ice.
  2. The app’s first bytes are read as in `FlowFilter`. An app that says nothing for a second goes on anyway, in case the server speaks first.
  3. A name on the exception list, a connection Ice has no certificate for, and anything that isn’t TLS or HTTP pass through as they are.
  4. Ice puts TLS on the connection that is waiting (`Threshold`, a framer below TLS, so the server sees one connection), offers the protocols the app offered, and lets macOS check the server’s certificate against the name. If that fails, nothing is sent, and the app’s connection ends.
  5. The app gets a certificate for that name from Ice’s own authority, and the protocol the server picked. Its encryption ends in a socket that goes from the extension to itself. Any program on the Mac can connect to an open port, so only the connection that began here gets in.
  6. `TrafficReader` reads both directions in plain: HTTP/1.1 with WebSocket frames, or HTTP/2 with gRPC, each request reported as soon as it is answered.
- **Reported once:** The filter sees the app’s side of such a connection, too. It keeps what it has to say until the connection was reported here (`FlowFilter.isReported`, matched by the identifier macOS gives to both). From then on it only watches over it: rules still apply, and a block is still reported. If nobody has taken the connection over after 3 seconds (`FlowFilter.isTakenOver`), or it ends before it was reported, the filter does.
- **HTTP/3 goes past it.** Only TCP comes through here, so what an app says over HTTP/3 stays unread.
- **Back pressure:** One read at a time in each direction, and the next one only when the last piece was taken. A slow side slows the other one down, and nothing piles up.
- **Ends:** When one side has finished, the other may still say what it has to. After 60 seconds of silence the connection is let go of. Reaching the server may take 15 seconds, and agreeing on the encryption another 15.
- **Bodies:** Up to 256 KB of each body are kept, and 32 MB for all connections under way together (`BodyRoom`). Past that they are only counted. The traffic itself is never cut.

### C. `PacketCaptureSession` (On-Demand Live Packet Sniffer)
- Runs inside the privileged System Extension (so no `sudo` or `/dev/bpf` chmod is required) only while the user actively clicks **Record**.
- Starts with the network macOS prefers, or, for one connection, with the network it goes through. An open connection is recorded alone. After one that is over, `RecordingScope` follows what goes to the same place next: any address of that site that Ice knows, and over TCP or UDP, because the next connection seldom goes to the same address. Lists Wi-Fi and Ethernet before virtual Apple interfaces (`ap1`, `awdl0`), supports Apple `pktap` (`pktap,en0`, `pktap,all`) for per-packet PID/process attribution, and defaults to non-disruptive **Managed** mode with `promiscuous = false`.
- Optional **Monitor** mode (Fixed Channel or 1–13 Channel Hopping via CoreWLAN) safely disassociates Wi-Fi on start and guarantees Wi-Fi power-cycle restoration on stop or app exit.
- The thread that reads packets sleeps in the kernel until there is one, somebody stops it, or the end of a burst is due (`Doorbell`). A network where nothing happens wakes nobody.
- Multi-layer L2–L7 dissection (`PacketDecoder`, `PacketDescriber`, `OUIRegistry`, `PCAPFileCodec`) runs off `@MainActor` inside `PacketSnifferStore`.

---

## 3. Pure-Swift X.509 v3 Certificate Authority

`CertificateAuthority` (`IceKit/Sources/IceKit/Crypto/CertificateAuthority.swift`) has **zero third-party dependencies**:

- **Key Algorithm:** ECDSA P-256 (`CryptoKit.P256.Signing.PrivateKey`) with `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`, parameters omitted per RFC 5758 §3.2).
- **Root CA:** Self-signed X.509 v3 certificate (`CN=Ice Local Inspection CA`, 10-year validity, `BasicConstraints: CA=TRUE` critical, `KeyUsage: keyCertSign | cRLSign` critical, `SubjectKeyIdentifier`).
- **Dynamic Leaf Certificates:** Signed on demand and cached in memory via `Synchronization.Mutex` (`EphemeralIdentityProvider`), 30-day validity (under Apple's 398-day cap), `SubjectAltName` (`dNSName` or `iPAddress`).
- **The key (`CAKeychainStore`):** In the data protection keychain, where macOS lets only programs with Ice’s team and ID get to it. A build without a provisioning profile has no access to that one and uses the login keychain. Up to 0.1.1 the key was in `ice-ca-bundle.json`. It moves on the first launch, and the file goes once the Keychain has given the same key back. When the Keychain doesn’t answer, Ice says so and makes no new certificate. The extension keeps its copy in its own folder, for root only.
- **In-Memory `SecIdentity`:** Uses macOS `SecIdentityCreate(nil, leafCert, leafSecKey)` so leaf identities stay completely in memory with zero Login Keychain pollution.

---

## 4. Which Program It Was (`ProcessProvenance`)

Every flow names two programs: the one it is for (`sourceAppAuditToken`) and the one that opened it (`sourceProcessAuditToken`, e.g. `nsurlsessiond`). Finding out about them takes two steps, because the connection waits for the first one:

1. **`identify`** asks the kernel, in well under a millisecond: path, bundle, arguments and `DYLD_*` variables (`KERN_PROCARGS2`), parents up to `launchd`, and what the kernel knows about the running code (`csops`: valid, debugged, team, signing ID). That is all a rule needs. It has to happen while the program still runs. Kept per audit token, which names one process for good, even after its ID is used again.
2. **`complete`** reads files, after the connection has gone on: the SHA-256 of the program (up to 64 MB), whether the certificates behind its signature are genuine, `com.apple.quarantine`, and whether something starts it at login. Kept per file, by inode, size and times down to the nanosecond, so a file that was replaced is a new file.

A team ID in a signature is only believed after Apple’s certificates confirmed it. A program that writes somebody else’s team into an ad hoc signature shows up as signed by nobody. What a file says counts only for the code that is in it: if the hash of the running code isn’t in the file, because the program put another one in its place, it is signed by nobody as well.

`isIce` answers whether a connection is Ice’s own, by checking the running code against the app’s requirement. A program that only calls itself Ice is shown and filtered like every other one.

All caches are `RecentTable`s: when one is full, the quarter that was used longest ago goes.

---

## 5. Persistence, Offline GeoIP/ASN, DLP & Anomaly Detection

### SQLite WAL + FTS5 + 90 Days of Hourly Totals (`FlowDatabase`)
An actor-isolated SQLite database (`~/Library/Application Support/Ice/ice.sqlite`, readable by its owner only) in WAL mode with cached statements, a 2 MB page cache and a 16 MB memory map. It keeps 25,000 connections or 2 GB, whichever comes first, and `keptSince` says from when on it is complete. A damaged file is put aside and a new one started with the settings from the old one, so Ice goes on recording. The app and `ice-cli` can use it at the same time: each waits up to 5 seconds for the other, and `ice-cli` opens it read-only (section 7). The tables:
- `flows`: Indexed by `started_at DESC` and `app_key`, one compressed row per connection, without what was said on it.
- `contents`: What was said: requests, answers and pieces of traffic, one row each. A connection that goes on is written again and again, and its contents aren’t. They are written with the connection or not at all, and are read only when somebody opens it.
- `flows_fts`: FTS5 virtual table (`unicode61` tokenizer) auto-synced with `flows` (with one-time backfill migration on upgraded databases) for sub-millisecond time-range + full-text queries across app names, domains, IPs, CLI arguments, ASN organizations, and HTTP paths.
- `hourly_totals`: What each app moved to and from each place in each hour (`hour, program, place, bytes_out, bytes_in, connections, blocked`), kept for 90 days. It is written in the same transaction as the flow. Every `flows` row remembers what the totals already hold of it, so bytes count once, in the hour they moved, however often the flow is written. When a flow gets a better name, its share moves along.
- `programs` and `places`: Who and where the totals mean, using the same `AppParty` and `SiteParty` as the list, so a total and a connection always land on the same line.
- `app_domain_baselines`: `(app_key, domain)` pairs learned via **Learn Baseline** or per-alert **Trust Domain**.
- `kv_store`: Persists `DeepInspectPolicy` and `FirewallPolicy` across restarts.

### Full-Internet Dual-Stack Offline BGP/ASN (`OfflineASNDatabase`)
`Resources/networks.bin` says who runs an address, for **462,759 IPv4** and **122,134 IPv6** ranges with 87,274 owners. The file is sorted and laid out so that it can be searched where it is: it is mapped, not loaded, so opening it takes 0.3 ms, and only the pages that are asked for take up memory, which the system can take back at any time. `make-networks` writes it from the lists in `IceKit/Data/`. The extension doesn’t use it. The built-in list of large networks (`IPIntelligenceClassifier.classify`) is enough there, and the app adds the rest.

### Anomaly Heuristics (`AnomalyDetector`)
Evaluated at flow start and incrementally only when metadata changes, first bytes transfer, or the 100 KB upload threshold is crossed:

| Signal | Severity | Trigger Condition |
| :--- | :--- | :--- |
| `unsignedBinary` | Critical | Process has no valid code signature |
| `adHocSigned` | Warning | Process is ad-hoc signed without Apple or Developer ID identity |
| `rawIPWithoutDNS` | Warning | Outbound external IP literal with transferred bytes, DNS visibility active, non-infrastructure port, and no prior DNS or TLS SNI |
| `cleartextHTTP` | Warning | Unencrypted HTTP traffic over an external network |
| `highUploadRatio` | Warning | External flow sent ≥ 100 KB with ≥ 5× outbound-to-inbound ratio |
| `firstTimeDomain` | Info | App has an established baseline and contacts an unseen non-DNS domain |
| `unusualPort` | Info | Outbound external non-ephemeral-UDP traffic with transferred bytes to a non-standard port |
| `beaconing` | Warning | ≥ 5 outbound connections to same host or `/24` IPv4 service at regular 5 s–7,500 s intervals (`CV ≤ 0.15`). When a part of macOS calls an address of Apple’s own network, the connection says so, but it isn’t worth a look: no exclamation mark, no notification |
| `knownTracker` | Warning | Matches enabled Trackers, Telemetry, Ads, or Custom Threat domain category |
| `knownMalicious` | Critical | Matches enabled Malware, Phishing & C2 threat intelligence list |
| `sensitiveDataLeak` | Critical | Outbound HTTP/HTTPS headers or body contain PEM keys, AWS/GitHub/Stripe/AI/Slack tokens, cleartext JWTs, or cleartext `Authorization` (redacted preview only) |
| `encryptedDNSBypass` | Warning | Non-system process bypasses macOS DNS via DoH (known provider, resolver IP, or RFC 8484 `/dns-query`), DoT (TCP/853), or DoQ (UDP/853) |
| `dnsTunneling` | Warning/Critical | High-entropy/encoded subdomain labels, oversized multi-chunk DNS queries, suspicious TXT/NULL labels, or ≥ 25 unique high-entropy subdomains under one non-CDN base domain |
| `suspiciousDGA` | Warning | High-entropy, low-vowel / consonant-clustered or digit-heavy algorithmic second-level domain |
| `binaryTampered` | Critical | User-pinned executable's SHA-256 hash on disk differs from its pinned digest |
| `suspiciousJA4` | Warning/Critical | Outbound TLS ClientHello JA4 matches known C2/offensive tooling, deprecated TLS 1.0/1.1, or minimal raw-IP implant signature |
| `suspiciousCertificate` | Info/Critical | Upstream TLS certificate is self-signed, expired, or newly issued (≤ 2 days) |
| `suspiciousExecutionPath` | Critical | Process making external network calls executed from `/tmp`, `/var/tmp`, `~/Downloads`, `/Users/Shared`, or hidden dotfile path |
| `quarantinedBinary` | Warning | Outbound binary (or its `.app` bundle) still carries macOS `com.apple.quarantine` xattr |
| `freshlyDroppedBinary` | Warning | Unsigned/ad-hoc binary modified on disk < 10 minutes before making an outbound external connection |
| `cnameCloaking` | Warning/Critical | First-party domain silently CNAME-redirects to a tracked/telemetry/ad or malicious host in `ThreatIntelCatalog` |
| `vpnBypassLeak` | Warning | Opt-in: outbound external traffic left via a physical interface (`en0`/`en*`) while an active VPN tunnel (`utun*`/`ipsec*`) is up |
| `runtimeInjection` | Warning/Critical | Live process launched with `DYLD_INSERT_LIBRARIES`/`DYLD_*_PATH`, kernel `csops` reports `CS_VALID=0` on a statically signed binary, or `CS_DEBUGGED` set on an external flow |
| `firewallRuleMatch` | Info/Warning | Connection matched an active Firewall rule or was dropped |

### Which Mode on Which Network (`NetworkTrust`)
Off by default. With **Be stricter on Wi-Fi I don’t trust**, joining a Wi-Fi network that isn’t trusted changes the mode to the one chosen for that, unless the reader’s own is stricter already. Leaving it brings the reader’s own back.

- **Router-signature pinning:** Trusted Wi-Fi networks are pinned to the router's `SCDynamicStore` `NetworkSignature` (router IP and hardware MAC address, staying consistent across mesh APs sharing one router). Another Wi-Fi with the same name and a different router isn’t trusted, and trust works without the location permission.
- What was changed is remembered with the network it was for (`NetworkTrust.Held`), also over a relaunch. A mode the reader chooses in the meantime stands, and nothing is brought back.
- Between two networks nothing changes. So there is no moment of “Only watch” on the way from one café to the next.
- The network is the first cable or Wi-Fi that macOS lists, so a VPN doesn’t hide what it runs over.
- Four event-driven sources say when to look again (zero polling): `NWPathMonitor`, `SCDynamicStore` IPv4/IPv6 service notifications, Core WLAN when the name changes, and Core Location when the permission does. None of them runs before the setting is on or **Settings** is open.
- macOS tells the display name of a Wi-Fi network only to apps with Location permission. Without it, Ice still identifies and trusts the router by its signature; Ice never asks for a location and never logs a network name or MAC address.

### Firewall Evaluation Order (`FirewallRuleEngine`)
Addresses are compared as addresses (`NetworkAddress`), so an IPv4 address written as IPv6 is the same one. A Block finds its app by the bundle ID or the signature, whichever fits, so it also holds for helpers and after an update. An Allow needs both, and `ProcessProvenance.checkedSigning` makes sure that the signature is genuine and belongs to the code that runs.

1. Loopback (`127.0.0.0/8`, `::1`) is always allowed.
2. User-defined `FirewallRule`s are evaluated in priority order (first enabled, non-expired match wins; zero-allocation IPv4/IPv6 CIDR & wildcard domain matching).
3. `ThreatIntelCatalog` performs a single-table O(label-count) suffix lookup (`malicious > custom > trackers > telemetry > ads`).
4. In `.strictLockdown` mode, all remaining unmatched external connections are dropped while private LAN and Tailscale/CGNAT (`100.64.0.0/10`) traffic remains permitted.

### A Newer Ice (`AppUpdateFeed`, `UpdateDownload`, `UpdateManager`)
Ice looks for one when somebody chooses **Check for Updates…**, and once a day by itself, unless that is turned off in **Settings**. The first look is a day after the first launch. The next look is a day after the last try, with or without an answer, and one that comes while the Mac is offline waits until macOS says that it is online.

1. `latest.json` says version, build, size and SHA-256. `scripts/release.sh` writes it beside the disk image. Only HTTPS from Ice’s own address is followed, also after a redirect, and a download stops as soon as more comes than was announced.
2. The image is attached where nobody sees it. The app in it needs a higher build number, an extension of the same build, and Ice’s Developer ID signature on both, without `get-task-allow`. It is copied into a hidden folder in Applications, and the copy is checked again.
3. **Install and relaunch** checks it once more and lets the two change places in one step (`renamex_np` with `RENAME_SWAP`). Ice quits, writing what was waiting, and a helper that waits on a pipe opens the new one when the old process has ended. That one takes the old Ice away and has macOS replace the extension, which closes the connections that are open then.

---

## 6. Reading What Others Send

Everything in `Parsers/`, `Filter/` and `Sniffer/` reads bytes that a stranger chose, some of it as root. So:

- Lengths are checked before they are used, and every loop moves forward on every input.
- Every size has a limit: headers, bodies, header tables, streams per connection, unpacked data, waiting pieces of a stream.
- `FuzzTests` damages real examples of all 19 kinds of input, and what an agent may send. `swift test` does a short round, `ICE_FUZZ=200000` a long one.
- What is shown goes through `ReadableText`, which lays out JSON, XML, forms and headers, and shows anything else as bytes.

The local metrics server (`LocalTelemetryExporter`) reads requests, too. It listens on 127.0.0.1 only, but any web page can make the browser on this Mac ask there, under a name of its own that points to it. So a request that names a host has to name this Mac. Connections that ask for nothing are closed after 10 seconds, and a reader of `/events` that falls 8 MB behind is cut off.

---

## 7. Asking the Record: `ice-cli` and AI Agents

`ice-cli` is one program with two ways in: commands for a person or a script, and `ice-cli mcp` for an agent that speaks the Model Context Protocol. Both ask the same `RecordReader`, so they give the same answers.

```
ice-cli summary ──► CommandLineOptions ─┐                                    ┌─► Answer.text
                                        ├─► Question ─► RecordReader ─► Answer
ice-cli mcp ──────► AgentServer ────────┘                    │               └─► Answer.json
                                                             ▼
                                              FlowDatabase(reading:), ice.sqlite
```

- **Reading only.** `FlowDatabase(reading:)` opens the file with `SQLITE_OPEN_READONLY`. It makes no tables, upgrades nothing and creates no file. A record from another version of Ice is an error that says so. Where a sandbox allows no writing at all, SQLite can’t make the small file it shares with the app. If the write-ahead log is empty, the record is then opened as one that doesn’t change. If it isn’t, what is in there would be missing without a word, so the answer is an error.
- **Each question opens the record again** and closes it afterwards. So an agent that stays connected for days holds nothing, and a new version of Ice can upgrade its record.
- **The same words as the window.** `LineBoard` makes the lines and `Blame` decides what is worth a look, with what the person has called fine taken into account. Amounts for a day are added up by SQLite (`FlowDatabase+Questions.swift`), and only what has a warning is read as a whole connection.
- **Is Ice running?** `Recorder` asks the kernel who has the record open. In a sandbox that hides other processes, the answer is “unknown”, and not “no”.
- **Both ages of the protocol.** Since 2026-07-28 each request carries its version and `server/discover` tells what there is. Older clients begin with `initialize`. `AgentServer` answers both, takes a line and returns a line, and knows nothing about where they come from. That makes it testable, and `FuzzTests` sends it damaged ones.
- **What comes back.** Text and `structuredContent` hold the same JSON. Amounts are bytes, times carry their time zone, and `isAtLeast` marks what macOS didn’t count. An ID is the first 13 characters of the connection’s own where no other begins like that, and the whole one where one does: macOS gives more than half of all connections IDs that differ only at the end. Arguments that aren’t understood come back as an answer with `isError`, so that the agent can correct itself.

What an agent reads leaves this Mac if its model runs elsewhere. Ice can’t prevent that, so it says it where the setup is copied, and hands out what was said on connections only with `--contents`.
