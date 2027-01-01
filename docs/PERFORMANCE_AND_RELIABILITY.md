# Ice Backend Performance, Reliability & Zero-Interference Guarantees

This document records the architecture, non-interference invariants, backend optimizations, benchmark measurements, and live system verification results for Ice's network extension, `IceKit` core library, SQLite persistence layer, and desktop ingestion pipeline.

Sections 2 to 4 tell how it got here and describe the versions they name. [Section 5](#5-running-around-the-clock-v01017) describes the current one. Where they differ, section 5 and [ARCHITECTURE.md](ARCHITECTURE.md) are right.

---

## 1. Zero-Interference & Strict Opt-In Contract

Ice is engineered so that **observing your Mac's network never restricts, drops, breaks, or measurably slows down any application, VPN, P2P swarm, or WebRTC session** unless you explicitly opt in to blocking or TLS decryption.

| Subsystem | Default Behavior (Zero Opt-In) | Opt-In Trigger | Kernel / Network Impact When Idle |
| :--- | :--- | :--- | :--- |
| **Loopback (`127.0.0.0/8`, `::1/128`), Multicast (`224.0.0.0/4`, `ff00::/8`), Broadcast (`255.255.255.255/32`)** | Fast-allowed directly in kernel via `NEFilterSettings` | Never intercepted | **0 extension wakeups**, 0 IPC |
| **Firewall Enforcement (`IceFilterDataProvider`)** | `Observe Only` — firewall drop path is short-circuited completely | User switches to `Enforce Rules` or `Lockdown`, or adds a `Block` rule | **0 packets dropped** |
| **Inbound TCP & UDP (P2P peers, AirDrop, local servers)** | Immediate `NEFilterNewFlowVerdict.allow()` in `handleNewFlow` | Explicit inbound `Block` rule in Enforce/Lockdown mode | **0 data peeks**, native kernel wire speed |
| **Non-DNS UDP (WebRTC, STUN/ICE, P2P, BitTorrent uTP, QUIC, Tailscale/WireGuard, gaming)** | Immediate `NEFilterNewFlowVerdict.allow()` in `handleNewFlow` | Explicit `Block` rule in Enforce/Lockdown mode. **Names in HTTP/3** looks at the first datagrams to UDP 443 | **0 data peeks**, exact Cone-NAT preservation, ~27 µs LAN RTT |
| **Port 53 (DNS)** | Outbound query passes untouched (`filterOutbound: false`); up to 4 KB of the answer are read for `DNSCache`, then `.allow()` | Explicit `Block` rule | **0 ms outbound query delay** |
| **Outbound TCP (HTTPS, SSH, P2P, APIs)** | Inbound passes untouched (`filterInbound: false` — server-speaks-first safe); outbound bytes go on as soon as they were seen, until they name the server (TLS SNI / HTTP Host, nearly always the first piece), then `.allow()` | Rules enforced: the first bytes wait until the name is known and the rules were asked | **29.46 Gbps** bulk TCP throughput once the name is known (measured with `0.1.0/16`) |
| **Deep TLS Inspection (`NETransparentProxyManager` & `IceTransparentProxyProvider`)** | **Stopped & disabled** (`isEnabled = false`, `setTunnelNetworkSettings(nil)`) | `DeepInspectPolicy.hasActiveTargets == true` (globally enabled **and** ≥ 1 targeted app or domain) | **0 kernel NECP proxy rules**, 0 socket diversions |
| **Packet Sniffer (`PacketCaptureSession`)** | Stopped; defaults to active primary interface (`en0`) in passive `Managed` mode with `promiscuous = false` | User clicks **Record** (and separately selects `Monitor` mode if desired) | **0 `/dev/bpf` handles open**, Wi-Fi never touched |

---

## 2. Backend Optimizations Applied (up to `v0.1.0/14`)

### A. Kernel Hot Path (`IceNetworkExtension`)
1. **Non-Blocking Filter + Passive Kernel Statistics (`IceFilterDataProvider.swift`):**
   - Replaced continuous 64 KB inbound/outbound data peeking with immediate `.allow()` for all inbound and non-DNS UDP flows, and one-shot first-packet inspection for outbound TCP (outbound-only) and UDP/53 DNS (inbound-only).
   - Ongoing byte counters and flow close transitions arrive passively from the macOS kernel via `handle(_ report: NEFilterReport)` (`shouldReport = true`, `statisticsReportFrequency = .medium`).
   - Protocol parsing (`TLSClientHelloParser`, `DNSWireParser`, `HTTPStreamParser`) executes **outside** the `Mutex` so lock hold times stay sub-microsecond.
   - `shouldReport = true` is attached only to final `.allow()` verdicts (not temporary `.filterDataVerdict` peeks), eliminating `No current verdict available, cannot report flow closed` errors on refused/unreachable TCP connects; a 20 s background sweeper reaps any pending flow whose `connect()` failed before transferring 1 byte.
2. **O(1) Kernel-Safe Process Provenance Caching (`ProcessProvenanceResolver.swift`):**
   - Added a `Mutex`-protected cache keyed by the kernel-unique 32-byte `audit_token_t` (which embeds both `pid` and `pidversion`, preventing PID-reuse collisions) so repeated sockets from the same process perform **0 syscalls, 0 disk reads, and 0 `securityd` IPC calls**.
   - Added a secondary `(executablePath, mtime)` cache for code-signing (`SecStaticCodeCheckValidity`) and app bundle metadata so short-lived CLI spawns never re-verify signatures on disk.
3. **Coalesced XPC Event & Status Pipeline (`IPCServer.swift`):**
   - Converted `IceIPCServer` state to `Synchronization.Mutex`.
   - Eliminated synchronous `JSONEncoder` + `NSXPCConnection` status RPCs from `handleNewFlow` and `handle(_ report:)`; counter updates set a dirty bit flushed at ≤ 4 Hz on the background `flushQueue`, while state transitions (`filterActive`, `proxyActive`, `firewallMode`, `caConfigured`) dispatch immediately off the kernel callback thread.
   - Consecutive pure byte-delta `.flowUpdated` events for the same `flowID` within a 60 ms batch are merged before JSON encoding.
   - When no UI client is attached (`clients.isEmpty`), pure byte-delta ticks are dropped and the event ring is capped at 512 entries so the background daemon uses ~0% CPU.
4. **Low-Latency Opt-In TLS Relay (`IceTransparentProxyProvider.swift`):**
   - Strict opt-in gating (`DeepInspectPolicy.hasActiveTargets`) stops and disables `NETransparentProxyManager` whenever Deep Inspect is off or has zero targets.
   - Enabled `TCP_NODELAY` (`NWProtocolTCP.Options().noDelay = true`) on the loopback TLS listener, loopback client, and upstream `NWConnection` to eliminate 40–200 ms Nagle delayed-ACK stalls when Deep Inspect is active.
   - Fixed half-close (`SHUT_WR`) response draining on both TLS MITM and plaintext/bypassed passthrough paths, and bounded `pendingRequests` at 64 entries.

### B. Zero-Copy & Allocation-Free `IceKit` Parsers & Engines
- **`IPIntelligenceClassifier`:** Precompiles all IPv4 and IPv6 CIDR prefixes once at static initialization into flat `(network, mask)` integer arrays; classifies any IPv4 address with a single zero-allocation ASCII parse and bitwise `(addr & mask) == network` loop (**159.6× faster**).
- **`FirewallRuleEngine` & `AnomalyDetector`:** Zero-allocation strict dotted-quad IPv4 parser (`parseIPv4Fast`), zero-allocation `(UInt64, UInt64)` IPv6 CIDR matching, and zero-allocation ASCII case-insensitive suffix matching in `domainMatches`.
- **`ThreatIntelCatalog`:** Pre-merged single-table `builtInLookup` (`[String: ThreatListCategory]`) with clean-ASCII fast path that avoids redundant `.lowercased()`, `.trimmingCharacters()`, and suffix-array allocations.
- **`TLSClientHelloParser`:** Zero-copy `UnsafeRawBufferPointer` parsing (no `Array(data)` copy), 2-instruction branchless GREASE check `(val & 0x0F0F) == 0x0A0A && (val >> 8) == (val & 0xFF)`, and stack-LUT ASCII hex JA4 builder with zero `String(format:)` calls (**13.7× faster**).
- **`DNSWireParser`:** Zero-copy `UnsafeRawBufferPointer` parsing and stack-buffer `inet_ntop` for IPv6 RDATA (**7.5× faster**).
- **`HTTPStreamParser`:** Zero-allocation byte-level `looksLikeHTTPRequest`/`looksLikeHTTPResponse` (**33.3× faster**), static delimiter constants, zero-copy WebSocket frame unmasking, and `Substring` header parsing.
- **`PacketDecoder` & `OUIRegistry`:** Zero-copy L7 payload dispatch into `TLSClientHelloParser` / `DNSWireParser` / `HTTPStreamParser`, skipped empty IPv4 options `Data` allocation, and 17-byte stack-buffer `OUIRegistry.formatMAC` (**7.2× faster** end-to-end L2→L7 dissection).

### C. SQLite WAL & Desktop Ingestion (`FlowDatabase`, `IceStore`, `PacketSnifferStore`)
- **`FlowDatabase`:** Caches prepared `sqlite3_stmt` handles for `upsertFlows`, `fetchRecentFlows`, `recordBaselines`, `saveCodable`, and `loadCodable`; enables `temp_store = MEMORY`, `cache_size = -8000` (8 MB), `mmap_size = 67108864` (64 MB), and `wal_autocheckpoint = 1000`; adds zero-copy `Data(bytesNoCopy:)` decoding on reads, single-transaction batched `recordBaselines` (**28.1× faster**), indexed `pruneFlows` using `idx_flows_started_at`, and non-blocking `checkpointWAL()`.
- **`IceStore`:** Skips redundant `AnomalyDetector.analyze` calls on routine 1 Hz byte-delta ticks unless metadata changed, first bytes arrived, or the 100 KB upload-ratio threshold was crossed; bounds `detectedBeacons` and `observedDNSIPs` against multi-day memory growth; periodically prunes and checkpoints SQLite every 1,500 persisted writes.
- **`PacketSnifferStore`:** Offloads live `PacketDecoder.decode` + `PacketDescriber.summary` off `@MainActor` onto `@concurrent` worker threads with generation cancellation on `clear()`.

---

## 3. Release Benchmark Results (Before vs. After, `v0.1.0/14`)

Measured via `cd IceKit && swift test -c release --filter PerformanceBenchmarkTests` on Apple Silicon (macOS 27, Swift 6.4):

| Benchmark | Before (Release) | After (Release) | Per-Op After | Speedup |
| :--- | ---: | ---: | ---: | ---: |
| `IPIntelligenceClassifier.classify` (50,000 ops) | 533.22 ms | **3.34 ms** | `0.07 µs` | **159.6×** |
| `HTTPStreamParser.looksLikeHTTPRequest` (50,000 ops) | 8.98 ms | **0.27 ms** | `0.01 µs` | **33.3×** |
| `FlowDatabase` baselines insert (500 rows) | 10.66 ms | **0.38 ms** | `0.77 µs` | **28.1×** |
| `TLSClientHelloParser.parse` (10,000 handshakes) | 174.08 ms | **12.68 ms** | `1.27 µs` | **13.7×** |
| `DNSWireParser.parse` + `DNSCache.record` (10,000 ops) | 45.49 ms | **6.10 ms** | `0.61 µs` | **7.5×** |
| `PacketDecoder.decode` + `PacketDescriber` (10,000 L2–L7 frames) | 228.31 ms | **31.86 ms** | `3.19 µs` | **7.2×** |
| `FirewallRuleEngine.evaluate` (40 rules, 50,000 ops) | 3.41 ms | **1.69 ms** | `0.03 µs` | **2.0×** |
| `AnomalyDetector.analyze` (10,000 ops) | 9.02 ms | **5.48 ms** | `0.55 µs` | **1.65×** |
| `HTTPStreamParser.parseRequest` (5,000 ops) | 23.85 ms | **20.32 ms** | `4.06 µs` | **1.17×** |
| `DNSCache.domain(forIP:)` (50,000 ops) | 1.59 ms | **1.50 ms** | `0.03 µs` | **1.06×** |
| `FlowDatabase.pruneFlows` (1,000 → 500 rows) | 0.92 ms | **0.65 ms** | — | **1.42×** |
| **Total Benchmark Suite Wall Time** | **1,061 ms** | **115 ms** | — | **9.2×** |
| **8-Thread Concurrent Reliability Stress Test** | **33 ms** | **18 ms** | — | **1.8×** |

---

## 4. Full-Stack Resource & Memory Optimization (`v0.1.0/14` → `v0.1.0/16`)

Using macOS `vmmap --summary`, `heap -s`, `sample`, `top` (`IDLEW`), and `sqlite3` page/blob diagnostics on live traffic, every major CPU, RAM, GPU, disk, and energy hotspot across `Ice.app`, `IceNetworkExtension`, `IceKit`, and SQLite was profiled and eliminated across three measurement-driven passes:

### Optimizations Implemented
1. **Cache-Aligned Flat Slabs for 584k-Range Offline BGP/ASN Database (`OfflineASNDatabase.swift`):**
   - Packed IPv4 into 12-byte `RangeRecord`, IPv6 into Structure-of-Arrays (32-byte `RangeV6Bounds` + parallel 4-byte `rangesV6Meta`), 12-byte `ASNMeta` with packed 2-byte `countryRaw: UInt16`, and a single contiguous `orgUTF8Slab: ContiguousArray<UInt8>` (eliminating ~78,000 `Swift.StringStorage` heap allocations).
   - Replaced string-keyed deduplication with 64-bit integer `(asn << 16) | countryRaw` keys (eliminating ~1.17M startup `String` allocations), scoped IPv4 decompression so its 16 MB buffer frees before IPv6's 20 MB buffer allocates, exact-trimmed slab capacities, and released startup pages via `malloc_zone_pressure_relief`.
   - Cold `warmUp()` latency dropped **172 ms → 106 ms (-38%)** and resident ASN heap dropped **23.37 MB → ~14.0 MB (-40%)**.
2. **Transparent LZFSE Payload Compression & Selective FTS5 Indexing (`FlowDatabase.swift`):**
   - Added hardware-accelerated `COMPRESSION_LZFSE` framing (`"ICEZ"` + 4-byte LE uncompressed length, 100% backward-compatible with uncompressed rows) plus gentle background migration (`compressLegacyRowsBatch`) for existing databases.
   - Added `upsertFlows(_:ftsDirtyIDs:)` so routine byte-delta updates skip `flows_fts` delete+insert completely (eliminating `sqlite3VdbeExec` as the #1 CPU frame in `sample`).
   - Enabled `PRAGMA auto_vacuum = INCREMENTAL` with periodic `incremental_vacuum` + `optimizeFTS()`, and tightened SQLite page cache (`-2000` / 2 MB) and `mmap_size` (16 MB).
3. **Zero-Allocation `SwiftUI.Canvas` Charts, Isolated Subviews & Solid Scrollable Cards** *(v0.1.0/16; these views have since been replaced, see [The one-line interface](#the-one-line-interface)):*
   - Replaced 480-mark 1 Hz `Swift Charts` live throughput charts with smooth cubic-Bézier `SwiftUI.Canvas` (`rendersAsynchronously: false`), eliminating **27.19 MB** of `SwiftUI.AnyTrackedValue` dictionaries (-86%).
   - Extracted `MainSidebarView` and `MainToolbarPills` out of `MainWindowView.body` with cached scalar counts (`appCount`, `domainCount`, `flaggedFlowCount`, `decryptedExchangeCount`) so live updates never re-evaluate `NavigationSplitView` or macOS toolbar `HostPreferencesWriter`.
   - Replaced 10 scrolling `.regularMaterial` Liquid Glass backdrop cards with native `Color(nsColor: .controlBackgroundColor)` and removed 120fps `.contentTransition(.numericText())` digit morphing on 1 Hz KPI cards, slashing `owned unmapped (graphics)` dirty memory from **130.1 MB → 2.1 MB (-98.4%)**.
   - Replaced Foundation/ICU `ByteCountFormatStyle` and `Date.formatted` on hot UI paths (`IceFormatters`) with zero-ICU pure Swift / `localtime_r` formatters (~50× faster, zero ICU heap churn).
4. **Off-`MainActor` 1 Hz Heartbeat & True Occlusion Awareness (`IceStore.swift`):**
   - Moved the 1,500-flow aggregation & sorting pass (`computeDerivedSnapshots`) off `MainActor`, synchronized publication onto the single 1 Hz heartbeat, and equality-guarded all published collections (`@Observable` skips no-op invalidations).
   - Fixed `hasVisibleWindow` to check `window.level == .normal && window.occlusionState.contains(.visible)` (excluding the always-visible `NSStatusBarWindow`), skipping all UI aggregations and SwiftUI array updates while hidden/occluded and syncing immediately on `didChangeOcclusionStateNotification` / `didBecomeKeyNotification` / Menu Bar open.
   - Added O(1) `AppIconCache` fast-path lookup before bundle parsing (bounded at 256 icons).
5. **Event-Driven Zero-Idle-Wakeup XPC & Full Lifecycle Coalescing (`IPCServer.swift`, `ProcessProvenanceResolver.swift`):**
   - Replaced the permanently repeating 60 ms `DispatchSourceTimer` (16.6 wakeups/sec when idle) with an event-driven one-shot coalescing timer (**0–1 idle wakeups** in `top`).
   - Upgraded `coalesceEventBatch` to fold `.flowUpdated` and `.flowClosed` directly into `.flowStarted` for short-lived flows completing inside the same 60 ms window, throttled status broadcasts to ≤ 1 Hz, and replaced `String(format:)` CDHash formatting with a hex LUT.

### Measured Before vs. After (`v0.1.0/14` vs. `v0.1.0/16` Release)

| Resource / Metric | Before (`v0.1.0/14`) | After (`v0.1.0/16`) | Improvement |
| :--- | ---: | ---: | ---: |
| **`Ice.app` Live Malloc Heap (`heap -s`)** | `138.6 MB` (`913,111` nodes) | **`74.8 MB`** (`503,905` nodes) | **-46% RAM / -45% objects** |
| **`Ice.app` Total Dirty Memory (`vmmap`)** | `322.2 MB` footprint (`367.8 MB` v15) | **`189.9 MB`** total dirty (`122 MB` hidden) | **-41% visible / -62% hidden** |
| **`Ice.app` Graphics Dirty (`owned unmapped`)** | `130.1 MB` (10 material backdrops) | **`2.1 MB`** | **-98.4%** |
| **`SwiftUI.AnyTrackedValue` Heap Churn** | `27.19 MB` (`25,406` nodes) | **`3.76 MB`** (`5,091` nodes) | **-86%** |
| **`Swift.StringStorage` Heap** | `7.96 MB` (`78,000+` nodes) | **`< 0.8 MB`** | **-90%+** |
| **`Ice.app` Idle Wakeups (`top IDLEW`)** | `24–28` | **`0`** | **-100%** |
| **`Ice.app` Steady CPU (Visible / Hidden)** | `8.1%` / `~8%` | **`4.5–8.8%`** visible / **`0.0–3.0%`** hidden | **Up to -70% background CPU** |
| **`IceNetworkExtension` CPU / RAM / Idle Wakeups** | `0.1%` / `20.5 MB` / `16.6/s` | **`0.0%`** / **`8.4–9.3 MB`** / **`0–1`** (3h+ soak) | **-59% RAM, 0% CPU, 0 wakeups** |
| **`OfflineASNDatabase` Cold `warmUp()`** | `172 ms` | **`106 ms`** | **-38% startup time** |
| **SQLite `ice.sqlite` Disk Footprint** | `32.0 MB` (`8,202` pages, `3,400` dead) | **`14.0 MB`** (`3,565` pages, **`0` dead**, 100% LZFSE) | **-56% disk, 0% wasted pages** |

### The one-line interface

The dashboard views measured above were replaced by a single list whose rows open into a connection. The principles stayed, the code behind them changed:

- **Folding happens off `MainActor`.** `Explorer.fold` turns the flow buffer into a `LineBoard` on the concurrent executor. The result is published only when it differs from what is on screen.
- **The heartbeat stops by itself.** `IceStore.keepBeat()` ticks once a second only while the window or the menu bar panel is visible. Section 5 says what it does the rest of the time. The next event starts it again. The packet recorder’s own one-second timer is gone.
- **Waveforms are two shapes each.** There are no charts, materials, or per-bar views. Since `/29` the system moves them, see section 5.

Measured on a Release build of **Ice Dev** (`0.1.0/16`), 30 seconds per row. Ice Dev has no extension, so its traffic comes from the local monitor. Compare with the table above with that in mind.

| Metric | Result |
| :--- | ---: |
| CPU, window visible, this Mac’s own traffic | `1.8%` |
| CPU, window visible, constant made-up traffic | `4.6%` |
| CPU, window closed, this Mac’s own traffic | `0.8%` |
| CPU and idle wakeups, window closed, no traffic | `0.0%` and `0` |
| Live heap (`heap -s`), this Mac’s own traffic | `29.8 MB` (`109,000` nodes) |

### A day of history

Ice used to keep 5,000 rows. About half were name lookups, so on a busy Mac they covered one to three hours. It now keeps **25,000 connections**, plus the lookups that led to them. Lookups that led nowhere are forgotten after an hour, unless they were blocked or flagged. Anything worth a look stays for a week, with its lookup. Three things had to change for that to stay cheap:

- **Search entries share their connection’s row number** (`FlowDatabase.index`). Replacing an entry used to read through the whole index.
- **Programs are stored once in memory.** 5,121 connections came from 393 distinct processes, each with its own copy.
- **`LineBoard` sorts positions instead of connections, changes groups in place, and names each program and place once.** A long history is also folded less often, so it stays within about a fiftieth of one core.

An existing database is upgraded the first time it is opened (`250 ms` for 5,100 rows).

| Metric | Before | After |
| :--- | ---: | ---: |
| 300 writes with search index, 41,000 rows | `1,896 ms` | `19 ms` (23,000 rows) |
| 300 writes with search index, 5,100 rows | `196 ms` | `18 ms` |
| Folding the list, 41,000 rows | `210 ms` | `40 ms` |
| Loading a day (22,600 rows) into memory | | `427 ms`, `51 MB` |
| **Ice Dev** showing a full day (25,000 connections), CPU | | `2.5%` |
| **Ice Dev** showing a full day, live heap | | `84 MB`, back to `36 MB` on the last 5 minutes |
| Database size with a full day | `12 MB` (5,100 rows) | `46 MB` (22,600 rows) |

### A week from hourly totals

"Last week" is drawn from `hourly_totals`. The connections still in the database only decide what a line opens, so nothing is counted twice. Bars cover whole hours, because the totals know nothing finer.

- **Bytes count in the hour they moved.** They used to be added when a connection closed, all in the hour it began. Connections still open at quit were never counted.
- **A connection that is still talking stays in memory and in the database**, however many newer ones there are. It used to drop out after 1,500 newer ones, and the rest of its bytes were lost.
- **A burst is written down completely.** Everything the extension kept while Ice was closed arrives at once, and memory holds 1,500 connections. Of 4,000 that had already ended, 2,500 left memory before the write three seconds later and were never recorded. They now wait for that write, or for the one when Ice quits, and a write that fails is tried again with the next one. The dev copy shows it with `-demo-scenario burst`.
- **A long block list no longer holds up the window.** Reading 170,000 lines took 0.74 s on the main thread and now happens beside it.
- **`LineBoard` adds up per app and place first**, by row number, and compares names only once for each.
- **Only the last two hours are read again** while the week is on screen (`1 ms`).

Measured with made-up data at three to four times the pace of a busy Mac: 101,000 hourly rows and 25,000 connections.

| Metric | Result |
| :--- | ---: |
| Reading a week of totals | `36 ms` |
| Folding the week | `67 ms`, off the main thread |
| Opening one app in it | `29 ms` |
| **Ice Dev** showing the week, CPU and live heap | `3.3%`, `105 MB` (a day: `2.6%`, `85 MB`) |
| 300 writes with search index and totals, 27,000 rows | `22 ms` |
| Upgrading a real database (5,200 rows, 2,700 totals), once | `350 ms` |

---

## 5. Running Around the Clock (`v0.1.0/17` to `/29`)

Everything was gone through once more with one question: what does it cost to have Ice on all day, and what goes wrong when it runs for weeks? The single operations were already fast. What was left was in redraws, wakeups, writes, and memory that was never given back.

### What it costs now

Release builds of **Ice Dev** on the same Mac, before (`ee7a2cb`) and after. Ice Dev has no extension, so its traffic is made up (constant, more than a busy Mac has) or comes from the local monitor.

| Situation | CPU | Wakeups per second | Memory |
| :--- | ---: | ---: | ---: |
| No window, this Mac’s own traffic | `0.33%` → **`0.12%`** | `1.1` → **`0.7`** | `48.5 MB` → **`37 MB`** |
| No window, constant made-up traffic | `4.5%` → **`1.1%`** | `9.7` → **`3–5`** | `82 MB` → **`46–61 MB`** |
| Window open, constant made-up traffic | `5.3%` → **`2.9%`** | `14` → **`10`** | `200 MB` → **`173–194 MB`** |
| Window open, this Mac’s own traffic | `1.5%` → `1.5%` | not compared | `165–227 MB` → **`119–165 MB`** |

With the extension on, in `/Applications`, no window open, about 40 connections a minute, over a minute each. The memory is that of a short run: `/27` had been on for longer than `/28`, so the two don’t compare.

| | CPU, `/27` | CPU, `/28` | Memory, `/28` |
| :--- | ---: | ---: | ---: |
| App | `0.59%` | `0.54–0.64%` | `23 MB` |
| App, without the number in the menu bar | | `0.47%` | |
| Extension | `0.12%` | `0.11%` | `8 MB` |

The number costs Ice itself little (`1.3` wakeups a second with it, `0.8` without). Most of its price is paid by the system, which draws it. What did take half of Ice’s work with no window open was a search through all 1,500 connections for warnings, for every batch of events. Since then only what changed is looked at. In Ice Dev, with constant made-up traffic, no window and no number: `0.59%` → **`0.30%`** CPU, 24 → **10** million instructions a second.

Instructions fell further than CPU time: from 0.14 to 0.05 billion a second with the window open, from 0.11 to 0.02 without one. Starting takes 0.5 s of CPU time (0.67 to 0.98 s before).

What an average hides are the peaks. `scripts/app-check/run.sh` puts the app’s stores under load. It was written during this work, so its first column is an earlier state of the same work and not `ee7a2cb`:

| Load | First run | Now |
| :--- | ---: | ---: |
| Longest pause while 10,000 packets a second come in | `36 ms` | **`4–16 ms`** |
| Memory while recording them | `226 MB` | **`18–42 MB`** |
| Memory after 20,000 connections with 480 MB of answers | `634 MB` | **`about 100 MB`**, at most `108–150 MB` on the way |
| Longest pause during them | `81 ms` | **`4–10 ms`** |
| Opening a recording with 400,000 packets | | **`61 ms`**, longest pause `9 ms` |

Opening the list of networks (584,893 ranges) took `171 ms` when it was unpacked at every start, and takes `0.26 ms` now that it is mapped.

### What changed

- **Nothing is drawn or counted for a window nobody sees.** The extension hears whether somebody looks. It sends events every 60 ms then, once a second otherwise, and every 10 seconds to disk while the app is closed.
- **The menu bar item is drawn only when its text differs, and it never changes its width.** One redraw costs about 15 ms per screen in a system process that no profile of Ice shows.
- **What was said on a connection is written once.** It used to be written again with every change of the connection. It has a table of its own now, and is read when somebody opens the connection.
- **Peaks are avoided, not cleaned up.** The allocator keeps pages that were used once, so the highest peak is what Ice occupies from then on. What was said is written as soon as 8 MB wait. A packet in the list is an object, so copying the list copies pointers.
- **The list of networks is mapped, not loaded.** Only the pages that are asked for take up memory, and the system can have them back.
- **Every cache is a `RecentTable`.** A full one gives up a quarter. It used to be emptied, which made every app slow at the same moment.
- **The record has a size limit** (2 GB, next to the 25,000 connections), and says from when on it is complete.

### What waits for an event now

Every timer and loop was looked at again for `/28`. Three still asked instead of waiting:

| What | Before | Now |
| :--- | :--- | :--- |
| Recording packets on a quiet network | Woke 4 times a second to look | Sleeps until the kernel has packets (`Doorbell`, a `kqueue`), or somebody presses **Stop**. No wakeups in 24 seconds without a packet, and **Stop** takes `0.13 s` |
| Finding the extension again after it was gone | Tried again and again, up to a minute apart | The extension says when it has started (`ReadySignal`). One retry after a second covers a lost connection |
| The beat with no window open | Every second after something moved | Every 5 seconds, only for the number in the menu bar, and not at all without it. A question ends at its exact time |

Three stay, because there is no event: how much other programs move without the extension, changing Wi-Fi channels by the clock, and the beat of an open window, whose time axis moves by itself.

### What motion costs

Since `/29` everything that changes moves there. That is only worth it if it stays cheap, so the graphs were tried in three ways first. Ice Dev, window open, constant made-up traffic, eight lines:

| The graphs | Ice, CPU | Window server, CPU |
| :--- | ---: | ---: |
| Jump once a second, as before | `3%` | `2%` |
| Animated by SwiftUI | `27%` | `25%` |
| Handed to Core Animation, at most 60 frames a second (`MovingBars`) | `3%` | `5–6%` |

Eight amounts whose digits roll every second took `40%`, so amounts just change.

Before and after with the same scripted traffic, eight apps that talk every second, ten seconds each, twice:

| | Before | Now |
| :--- | ---: | ---: |
| The list, CPU | `2.3%` | **`1.5%`** |
| The list, wakeups per second | `10` | **`4.5`** |
| One open connection that goes on, CPU | `3.2–3.5%` | `3.9%` |
| The window server meanwhile, list / open connection | `2%` / `2%` | `6%` / `8%` |

The list got cheaper because a line no longer draws a picture of its own, which also keeps memory low: `55 MB` instead of `190 MB` after half a minute in Ice Dev. The price is paid by the window server, for a quarter of each second, and only while the window can be seen. Without a window nothing changed.

Installed, with the extension and this Mac’s own traffic (`/29`): `0.3–0.7%` with no window, `2–5%` with the window open, 55 to 65 MB. Of the main thread’s work with the window open, the moving graphs are about 3%. The largest part is the number in the menu bar.

### What a question costs

`ice-cli`, and the same tool as the server for an AI agent (`ice-cli mcp`), Release, on a made-up record with 50,000 connections. That is twice what Ice keeps.

| Question | Time | Memory at most |
| :--- | ---: | ---: |
| `status` | `0.07 s` | `12 MB` |
| `summary`, a day | `0.12 s` | `31 MB` |
| `summary`, a week | `0.12 s` | `34 MB` |
| `connections`, a day | `0.08 s` | `12 MB` |
| `connections` with a search | `0.97 s` | `12 MB` |

- A summary first read every connection: 1.5 s, and 174 MB stayed with the server. SQLite adds the amounts up now, and only what has a warning is read as a whole.
- The server begins with 2.3 MB and keeps 25 MB after its first question. Between questions it waits for input: no processor time and no wakeups in 5 seconds.
- A search looks at each connection of the day, because its words can be in names that the index doesn’t have. That is why it takes longer.
- The app and the extension do nothing for it. An agent that asks a lot costs its own process only.

### What was wrong and is fixed

| What happened | Why |
| :--- | :--- |
| A blocked name got through when the app cut its first bytes in two | Only the first piece was read |
| Any program of the user could speak to the extension as Ice, or attach a debugger to it | Peers were looked up by process ID, a signature that only named Ice’s bundle ID was enough, and Release builds carried `get-task-allow` |
| Events could be lost when the app was slow or closed at the wrong moment | Nobody confirmed them |
| A web page could have read the metrics server through a name that points to this Mac | The `Host` was not checked |
| Switching the metrics server off and on quickly could end in “Address already in use” | The new one started before the old one had let go of the port |
| Ice crashed on a gRPC field with a certain negative number | `abs(Int64.min)` |
| A single `=`, `&` or `|` in the packet filter froze the window | The loop didn’t move on |
| Saving a recording with impossible timestamps crashed Ice | The seconds didn’t fit into the file’s 32 bits |
| Without the extension the rate was up to ten times too high | The bytes between two looks, several seconds, were counted as one second’s |
| “Database is locked” when `ice-cli` and Ice opened the record at the same time | Waiting was only switched on after the first statement |
| **Launched without a window, Ice did nothing.** It recorded nothing and didn’t connect to its extension until somebody opened the window | The window started the store. The launch of the app does now |
| The app couldn’t reach its extension after an update | The build number was in several places, and one was forgotten. There is one place now, and `install.sh` refuses a build that doesn’t agree with itself |
| While rules were enforced, a program that sent its first bytes in more than about 250 small writes waited forever | Held bytes fill the send buffer, and each write takes a whole buffer of the kernel. They are let go after a quarter of a second now, and the rules are still asked before the last piece leaves |
| With **Read what’s inside** on, about one connection in 4,000 broke when many opened at the same moment | Ice needs a port of its own for each of them, and macOS sometimes gives out one that is taken. Ice asks for another now, up to three times |
| **Be stricter on networks I don’t trust** never did anything | macOS tells the name of a Wi-Fi network only with the location permission, and Ice never asked for it. Once it had the name, it would have gone to “Only watch” on every trusted network, and turned off the reader’s own blocking. Both are fixed |
| Another server on TCP port 53 was held up, even while only watching | Ice waited for the rest of an answer that wasn’t one |
| Every connection Ice reads along with counted twice | The filter reported it, and so did the part that reads |
| “Through Wi-Fi” on connections that went over a cable or a VPN, and warnings about a VPN bypass that wasn’t one | macOS often doesn’t know the local address when a connection opens, and Ice guessed |
| Recording one connection recorded nothing on a Mac with a cable | It always listened to Wi-Fi |
| Each start left a second row for every open connection, marked as open for good | The scan for the time without an extension ran until the extension answered, and nobody closed its rows |
| “Got nothing back” about a connection that did | macOS says 0 when the program ends in the same moment. Ice says that it wasn’t counted |
| **With reading on, some programs couldn’t reach a site at all** on networks where IPv6 is there but leads nowhere | Ice told the program that it was connected before it had tried the server. Programs try two addresses at once and take the one that answers, so they stayed on the dead one. Ice reaches the server first now |
| **On a new Mac the certificate couldn’t be trusted**, so nothing encrypted could be read | macOS 27 no longer takes that change from a program without a window. It asks the reader itself now. A program that runs as root needs the certificate sent along, and gets it |
| Ice ran twice after it was opened on the disk image and then in Applications | Nothing looked for the other one. The one opened last goes on alone |
| Recording packets after a connection was over showed nothing | Ice waited for the same address, and the next connection seldom goes there. It follows the site now |
| “Reached it” about connections that never came about | macOS doesn’t say whether one did. Where nothing moved, Ice says “tried to reach” |
| “This one started before that” about HTTP/3, which Ice can’t read | Ice took every unread connection for an older one |
| `ice-cli status` said that Ice was reading along after the last app was taken off the list | It asked for the switch, and not for what is on the list |
| After a damaged record had to start over, `ice-cli status` said “Only watch” while a rule blocked | A new record doesn’t have the settings yet. Ice took them from the files beside it, and `ice-cli` didn’t. Both do now |
| Settings and `ice-cli status` said that Ice reads along after somebody had stopped that in System Settings | They asked for Ice’s own switch, and not for what macOS had said. The sentences about this were also on another page than the switch |
| Only the closed folder around them kept the record, the rules and, for a moment, the certificate key from other users | Files were created with the usual permissions. They are closed themselves now, older ones when Ice starts |

### What didn’t get faster

The benchmarks of section 3 are where they were, and some are slightly slower, because they do more: rules compare addresses as addresses, and what was said on a connection goes into a table of its own.

| Benchmark (Release, per operation) | Before | After |
| :--- | ---: | ---: |
| `IPIntelligenceClassifier.classify` | `0.06 µs` | `0.06 µs` |
| `FirewallRuleEngine.evaluate`, 40 rules | `0.03 µs` | `0.08 µs` |
| `TLSClientHelloParser.parse` | `1.25 µs` | `1.20 µs` |
| `DNSWireParser.parse` + `DNSCache.record` | `0.66 µs` | `0.67 µs` |
| `DNSCache.domain(forIP:)` | `0.04 µs` | `0.06 µs` |
| `HTTPStreamParser.parseRequest` | `3.8 µs` | `3.8 µs` |
| `AnomalyDetector.analyze` | `1.17 µs` | `1.20 µs` |
| `PacketDecoder.decode` + `PacketDescriber` | `3.1 µs` | `3.1 µs` |
| `FlowDatabase.upsertFlows`, per connection | `47.8 µs` | `52.2 µs` |
| `FlowDatabase.fetchRecentFlows`, per connection | `11.6 µs` | `14.6 µs` |
| `FlowDatabase.pruneFlows`, 500 rows | `1.7 ms` | `2.0–2.3 ms` |

### How it was tested

- 400 tests in 43 suites, in Debug and Release, and with the thread and address sanitizers. No reports.
- 3.6 million damaged inputs for the first 18 kinds of input Ice reads. Since what agents ask was added, 20,000 for each of the 19, and as many for the server they talk to. Nothing stopped or hung.
- The app’s stores under load (`scripts/app-check`), 62 checks.
- `ice-cli mcp` with the official MCP Inspector, in the protocol of 2026-07-28 and in the older one, with Claude Code, and in a sandbox that allows no writing. All on made-up traffic.
- Everything that moves was filmed at 60 frames a second and looked at frame by frame, also with reduced motion and in light mode.
- Every screen in Ice Dev, with made-up traffic. The menu bar item had one position and one width in 240 readings over 25 seconds.
- The installed app and extension on a real network: section 6. Most of the last faults in the table above only showed there.

**Not tested:** the prompt for the location permission, and with it the name of a real Wi-Fi network. The test Mac below has none.

---

## 6. Live System Verification (`/Applications/Ice.app` Release)

On macOS 27, on a Mac with a cable, Wi-Fi and a VPN, with the extension `[activated enabled]`. The row says with which build, where it wasn’t `0.1.0/27`. Only connections of our own test programs were looked at.

### The network goes on

| What was done | Result |
| :--- | :--- |
| 20 connections where the server speaks first | All answered, median `0.25 ms` (`/25`) |
| 100 MB over the local network | `32 Gbit/s`, every byte arrived (`/25`) and was recorded (`/21`) |
| 500 UDP packets there and back | None lost, p50 `34 µs`, p99 `56 µs` (`/25`) |
| 5 refused connections | Refused at once (`/25`) |
| One UDP socket to two STUN servers | The same public address, so nothing changes the way out (`/25`) |
| Every update from `/17` to `/29`, while everything was running | The new extension took over without a question, and the record was kept |
| The app ended with `kill -9`, then 33 connections | All 33 in the record after the next start (`/19`) |

### A rule can’t be walked around

With a rule for `example.org`:

| What was tried | Result |
| :--- | :--- |
| HTTPS, plain HTTP, a subdomain, the name on another address | Blocked. Other names on the same address went through |
| The TLS greeting in 1, 7 and 300 pieces | Blocked (`/28`) |
| 1 to 100 bytes at a time, so that the bytes are let go after a quarter of a second | The server never had all of it, at most 1,547 of 1,548 bytes (`/28`) |
| A plain request in pieces, for longer than that | The server never had all of it, at most 42 of 43 bytes (`/28`) |
| The name in an app that Ice reads along with | Blocked, and recorded as blocked |
| Allowed names, in all of these ways | Answered, a whole greeting after `0.04 s`. Held bytes wait a quarter of a second at most (`/28`) |
| **Ask about new ones**, no answer | The connection went on after `8.1 s` (`/23`) |
| The same, with “Allow once”, and with the mode changed meanwhile | It went on at once (`/23`) |

### Only Ice talks to Ice

| What was tried | Result |
| :--- | :--- |
| A program with Ice’s bundle ID and a signature of its own | macOS dropped its messages (`/18`) |
| A debugger on the installed Ice | Refused (`/18`) |

### Reading along and recording

| What was done | Result |
| :--- | :--- |
| 50 MB down and 5 MB up, in an app that Ice reads | The same checksum as without Ice, and the exact bytes in the record |
| 60 requests at once | All answered (`/21`) |
| Servers with a self-signed, an expired and a wrong certificate | Refused, as without Ice |
| Rows per read connection | One for each of 17. It was two for each of 46 before (`/25`) |
| 100 pings, recorded with a filter | 200 packets, all of 242 bytes. Pings to another address stayed out (`/23`). The same number again with the reader that waits for the kernel (`/28`) |
| 150 MB in 1.6 seconds, recorded | 120,175 packets, none dropped, the extension stayed at 45 MB (`/23`) |
| One connection recorded | 12,400 packets on the network it used, and the capture was closed with **Stop** (`/25`) |

### A Mac that never had Ice

The download itself, on a virtual Mac with macOS 27.3 that was set up for this and put back to new for each round. It is the only way to see the first launch.

| What was done | Result |
| :--- | :--- |
| Downloaded with Safari and opened | macOS says that Apple checked it. On the disk image, Ice asks to be moved to Applications |
| **Turn on**, the switch, the password, **Allow** | Ice’s button leads to the switch, the page goes on by itself, and its window comes back to the front |
| The certificate, declined and then accepted | Declining changes nothing. Then it is trusted, for websites only, also after a restart, and by programs that run as root |
| A site read with `curl`, where IPv6 leads nowhere | Answered over IPv4, and the request is in the window |
| A server that refuses, in a program that is read | Refused at once, as without Ice |
| A blocked program that is read as well | Its server saw no connection |
| A blocked name inside a connection to another address | The server got 0 bytes |
| 11 connections of all these kinds | 11 rows, each in the right state |
| The Mac restarted | Ice is back, with its record, its rules and without the setup page |
| The app quit, or ended with `kill -9` | 4 of 4 open connections stayed, and none of 155 new ones failed |
| Ice moved to the Trash | macOS promised to remove the extension and kept it, also after two restarts, and it still blocked. **Delete Extension** in System Settings removed it at once |
| The extension ended with `kill -9` | macOS closed the open connections. New ones failed for about half a second, 5 seconds later. That was measured with plain sockets and nothing blocked. See `0.1.4/43` below for the rest |
| Updated from 0.1.0 (34) to 0.1.1 (35) | macOS took the new extension without a question, and the rule went on. It closed 3 of 3 open connections when it changed them |
| **Remove Ice**, and no password for macOS (`0.1.1/35`) | Nothing changed. The rule blocked while macOS asked, after it, and with the app closed. The extension had its files back |
| **Remove Ice**, with every password (`0.1.1/35`) | 3 of 3 open connections stayed, and none of 277 new ones failed. The extension, its files, the filter, the certificate with its trust, `ice-cli` and the login item were gone, the app and its record in the Trash. macOS keeps the extension’s own file until the next restart, and an empty file for the settings |
| **Remove Ice** while a site is blocked and read, and no password for the certificate (`0.1.1/36`) | The extension was gone, the site answered with its own certificate again, and Ice said what was left. The next try took the rest |
| **Remove Ice** where it was never turned on, and where the extension was deleted in System Settings before (`0.1.1/38`) | Gone, and macOS asked for no password. In the second case the extension’s own folder stays, because only the extension could delete it |
| The same again as with `/36`, with connections open (`0.1.1/38`) | The second try didn’t ask about the extension again. 3 of 3 open connections stayed, and none of 413 new ones failed |
| Seven and a half minutes with a part of macOS that calls iCloud every 64 seconds (`0.1.1/36`) | 4 connections with the hint, no exclamation mark, nothing to look at. In 0.1.0 the mark was there for it |
| Updated by hand from 0.1.1 (38) to 0.1.2 | The certificate’s key moved from its file to the Keychain, and the file was gone. Same certificate, still trusted, and the rule went on |
| Updated with **Install and relaunch** (0.1.2) | There was an Ice in Applications all the time, and it was closed for less than 0.1 seconds. The next launch took the old one away |
| An update with one byte changed, one signed by nobody, and one with a file added under Ice’s own signature, the last two with a checksum that fits | All three refused, and nothing was left in Applications |
| Everything from one app blocked: the app, a helper inside it, the app signed under another name, updated, and copied elsewhere | All refused. Another program went through |
| Only what is allowed, and only Apple’s `curl` is: a program that says it is `curl`, and the same after it put the real one in its place or deleted its own file | `curl` answered after 13 ms. All of the others were refused |
| A blocked name in a greeting cut into pieces of 2, 7, 60 and 80 bytes, on ports 443 and 53 | The server got no complete greeting in any of them |
| The extension ended with `kill -9` while Ice reads along | Reading was back a second later. 0.1.1 could stay without it |
| A program that uses HTTP/3, with **Read HTTP/3 as HTTP/2** | It went on over HTTP/2 without a pause, and was read. One that wasn’t chosen stayed on HTTP/3 |
| The filter turned off in System Settings, Ice updated, and the filter turned on again | It stayed off. Ice found open connections by itself and said what it misses, also in `ice-cli`. When it was turned on again, macOS took the extension that belongs to the new version |
| The extension ended with `kill -9` while an address is blocked, 2 times with each kind of networking (`0.1.4/43`) | macOS has no filter for 5 seconds. A program with plain sockets reached the blocked address in that time, then nothing at all for 0.6 seconds, and after that the rule held again. A program with Apple’s networking couldn’t connect to anything for 5.8 seconds, and never reached the blocked address |
| The Mac restarted while two programs try a blocked and an open address from before the login on (`0.1.4/43`) | 1,531 rounds in the first minute. The blocked address never answered |
| Updated from 0.1.3 (42) to 0.1.4 (43) by Ice itself, while the same two programs go on | Nothing connected for 0.1 seconds, and for 0.3 seconds after that nothing was blocked: macOS has no filter while it changes the extension. The new one had its rules from its first connection on. The rule, the record and the settings stayed |
| **Remove Ice** (0.1.2), and installed again | Nothing of it was left in System Settings, and the key was gone from the Keychain: the next Ice made a new certificate |

---

## 7. Reproducing Tests & Benchmarks

```bash
cd IceKit

# All tests, as they ship. Release needs the extra flag, because the tests look inside the library.
swift test -c release -Xswiftc -enable-testing

# Only the benchmarks and the concurrency stress test
swift test -c release -Xswiftc -enable-testing --filter PerformanceBenchmarkTests

# More damaged input, from another starting point
ICE_FUZZ=200000 ICE_FUZZ_SEED=7 swift test -c release -Xswiftc -enable-testing --filter FuzzTests

# Data races and memory errors
swift test --sanitize thread  --scratch-path /tmp/ice-tsan
swift test --sanitize address --scratch-path /tmp/ice-asan

# The command line tool
swift build -c release --product ice-cli && .build/release/ice-cli summary --since 24h

# The app's own stores under load. Quit Ice Dev first
cd .. && ./scripts/app-check/run.sh

# Build, sign, verify, and install Ice in /Applications
./scripts/install.sh Release
```
