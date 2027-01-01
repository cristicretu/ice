import Foundation

/// Curated offline-first threat, tracker, telemetry, and ad domain intelligence
/// plus fast O(labels) suffix lookup and standard hosts-file / domain-list importer.
public enum ThreatIntelCatalog {
    public static let builtInDomains: [ThreatListCategory: Set<String>] = [
        .trackers: [
            "doubleclick.net",
            "google-analytics.com",
            "googletagmanager.com",
            "mixpanel.com",
            "amplitude.com",
            "segment.io",
            "segment.com",
            "hotjar.com",
            "fullstory.com",
            "heap.io",
            "heapanalytics.com",
            "mouseflow.com",
            "clarity.ms",
            "posthog.com",
            "branch.io",
            "appsflyer.com",
            "adjust.com",
            "braze.com",
            "scorecardresearch.com",
            "quantserve.com",
            "newrelic.com",
            "nr-data.net",
            "kissmetrics.com",
            "logrocket.com",
            "logrocket.io",
            "smartlook.com",
            "luckyorange.com",
            "crazyegg.com",
            "inspectlet.com",
            "chartbeat.com",
            "chartbeat.net",
            "parsely.com",
            "omtrdc.net",
            "2o7.net",
            "demdex.net",
            "everesttech.net",
            "krxd.net",
            "bluekai.com",
            "exelator.com",
            "rlcdn.com",
            "liveramp.com",
            "tapad.com",
            "lotame.com",
            "crwdcntrl.net",
            "agkn.com",
            "narrative.io",
            "singular.net",
            "kochava.com",
            "tenjin.com",
            "leanplum.com",
            "clevertap.com",
            "flurry.com",
            "localytics.com",
            "mparticle.com",
            "tealiumiq.com",
            "tiqcdn.com",
            "ensighten.com",
            "rudderlabs.com",
            "snowplowanalytics.com",
            "woopra.com",
            "statcounter.com",
            "clicky.com",
            "getclicky.com",
            "matomo.cloud",
            "hs-analytics.net",
            "hs-scripts.com",
            "hsadspixel.net",
            "marketo.net",
            "mktoresp.com",
            "pardot.com",
            "bizographics.com",
            "px.ads.linkedin.com",
            "snap.licdn.com",
            "bat.bing.com",
            "c.bing.com",
            "analytics.tiktok.com",
            "analytics.twitter.com",
            "pixel.wp.com",
            "stats.wp.com",
            "mc.yandex.ru",
            "hm.baidu.com",
            "collector.github.com",
            "permutive.com",
            "permutive.app",
            "tr.snapchat.com",
            "sc-static.net",
            "ct.pinterest.com",
            "analytics.s3.amazonaws.com",
            "fpjs.io",
            "fingerprintjs.com"
        ],
        .telemetry: [
            "sentry.io",
            "bugsnag.com",
            "crashlytics.com",
            "app-measurement.com",
            "firebaselogging-pa.googleapis.com",
            "firebaselogging.googleapis.com",
            "events.data.microsoft.com",
            "vortex.data.microsoft.com",
            "vortex-win.data.microsoft.com",
            "settings-win.data.microsoft.com",
            "watson.telemetry.microsoft.com",
            "self.events.data.microsoft.com",
            "mobile.events.data.microsoft.com",
            "pipe.aria.microsoft.com",
            "browser.events.data.msn.com",
            "telemetry.mozilla.org",
            "incoming.telemetry.mozilla.org",
            "metrics.mozilla.com",
            "metrics.icloud.com",
            "diagnostics.apple.com",
            "xp.apple.com",
            "iphonesubmissions.apple.com",
            "radarsubmissions.apple.com",
            "datadoghq.com",
            "datadoghq.eu",
            "browser-intake-datadoghq.com",
            "honeycomb.io",
            "rollbar.com",
            "raygun.io",
            "raygun.com",
            "instabug.com",
            "in.appcenter.ms",
            "dc.services.visualstudio.com",
            "dc.applicationinsights.azure.com",
            "in.applicationinsights.azure.com",
            "telemetry.dropbox.com",
            "log.getdropbox.com",
            "telemetry.slack.com",
            "telemetry.zoom.us",
            "log-ingestion.tiktokv.com",
            "mon.tiktokv.com",
            "metrics.data.hicloud.com",
            "logservice.hicloud.com",
            "logs.netflix.com",
            "ichnaea.netflix.com",
            "telemetry.vscode.dev",
            "telemetry.nvidia.com",
            "events.gfe.nvidia.com",
            "cc-api-data.adobe.io",
            "sstats.adobe.com",
            "adeventtracker.spotify.com",
            "log2.spotify.com",
            "gabo-receiver-service.spotify.com"
        ],
        .ads: [
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "adnxs.com",
            "criteo.com",
            "criteo.net",
            "rubiconproject.com",
            "pubmatic.com",
            "openx.net",
            "taboola.com",
            "outbrain.com",
            "adsrvr.org",
            "amazon-adsystem.com",
            "ads-twitter.com",
            "moatads.com",
            "doubleverify.com",
            "adsafeprotected.com",
            "iasds01.com",
            "casalemedia.com",
            "indexww.com",
            "smartadserver.com",
            "bidswitch.net",
            "sharethrough.com",
            "triplelift.com",
            "33across.com",
            "lijit.com",
            "sovrn.com",
            "media.net",
            "yieldmo.com",
            "gumgum.com",
            "teads.tv",
            "spotxchange.com",
            "spotx.tv",
            "springserve.com",
            "freewheel.tv",
            "fwmrm.net",
            "innovid.com",
            "flashtalking.com",
            "sizmek.com",
            "serving-sys.com",
            "adform.net",
            "adroll.com",
            "perfectaudience.com",
            "revcontent.com",
            "mgid.com",
            "zergnet.com",
            "nativo.com",
            "zemanta.com",
            "contextweb.com",
            "pulsepoint.com",
            "sonobi.com",
            "rhythmone.com",
            "tremorhub.com",
            "unrulymedia.com",
            "vungle.com",
            "applovin.com",
            "unityads.unity3d.com",
            "chartboost.com",
            "ironsrc.com",
            "mopub.com",
            "inmobi.com",
            "startappservice.com",
            "adcolony.com",
            "pangle-global.com",
            "tapjoy.com",
            "fyber.com",
            "mediavine.com",
            "adthrive.com",
            "cafemedia.com"
        ],
        .malicious: [
            "malware-test.ice.invalid",
            "eicar-c2.ice.invalid",
            "coinhive.com",
            "coin-hive.com",
            "cnhv.co",
            "cryptoloot.pro",
            "crypto-loot.com",
            "authedmine.com",
            "jsecoin.com",
            "webminepool.com",
            "webmine.pro",
            "monerominer.rocks",
            "ppoi.org",
            "projectpoi.com",
            "browsermine.com",
            "minemytraffic.com",
            "coinerra.com",
            "coinnebula.com",
            "papoto.com",
            "afminer.com",
            "ad-miner.com",
            "statdynamic.com",
            "searchmarquis.com",
            "searchbaron.com"
        ],
        .custom: []
    ]

    /// Pre-merged category map for single-pass O(label-count) lookup across built-in categories.
    private static let builtInLookup: [String: ThreatListCategory] = {
        var map: [String: ThreatListCategory] = [:]
        // Insert lowest priority first so higher-priority categories overwrite on overlap
        for category in [ThreatListCategory.ads, .telemetry, .trackers, .malicious] {
            for domain in (builtInDomains[category] ?? []) {
                map[domain] = category
            }
        }
        return map
    }()

    /// Fast O(label-count) suffix lookup: checks `a.b.c`, then `b.c` in a single hash table.
    public static func match(
        domain: String?,
        customDomains: Set<String> = []
    ) -> (category: ThreatListCategory, matchedDomain: String)? {
        guard let domain, !domain.isEmpty else { return nil }
        let normalized = normalizeDomainFast(domain)
        guard !normalized.isEmpty else { return nil }

        // Check full domain first (most common exact hit, zero substring splits)
        if let cat = builtInLookup[normalized] {
            if cat == .malicious {
                return (.malicious, normalized)
            }
            if !customDomains.isEmpty && customDomains.contains(normalized) {
                return (.custom, normalized)
            }
            return (cat, normalized)
        }
        if !customDomains.isEmpty && customDomains.contains(normalized) {
            return (.custom, normalized)
        }

        // Check parent suffixes containing at least one dot (e.g. `b.c` for `a.b.c`)
        var idx = normalized.startIndex
        var firstNonMalicious: (ThreatListCategory, String)?
        while let dot = normalized[idx...].firstIndex(of: ".") {
            let next = normalized.index(after: dot)
            guard next < normalized.endIndex else { break }
            let suffix = String(normalized[next...])
            guard suffix.contains(".") else { break }

            if let cat = builtInLookup[suffix] {
                if cat == .malicious {
                    return (.malicious, suffix)
                }
                if firstNonMalicious == nil {
                    firstNonMalicious = (cat, suffix)
                }
            }
            if !customDomains.isEmpty && customDomains.contains(suffix) {
                if firstNonMalicious == nil || firstNonMalicious?.0 != .custom {
                    firstNonMalicious = (.custom, suffix)
                }
            }
            idx = next
        }
        return firstNonMalicious
    }

    static func normalizeDomainFast(_ raw: String) -> String {
        let utf8 = raw.utf8
        // Fast path: already clean lowercase ASCII with no leading/trailing whitespace or dots
        var needsNormalize = false
        if let first = utf8.first, first == 0x2E || first <= 0x20 { needsNormalize = true }
        if !needsNormalize, let last = utf8.last, last == 0x2E || last <= 0x20 { needsNormalize = true }
        if !needsNormalize {
            for b in utf8 {
                if b >= 0x41 && b <= 0x5A {
                    needsNormalize = true
                    break
                }
            }
        }
        if !needsNormalize { return raw }

        var bytes = [UInt8]()
        bytes.reserveCapacity(utf8.count)
        for b in utf8 {
            if b >= 0x41 && b <= 0x5A {
                bytes.append(b | 0x20)
            } else {
                bytes.append(b)
            }
        }
        var lo = 0
        var hi = bytes.count
        while lo < hi && (bytes[lo] <= 0x20 || bytes[lo] == 0x2E) { lo += 1 }
        while hi > lo && (bytes[hi - 1] <= 0x20 || bytes[hi - 1] == 0x2E) { hi -= 1 }
        guard lo < hi else { return "" }
        return String(decoding: bytes[lo..<hi], as: UTF8.self)
    }

    /// Parses standard hosts files (`0.0.0.0 tracker.com`), AdGuard/ABP rules (`||tracker.com^`),
    /// or plain newline-separated domain lists. Lists run to hundreds of thousands of lines.
    public static func parseDomainList(text: String) -> Set<String> {
        let ends = Set("^/$".utf8)
        var text = text, result: Set<String> = []
        text.makeContiguousUTF8()

        func keep(_ bytes: Slice<UnsafeBufferPointer<UInt8>>) {
            let name = String(decoding: bytes, as: UTF8.self).lowercased()
            if isValidDomainToken(name), name != "localhost.localdomain" { result.insert(name) }
        }

        text.utf8.withContiguousStorageIfAvailable { bytes in
            for line in bytes.split(whereSeparator: { (0x0A...0x0D).contains($0) }) {
                let line = line.drop { $0 <= 0x20 }
                if line.starts(with: "//".utf8) || line.first == UInt8(ascii: "!") { continue }
                // Whatever follows a # is a comment.
                let parts = line.prefix { $0 != UInt8(ascii: "#") }.split { $0 <= 0x20 }
                guard let first = parts.first else { continue }
                if first.starts(with: "||".utf8) {
                    keep(first.dropFirst(2).prefix { !ends.contains($0) })
                } else if parts.count == 1 {
                    keep(first)
                } else if ["0.0.0.0", "127.0.0.1", "::", "::1"].contains(where: { first.elementsEqual($0.utf8) }) {
                    keep(parts[1])
                }
            }
        }
        return result
    }

    public static func domainCount(for category: ThreatListCategory, customDomains: Set<String>) -> Int {
        category == .custom ? customDomains.count : (builtInDomains[category]?.count ?? 0)
    }

    private static func isValidDomainToken(_ token: String) -> Bool {
        let bytes = token.utf8
        guard bytes.count <= 253, bytes.first != 0x2E, bytes.last != 0x2E else { return false }
        var hasDot = false
        for byte in bytes {
            switch byte {
            case 0x2E: hasDot = true
            case 0x2D, 0x30...0x39, 0x41...0x5A, 0x61...0x7A: break
            default: return false
            }
        }
        return hasDot
    }
}
