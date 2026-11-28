// Target policy enforced natively inside Bosun Helper (defense-in-depth alongside Python).
import Cocoa
import Darwin

// Keep identical to `protocol.ALLOWED_VERBS` in Python; `screenshot` is deferred to phase 6.
let allowedVerbs: Set<String> = ["trusted", "begin", "end", "state", "tree", "press", "key", "menu", "quit"]

// Fixed reason codes accepted by `begin` (keep identical to `protocol.ALLOWED_REASONS` in Python).
enum SessionReason: String {
    case inAppUpdate = "in_app_update"
    case agentInAppUpdate = "agent_in_app_update"
    case aiInAppUpdate = "ai_in_app_update"
}

// Keep identical to `policy.BROWSER_BUNDLE_IDS` in Python (lowercased for case-insensitive matching).
let browserBundleIds: Set<String> = [
    "com.google.chrome",
    "com.google.chrome.beta",
    "com.google.chrome.canary",
    "com.google.chrome.dev",
    "com.brave.browser",
    "com.brave.browser.beta",
    "com.brave.browser.nightly",
    "org.mozilla.firefox",
    "org.mozilla.firefoxdeveloperedition",
    "org.mozilla.nightly",
    "com.apple.safari",
    "com.apple.safaritechnologypreview",
    "com.microsoft.edgemac",
    "com.microsoft.edgemac.beta",
    "com.microsoft.edgemac.dev",
    "com.microsoft.edgemac.canary",
    "company.thebrowser.browser",
    "company.thebrowser.dia",
    "org.chromium.chromium",
    "com.vivaldi.vivaldi",
    "com.operasoftware.opera",
    "com.operasoftware.operagx",
    "com.kagi.kagimacos",
    "app.zen-browser.zen",
    "io.github.zen-browser.zen",
    "org.torproject.torbrowser",
    "com.duckduckgo.macos.browser",
    "net.waterfox.waterfox",
]

// Roles whose AXValue must never be read or returned (role + short title only).
let redactedValueRoles: Set<String> = [
    "AXTextField",
    "AXTextArea",
    "AXWebArea",
    "AXSecureTextField",
]

let maxTitleChars = 120

func allowedApplicationsParents() -> Set<String> {
    let userApps = URL(fileURLWithPath: NSHomeDirectory())
        .appendingPathComponent("Applications")
        .standardizedFileURL.path
    var parents: Set<String> = [
        "/Applications",
        URL(fileURLWithPath: "/Applications").resolvingSymlinksInPath().standardizedFileURL.path,
        userApps,
        URL(fileURLWithPath: userApps).resolvingSymlinksInPath().standardizedFileURL.path,
    ]
    #if BOSUN_TEST_DIALOG
    if let testApps = ProcessInfo.processInfo.environment["BOSUN_TEST_APPS_DIR"], !testApps.isEmpty {
        let u = URL(fileURLWithPath: testApps).standardizedFileURL
        parents.insert(u.path)
        parents.insert(u.resolvingSymlinksInPath().standardizedFileURL.path)
    }
    #endif
    return parents
}

func readBundleInfoPlist(bundleURL: URL) -> [String: Any]? {
    let plistURL = bundleURL.appendingPathComponent("Contents").appendingPathComponent("Info.plist")
    var st = stat()
    guard lstat(plistURL.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
    guard let data = try? Data(contentsOf: plistURL),
          let obj = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
          let dict = obj as? [String: Any] else { return nil }
    return dict
}

func sanitizeDisplayName(_ raw: String) -> String {
    let mapped = raw.unicodeScalars.map { scalar -> Character in
        if CharacterSet.controlCharacters.contains(scalar) || CharacterSet.newlines.contains(scalar) {
            return " "
        }
        return Character(scalar)
    }
    let collapsed = String(mapped)
        .split(whereSeparator: { $0.isWhitespace })
        .joined(separator: " ")
        .trimmingCharacters(in: .whitespacesAndNewlines)
    if collapsed.count > 80 {
        return String(collapsed.prefix(80))
    }
    return collapsed
}

func resolveAppDisplayName(bundlePath: String) -> String {
    let bundleURL = URL(fileURLWithPath: bundlePath).standardizedFileURL
    if let info = readBundleInfoPlist(bundleURL: bundleURL) {
        for key in ["CFBundleDisplayName", "CFBundleName"] {
            if let raw = info[key] as? String {
                let clean = sanitizeDisplayName(raw)
                if !clean.isEmpty { return clean }
            }
        }
    }
    let fmName = FileManager.default.displayName(atPath: bundleURL.path)
    let stripped = fmName.hasSuffix(".app") ? String(fmName.dropLast(4)) : fmName
    let clean = sanitizeDisplayName(stripped)
    return clean.isEmpty ? "this app" : clean
}

func validateTarget(bundleId: String, bundlePath: String) -> String? {
    let cleanId = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !cleanId.isEmpty, cleanId == bundleId else {
        return "Target bundle_id is empty or invalid"
    }
    let lowerId = cleanId.lowercased()
    if lowerId.hasPrefix("com.apple.") {
        return "Refusing to target Apple platform app: \(cleanId)"
    }
    if browserBundleIds.contains(lowerId) {
        return "Refusing to target browser: \(cleanId)"
    }
    guard bundlePath.hasPrefix("/"),
          !bundlePath.contains("/../"),
          !bundlePath.hasSuffix("/.."),
          !bundlePath.hasSuffix("/") else {
        return "Refusing invalid target bundle path"
    }
    if bundlePath == "/System" || bundlePath.hasPrefix("/System/")
        || bundlePath == "/Library/Apple" || bundlePath.hasPrefix("/Library/Apple/") {
        return "Refusing to target system bundle path"
    }
    let url = URL(fileURLWithPath: bundlePath).standardizedFileURL
    let std = url.path
    guard std.hasSuffix(".app") else {
        return "Target bundle path must end with .app"
    }
    let allowedParents = allowedApplicationsParents()
    let parent = url.deletingLastPathComponent().path
    guard allowedParents.contains(parent) else {
        return "Target bundle must be directly under /Applications or ~/Applications"
    }
    var st = stat()
    if lstat(std, &st) == 0 {
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            return "Target bundle must be a real directory, not a symlink"
        }
        let resolved = url.resolvingSymlinksInPath().standardizedFileURL
        let resParent = resolved.deletingLastPathComponent().path
        guard allowedParents.contains(resParent) else {
            return "Resolved target bundle escapes Applications"
        }
        if let info = readBundleInfoPlist(bundleURL: resolved),
           let diskId = info["CFBundleIdentifier"] as? String,
           !diskId.isEmpty, diskId != cleanId {
            return "Target bundle_id does not match Info.plist CFBundleIdentifier"
        }
    }
    return nil
}

func targetApps(bundleId: String, bundlePath: String, pinnedPids: Set<pid_t> = []) -> [NSRunningApplication] {
    guard validateTarget(bundleId: bundleId, bundlePath: bundlePath) == nil else { return [] }
    let resolvedBundle = URL(fileURLWithPath: bundlePath).resolvingSymlinksInPath().standardizedFileURL.path
    let prefix = resolvedBundle.hasSuffix("/") ? resolvedBundle : resolvedBundle + "/"
    return NSRunningApplication.runningApplications(withBundleIdentifier: bundleId).filter { app in
        if !pinnedPids.isEmpty && !pinnedPids.contains(app.processIdentifier) {
            return false
        }
        guard let exe = app.executableURL?.resolvingSymlinksInPath().standardizedFileURL.path else { return false }
        guard exe.hasPrefix(prefix) else { return false }
        if let appBundle = app.bundleURL?.resolvingSymlinksInPath().standardizedFileURL.path,
           appBundle != resolvedBundle {
            return false
        }
        return true
    }
}
