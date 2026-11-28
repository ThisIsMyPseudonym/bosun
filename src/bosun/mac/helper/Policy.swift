// Target policy enforced natively inside Bosun Helper (defense-in-depth alongside Python).
import Cocoa
import Darwin

// Keep identical to `protocol.ALLOWED_VERBS` in Python; `screenshot` is deferred to phase 6.
let allowedVerbs: Set<String> = ["trusted", "state", "tree", "press", "key", "menu", "quit"]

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
    let parent = url.deletingLastPathComponent().path
    let userApps = URL(fileURLWithPath: NSHomeDirectory())
        .appendingPathComponent("Applications")
        .standardizedFileURL.path
    guard parent == "/Applications" || parent == userApps else {
        return "Target bundle must be directly under /Applications or ~/Applications"
    }
    var st = stat()
    if lstat(std, &st) == 0 {
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            return "Target bundle must be a real directory, not a symlink"
        }
        let resolved = url.resolvingSymlinksInPath().standardizedFileURL
        let resParent = resolved.deletingLastPathComponent().path
        let resSysApps = URL(fileURLWithPath: "/Applications").resolvingSymlinksInPath().standardizedFileURL.path
        let resUserApps = URL(fileURLWithPath: userApps).resolvingSymlinksInPath().standardizedFileURL.path
        guard resParent == "/Applications" || resParent == resSysApps
                || resParent == userApps || resParent == resUserApps else {
            return "Resolved target bundle escapes Applications"
        }
    }
    return nil
}

func targetApps(bundleId: String, bundlePath: String) -> [NSRunningApplication] {
    guard validateTarget(bundleId: bundleId, bundlePath: bundlePath) == nil else { return [] }
    let resolvedBundle = URL(fileURLWithPath: bundlePath).resolvingSymlinksInPath().standardizedFileURL.path
    let prefix = resolvedBundle.hasSuffix("/") ? resolvedBundle : resolvedBundle + "/"
    return NSRunningApplication.runningApplications(withBundleIdentifier: bundleId).filter { app in
        guard let exe = app.executableURL?.resolvingSymlinksInPath().standardizedFileURL.path else { return false }
        guard exe.hasPrefix(prefix) else { return false }
        if let appBundle = app.bundleURL?.resolvingSymlinksInPath().standardizedFileURL.path,
           appBundle != resolvedBundle {
            return false
        }
        return true
    }
}
