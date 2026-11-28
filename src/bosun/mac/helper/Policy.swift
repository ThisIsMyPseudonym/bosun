// Target policy enforced natively inside Bosun Helper (defense-in-depth alongside Python).
import Cocoa
import Darwin

// Keep identical to `protocol.ALLOWED_VERBS` in Python; `screenshot` is deferred to phase 6.
let allowedVerbs: Set<String> = ["trusted", "begin", "end", "state", "tree", "press", "key", "menu", "quit"]

// Fixed reason codes accepted by `begin` (keep identical to `protocol.ALLOWED_REASONS` in Python).
enum SessionReason: String {
    case inAppUpdate = "in_app_update"
    case agentInAppUpdate = "agent_in_app_update"
    case assistantInAppUpdate = "assistant_in_app_update"
    case offerInAppUpdate = "offer_in_app_update"
    case aiInAppUpdate = "ai_in_app_update"
    case recordTree = "record_tree"

    var isTier1Update: Bool {
        switch self {
        case .inAppUpdate, .agentInAppUpdate, .assistantInAppUpdate, .offerInAppUpdate:
            return true
        case .aiInAppUpdate, .recordTree:
            return false
        }
    }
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

// Browsers permitted ONLY for scripted Tier 1 update reasons (never record_tree or ai_in_app_update).
// Keep identical to `policy.TIER1_BROWSER_BUNDLE_IDS` in Python (lowercased).
let tier1BrowserBundleIds: Set<String> = [
    "com.google.chrome",
    "com.brave.browser",
    "org.mozilla.firefox",
]

let browserTreeMaxDepth = 6
let browserTreeMaxNodes = 80

func isBrowserBundle(_ bundleId: String) -> Bool {
    browserBundleIds.contains(bundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
}

func isWebAreaNode(role: String, subrole: String) -> Bool {
    role == "AXWebArea" || subrole == "AXWebArea"
}

func isAllowedBrowserUpdateWindow(title: String, role: String, subrole: String, bundleId: String) -> Bool {
    guard role == "AXWindow" || role == "AXSheet" || role == "AXDialog" else { return false }
    let t = title.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !t.isEmpty else { return false }
    let lowerId = bundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let allowedTitles: Set<String>
    switch lowerId {
    case "com.google.chrome":
        allowedTitles = [
            "about google chrome",
            "about chrome",
            "about chrome - google chrome",
            "settings - about chrome",
            "settings - about chrome - google chrome",
            "software update",
        ]
    case "com.brave.browser":
        allowedTitles = [
            "about brave",
            "about brave browser",
            "about brave - brave",
            "about brave - brave browser",
            "settings - about brave",
            "settings - about brave - brave",
            "settings - about brave - brave browser",
            "software update",
        ]
    case "org.mozilla.firefox":
        allowedTitles = [
            "about firefox",
            "about mozilla firefox",
            "software update",
        ]
    default:
        return false
    }
    return allowedTitles.contains(t)
}

// Roles whose AXValue must never be read or returned (mirrors Python tree.REDACTED_VALUE_ROLES).
let redactedValueRoles: Set<String> = [
    "AXTextField",
    "AXTextArea",
    "AXWebArea",
    "AXSecureTextField",
    "AXComboBox",
]

// Subroles treated as redacted regardless of role (mirrors Python tree.REDACTED_SUBROLES).
let redactedSubroles: Set<String> = [
    "AXSecureTextField",
    "AXSearchField",
    "AXEditableText",
    "AXTextField",
    "AXTextArea",
    "AXComboBox",
]

func isRedactedNode(role: String, subrole: String) -> Bool {
    if redactedValueRoles.contains(role) || redactedSubroles.contains(subrole) {
        return true
    }
    return subrole.lowercased().contains("editable")
}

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
    let contentsURL = bundleURL.appendingPathComponent("Contents")
    var dirStat = stat()
    guard lstat(contentsURL.path, &dirStat) == 0, (dirStat.st_mode & S_IFMT) == S_IFDIR else { return nil }
    let plistURL = contentsURL.appendingPathComponent("Info.plist")
    var st = stat()
    guard lstat(plistURL.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
    guard let data = try? Data(contentsOf: plistURL),
          let obj = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
          let dict = obj as? [String: Any] else { return nil }
    return dict
}

let maxDisplayNameScalars = 60

func isAllowedDisplayScalar(_ scalar: Unicode.Scalar) -> Bool {
    switch scalar.properties.generalCategory {
    case .uppercaseLetter, .lowercaseLetter, .titlecaseLetter, .modifierLetter, .otherLetter,
         .decimalNumber, .letterNumber, .otherNumber,
         .connectorPunctuation, .dashPunctuation, .openPunctuation, .closePunctuation,
         .initialPunctuation, .finalPunctuation, .otherPunctuation,
         .mathSymbol, .currencySymbol, .modifierSymbol, .otherSymbol:
        return true
    default:
        return false
    }
}

func isDisplayWhitespace(_ scalar: Unicode.Scalar) -> Bool {
    switch scalar.properties.generalCategory {
    case .spaceSeparator, .lineSeparator, .paragraphSeparator:
        return true
    default:
        return scalar.value == 0x09 || scalar.value == 0x0A || scalar.value == 0x0B
            || scalar.value == 0x0C || scalar.value == 0x0D
    }
}

func sanitizeDisplayName(_ raw: String, maxScalars: Int = maxDisplayNameScalars) -> String {
    var out = String.UnicodeScalarView()
    out.reserveCapacity(min(maxScalars, 64))
    var pendingSpace = false
    for scalar in raw.unicodeScalars {
        if isDisplayWhitespace(scalar) {
            if !out.isEmpty {
                pendingSpace = true
            }
            continue
        }
        guard isAllowedDisplayScalar(scalar) else {
            continue
        }
        if pendingSpace {
            if out.count >= maxScalars { break }
            out.append(" ")
            pendingSpace = false
        }
        if out.count >= maxScalars { break }
        out.append(scalar)
    }
    return String(out)
}

func resolveAppDisplayName(bundlePath: String, bundleId: String) -> String {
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
    if !clean.isEmpty { return clean }
    let cleanId = sanitizeDisplayName(bundleId)
    return cleanId.isEmpty ? "this app" : cleanId
}

func validateTarget(bundleId: String, bundlePath: String, reason: SessionReason? = nil) -> String? {
    let cleanId = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !cleanId.isEmpty, cleanId == bundleId else {
        return "Target bundle_id is empty or invalid"
    }
    let lowerId = cleanId.lowercased()
    if lowerId.hasPrefix("com.apple.") {
        return "Refusing to target Apple platform app: \(cleanId)"
    }
    if browserBundleIds.contains(lowerId) {
        guard let r = reason, r.isTier1Update, tier1BrowserBundleIds.contains(lowerId) else {
            return "Refusing to target browser: \(cleanId)"
        }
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
    guard lstat(std, &st) == 0 else {
        return "Target bundle does not exist on disk"
    }
    guard (st.st_mode & S_IFMT) == S_IFDIR else {
        return "Target bundle must be a real directory, not a symlink"
    }
    let resolved = url.resolvingSymlinksInPath().standardizedFileURL
    let resParent = resolved.deletingLastPathComponent().path
    guard allowedParents.contains(resParent) else {
        return "Resolved target bundle escapes Applications"
    }
    guard let info = readBundleInfoPlist(bundleURL: resolved) else {
        return "Target bundle is missing a readable Contents/Info.plist"
    }
    guard let diskId = info["CFBundleIdentifier"] as? String, !diskId.isEmpty else {
        return "Target bundle Info.plist is missing CFBundleIdentifier"
    }
    guard diskId == cleanId else {
        return "Target bundle_id does not match Info.plist CFBundleIdentifier"
    }
    return nil
}

func targetApps(bundleId: String, bundlePath: String, pinnedPids: Set<pid_t> = [], reason: SessionReason? = nil) -> [NSRunningApplication] {
    guard validateTarget(bundleId: bundleId, bundlePath: bundlePath, reason: reason) == nil else { return [] }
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

struct CandidateProcess {
    let pid: pid_t
    let bundleId: String
    let bundlePath: String
    let executablePath: String
}

func expectedExecutablePath(bundlePath: String) -> String? {
    let resolved = URL(fileURLWithPath: bundlePath).resolvingSymlinksInPath().standardizedFileURL
    guard let info = readBundleInfoPlist(bundleURL: resolved),
          let execName = info["CFBundleExecutable"] as? String,
          !execName.isEmpty,
          !execName.contains("/") else { return nil }
    return resolved
        .appendingPathComponent("Contents")
        .appendingPathComponent("MacOS")
        .appendingPathComponent(execName)
        .resolvingSymlinksInPath()
        .standardizedFileURL.path
}

// Re-pin a confirmed session only once all previously pinned PIDs have exited, target policy still holds,
// and the replacement process matches the confirmed bundle id, bundle path, and executable path.
func resolveRepinnedPids(
    sessionBundleId: String,
    sessionBundlePath: String,
    currentPinnedPids: Set<pid_t>,
    pinnedExecutablePath: String?,
    pidAlive: (pid_t) -> Bool,
    candidates: [CandidateProcess],
    reason: SessionReason? = nil
) -> (pids: Set<pid_t>, executablePath: String?) {
    guard validateTarget(bundleId: sessionBundleId, bundlePath: sessionBundlePath, reason: reason) == nil else {
        return ([], pinnedExecutablePath)
    }
    if !currentPinnedPids.filter(pidAlive).isEmpty {
        return (currentPinnedPids, pinnedExecutablePath)
    }
    let resolvedBundle = URL(fileURLWithPath: sessionBundlePath).resolvingSymlinksInPath().standardizedFileURL.path
    let prefix = resolvedBundle.hasSuffix("/") ? resolvedBundle : resolvedBundle + "/"
    // Compare resolved paths on both sides: a pinned path under a symlinked folder (/var, a linked home)
    // must still match the same executable as the system reports it.
    let wantExec = (pinnedExecutablePath ?? expectedExecutablePath(bundlePath: resolvedBundle)).map {
        URL(fileURLWithPath: $0).resolvingSymlinksInPath().standardizedFileURL.path
    }
    let matched = candidates.filter { cand in
        guard cand.pid > 0, cand.bundleId == sessionBundleId else { return false }
        let candBundle = URL(fileURLWithPath: cand.bundlePath).resolvingSymlinksInPath().standardizedFileURL.path
        guard candBundle == resolvedBundle else { return false }
        let candExec = URL(fileURLWithPath: cand.executablePath).resolvingSymlinksInPath().standardizedFileURL.path
        guard candExec.hasPrefix(prefix) else { return false }
        if let wantExec {
            return candExec == wantExec
        }
        return true
    }
    guard let first = matched.first else {
        return ([], pinnedExecutablePath)
    }
    let chosenExec = wantExec ?? URL(fileURLWithPath: first.executablePath).resolvingSymlinksInPath().standardizedFileURL.path
    let pids = Set(matched.filter {
        URL(fileURLWithPath: $0.executablePath).resolvingSymlinksInPath().standardizedFileURL.path == chosenExec
    }.map { $0.pid })
    return (pids, pinnedExecutablePath ?? chosenExec)  // keep the pinned identity as it was given
}
