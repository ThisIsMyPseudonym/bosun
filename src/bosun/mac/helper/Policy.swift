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
