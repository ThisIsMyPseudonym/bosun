// Browser-specific Tier 1 policy: window allowlist, role allowlist, and verb/menu restrictions.
import Foundation

// Keep identical to `policy.TIER1_BROWSER_ABOUT_MENUS` in Python (lowercased).
let tier1BrowserAboutMenus: [String: Set<String>] = [
    "com.google.chrome": ["about google chrome"],
    "com.brave.browser": ["about brave", "about brave browser"],
    "org.mozilla.firefox": ["about firefox", "about mozilla firefox"],
]

// Keep identical to `policy.TIER1_BROWSER_MENU_ROOTS` in Python (lowercased).
let tier1BrowserMenuRoots: [String: Set<String>] = [
    "com.google.chrome": ["chrome", "google chrome"],
    "com.brave.browser": ["brave", "brave browser"],
    "org.mozilla.firefox": ["firefox", "mozilla firefox"],
]

let chromiumBrowserBundleIds: Set<String> = [
    "com.google.chrome",
    "com.brave.browser",
]

// Known relaunch/update button titles allowed in Chromium windows (N1, N2).
let chromiumAllowedButtonTitles: Set<String> = [
    "relaunch",
    "relaunch to update",
    "restart",
    "restart to update",
    "update",
    "update google chrome",
    "update brave",
]

// Disallowed browser roles refused in both tree serialization and press ancestry walks (N1, N2).
let browserDisallowedRoles: Set<String> = [
    "AXWebArea",
    "AXToolbar",
    "AXTabGroup",
    "AXTextField",
    "AXLink",
    "AXMenuButton",
]

let browserTreeMaxDepth = 6
let browserTreeMaxNodes = 80

// Allowlist of non-root roles serialized for Firefox update dialogs/sheets.
// AXGroup is serialized only as a pass-through container with its own title/description redacted.
let browserAllowedChildRoles: Set<String> = [
    "AXButton",
    "AXStaticText",
    "AXSheet",
    "AXDialog",
    "AXProgressIndicator",
    "AXGroup",
]

// Stricter child-role allowlist for Chromium windows (N1): drops AXStaticText entirely.
let chromiumAllowedChildRoles: Set<String> = [
    "AXButton",
    "AXProgressIndicator",
    "AXGroup",
    "AXSheet",
    "AXDialog",
]

func isChromiumBundle(_ bundleId: String) -> Bool {
    chromiumBrowserBundleIds.contains(bundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
}

func isAllowedChromiumButtonTitle(_ title: String) -> Bool {
    let clean = title.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    return !clean.isEmpty && chromiumAllowedButtonTitles.contains(clean)
}

func isWebAreaNode(role: String, subrole: String) -> Bool {
    role == "AXWebArea" || subrole == "AXWebArea"
}

func isAllowedBrowserRole(role: String, subrole: String, isRoot: Bool, bundleId: String = "") -> Bool {
    if isWebAreaNode(role: role, subrole: subrole) || browserDisallowedRoles.contains(role) {
        return false
    }
    // Allow password-field stubs so Bosun detects password prompts without reading any content.
    if role == "AXSecureTextField" || subrole == "AXSecureTextField" {
        return true
    }
    if isRoot {
        return role == "AXWindow" || role == "AXSheet" || role == "AXDialog"
    }
    return isChromiumBundle(bundleId) ? chromiumAllowedChildRoles.contains(role) : browserAllowedChildRoles.contains(role)
}

func isBrowserPassThroughRole(_ role: String, bundleId: String) -> Bool {
    if role == "AXGroup" { return true }
    return isChromiumBundle(bundleId) && (role == "AXSheet" || role == "AXDialog" || role == "AXProgressIndicator")
}

func validateBrowserPressPolicy(
    windowTitle: String,
    windowRole: String,
    windowSubrole: String,
    elementRole: String,
    elementSubrole: String,
    elementTitle: String,
    ancestorRoles: [(role: String, subrole: String)],
    bundleId: String
) -> String? {
    if isChromiumBundle(bundleId) {
        return "Press is not allowed in Chromium browser sessions"
    }
    guard isAllowedBrowserUpdateWindow(
        title: windowTitle, role: windowRole, subrole: windowSubrole, bundleId: bundleId
    ) else {
        return "Press in a browser is limited to its About/Update window"
    }
    guard isAllowedBrowserRole(role: elementRole, subrole: elementSubrole, isRoot: false, bundleId: bundleId) else {
        return "Press in a browser is not allowed on role \(elementRole)"
    }
    for anc in ancestorRoles {
        if isWebAreaNode(role: anc.role, subrole: anc.subrole) || browserDisallowedRoles.contains(anc.role) {
            return "Press in a browser is not allowed inside ancestor role \(anc.role)"
        }
    }
    if isChromiumBundle(bundleId) {
        guard elementRole == "AXButton" && isAllowedChromiumButtonTitle(elementTitle) else {
            return "Press in a Chromium browser is limited to known update/relaunch buttons"
        }
    }
    return nil
}

func isAllowedBrowserUpdateWindow(title: String, role: String, subrole: String, bundleId: String) -> Bool {
    guard role == "AXWindow" || role == "AXSheet" || role == "AXDialog" else { return false }
    let t = title.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard !t.isEmpty else { return false }
    let lowerId = bundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    switch lowerId {
    case "com.google.chrome":
        return [
            "about google chrome",
            "about chrome",
            "about chrome - google chrome",
            "settings - about chrome",
            "settings - about chrome - google chrome",
            "software update",
        ].contains(t)
    case "com.brave.browser":
        return [
            "about brave",
            "about brave browser",
            "about brave - brave",
            "about brave - brave browser",
            "settings - about brave",
            "settings - about brave - brave",
            "settings - about brave - brave browser",
            "software update",
        ].contains(t)
    case "org.mozilla.firefox":
        if t.contains("— mozilla firefox") || t.contains("- mozilla firefox") {
            return false
        }
        let isDialog = role == "AXSheet" || role == "AXDialog" || subrole == "AXSheet" || subrole == "AXDialog"
        guard isDialog else { return false }
        return ["about firefox", "about mozilla firefox", "software update"].contains(t)
    default:
        return false
    }
}

func isAllowedBrowserMenuPath(_ titles: [String], bundleId: String) -> Bool {
    guard titles.count == 2 else { return false }
    let lowerId = bundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard let allowedRoots = tier1BrowserMenuRoots[lowerId],
          let allowedItems = tier1BrowserAboutMenus[lowerId] else { return false }
    let cleanRoot = titles[0].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    let cleanItem = titles[1].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    return allowedRoots.contains(cleanRoot) && allowedItems.contains(cleanItem)
}

func checkBrowserVerbAllowed(
    verb: String,
    params: [String: Any],
    bundleId: String,
    reason: SessionReason
) -> String? {
    guard isBrowserBundle(bundleId) else { return nil }
    guard reason.isTier1Update else {
        return "Refusing non-Tier-1 verb on browser"
    }
    if verb == "key" || verb == "quit" {
        return "Verb \(verb) is not allowed in browser sessions"
    }
    if verb == "press" && isChromiumBundle(bundleId) {
        return "Verb press is not allowed in Chromium browser sessions"
    }
    if verb == "menu" {
        guard let titles = params["titles"] as? [String],
              isAllowedBrowserMenuPath(titles, bundleId: bundleId) else {
            return "Menu in a browser session is limited to its About item"
        }
    }
    return nil
}
