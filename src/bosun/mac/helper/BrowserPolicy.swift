// Browser-specific Tier 1 policy: window allowlist, role allowlist, and verb/menu restrictions.
import Foundation

// Keep identical to `policy.TIER1_BROWSER_ABOUT_MENUS` in Python (lowercased).
let tier1BrowserAboutMenus: [String: Set<String>] = [
    "com.google.chrome": ["about google chrome"],
    "com.brave.browser": ["about brave", "about brave browser"],
    "org.mozilla.firefox": ["about firefox", "about mozilla firefox"],
]

let browserTreeMaxDepth = 6
let browserTreeMaxNodes = 80

// Allowlist of non-root roles serialized for browser update windows.
// AXGroup is serialized only as a pass-through container with its own title/description redacted.
// Tab strips (AXTabGroup, AXRadioButton), toolbars (AXToolbar), web areas (AXWebArea),
// address/search fields (AXTextField), links (AXLink), and menu buttons (AXMenuButton) are dropped.
let browserAllowedChildRoles: Set<String> = [
    "AXButton",
    "AXStaticText",
    "AXSheet",
    "AXDialog",
    "AXProgressIndicator",
    "AXGroup",
]

func isWebAreaNode(role: String, subrole: String) -> Bool {
    role == "AXWebArea" || subrole == "AXWebArea"
}

func isAllowedBrowserRole(role: String, subrole: String, isRoot: Bool) -> Bool {
    // Allow password-field stubs so Bosun detects password prompts without reading any content.
    if role == "AXSecureTextField" || subrole == "AXSecureTextField" {
        return true
    }
    if isRoot {
        return role == "AXWindow" || role == "AXSheet" || role == "AXDialog"
    }
    return browserAllowedChildRoles.contains(role)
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
    guard let last = titles.last else { return false }
    let lowerId = bundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard let allowed = tier1BrowserAboutMenus[lowerId] else { return false }
    let cleanLast = last.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    return allowed.contains(cleanLast)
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
    if verb == "menu" {
        guard let titles = params["titles"] as? [String],
              isAllowedBrowserMenuPath(titles, bundleId: bundleId) else {
            return "Menu in a browser session is limited to its About item"
        }
    }
    return nil
}
