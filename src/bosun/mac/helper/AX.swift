// macOS session checks, Accessibility primitives, shared tree serialization, and read-only verb handlers.
import ApplicationServices
import Cocoa
import Darwin

let axTimeoutSeconds: Float = 2.0
let maxValueChars = 200
let allowedTreeRootRoles: Set<String> = ["AXWindow", "AXSheet", "AXDialog"]
let securityAgentBundleIds: Set<String> = [
    "com.apple.SecurityAgent",
    "com.apple.authorizationhost",
    "com.apple.LocalAuthentication.UIAgent",
    "com.apple.coreautha",
]

func isScreenLocked() -> Bool {
    guard let info = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
    if (info["CGSSessionScreenIsLocked"] as? Bool) == true { return true }
    if (info[kCGSessionOnConsoleKey as String] as? Bool) == false { return true }
    return false
}

// Intentionally system-wide fail-safe: macOS auth prompts are owned by system processes
// (SecurityAgent, authorizationhost, LocalAuthentication, coreautha), not the target app's PID.
func isSecurityAgentActive() -> Bool {
    let pids = Set(NSWorkspace.shared.runningApplications.filter {
        guard let bid = $0.bundleIdentifier else { return false }
        return securityAgentBundleIds.contains(bid)
    }.map { $0.processIdentifier })
    guard !pids.isEmpty else { return false }
    let wins = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] ?? []
    return wins.contains { ($0[kCGWindowOwnerPID as String] as? pid_t).map(pids.contains) == true }
}

func makeAxApp(pid: pid_t, bundlePath: String) -> AXUIElement {
    let el = AXUIElementCreateApplication(pid)
    AXUIElementSetMessagingTimeout(el, axTimeoutSeconds)
    let electron = bundlePath + "/Contents/Frameworks/Electron Framework.framework"
    if FileManager.default.fileExists(atPath: electron) {
        AXUIElementSetAttributeValue(el, "AXManualAccessibility" as CFString, kCFBooleanTrue)
    }
    return el
}

func elementBelongsToTarget(_ el: AXUIElement, allowedPids: Set<pid_t>) -> Bool {
    var pid: pid_t = 0
    return AXUIElementGetPid(el, &pid) == .success && allowedPids.contains(pid)
}

func axCopy(_ el: AXUIElement, _ attr: String) -> (AXError, AnyObject?) {
    var out: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(el, attr as CFString, &out)
    return (err, out)
}

func axString(_ el: AXUIElement, _ attr: String) -> String {
    let (_, val) = axCopy(el, attr)
    return val as? String ?? ""
}

func axBool(_ el: AXUIElement, _ attr: String, defaultVal: Bool = true) -> Bool {
    let (_, val) = axCopy(el, attr)
    return (val as? NSNumber)?.boolValue ?? defaultVal
}

func axActions(_ el: AXUIElement) -> [String] {
    var ref: CFArray?
    guard AXUIElementCopyActionNames(el, &ref) == .success, let arr = ref as? [String] else { return [] }
    return arr
}

func asAXUIElement(_ obj: AnyObject?) -> AXUIElement? {
    guard let obj, CFGetTypeID(obj) == AXUIElementGetTypeID() else { return nil }
    return unsafeBitCast(obj, to: AXUIElement.self)
}

func asAXUIElementArray(_ obj: AnyObject?) -> [AXUIElement] {
    if let arr = obj as? [AnyObject] { return arr.compactMap(asAXUIElement) }
    if let single = asAXUIElement(obj) { return [single] }
    return []
}

func asAXValue(_ obj: AnyObject?) -> AXValue? {
    guard let obj, CFGetTypeID(obj) == AXValueGetTypeID() else { return nil }
    return unsafeBitCast(obj, to: AXValue.self)
}

func axChildren(_ el: AXUIElement) -> [AXUIElement] {
    let (_, val) = axCopy(el, kAXChildrenAttribute)
    return asAXUIElementArray(val)
}

func axSize(_ el: AXUIElement) -> [Int] {
    let (_, val) = axCopy(el, kAXSizeAttribute)
    guard let axVal = asAXValue(val) else { return [0, 0] }
    var sz = CGSize.zero
    return AXValueGetValue(axVal, .cgSize, &sz) ? [Int(sz.width), Int(sz.height)] : [0, 0]
}

func shortTitle(_ el: AXUIElement) -> String {
    let title = axString(el, kAXTitleAttribute)
    let raw = title.isEmpty ? axString(el, kAXDescriptionAttribute) : title
    return raw.count > maxTitleChars ? String(raw.prefix(maxTitleChars)) : raw
}

func shortIdentifier(_ el: AXUIElement) -> String {
    let raw = axString(el, "AXIdentifier")
    return raw.count > maxTitleChars ? String(raw.prefix(maxTitleChars)) : raw
}

// Shared abstraction so production live-AX serialization and synthetic test trees run the exact same filter.
protocol TreeNodeSource {
    func isAuthorized() -> Bool
    func role() -> String
    func subrole() -> String
    func title() -> String
    func enabled() -> Bool
    func identifier() -> String
    func value() -> String
    func actions() -> [String]
    func children() -> [TreeNodeSource]
    func sheets() -> [TreeNodeSource]
    func nodePath(fallback: [Int]) -> [Int]
}

struct LiveAXNode: TreeNodeSource {
    let element: AXUIElement
    let allowedPids: Set<pid_t>

    func isAuthorized() -> Bool { elementBelongsToTarget(element, allowedPids: allowedPids) }
    func role() -> String { axString(element, kAXRoleAttribute) }
    func subrole() -> String { axString(element, kAXSubroleAttribute) }
    func title() -> String { shortTitle(element) }
    func enabled() -> Bool { axBool(element, kAXEnabledAttribute) }
    func identifier() -> String { shortIdentifier(element) }
    func value() -> String {
        let rawVal = axString(element, kAXValueAttribute)
        return rawVal.count > maxValueChars ? String(rawVal.prefix(maxValueChars)) : rawVal
    }
    func actions() -> [String] { axActions(element) }
    func children() -> [TreeNodeSource] {
        axChildren(element).map { LiveAXNode(element: $0, allowedPids: allowedPids) }
    }
    func sheets() -> [TreeNodeSource] {
        let (_, rawSheets) = axCopy(element, "AXSheets")
        return asAXUIElementArray(rawSheets).map { LiveAXNode(element: $0, allowedPids: allowedPids) }
    }
    func nodePath(fallback: [Int]) -> [Int] { fallback }
}

#if BOSUN_TEST_DIALOG
struct DictTreeNode: TreeNodeSource {
    let raw: [String: Any]

    func isAuthorized() -> Bool { true }
    func role() -> String { (raw["role"] as? String) ?? "" }
    func subrole() -> String { (raw["subrole"] as? String) ?? "" }
    func title() -> String {
        let rawTitle = (raw["title"] as? String) ?? (raw["description"] as? String) ?? ""
        return rawTitle.count > maxTitleChars ? String(rawTitle.prefix(maxTitleChars)) : rawTitle
    }
    func enabled() -> Bool { (raw["enabled"] as? Bool) ?? true }
    func identifier() -> String {
        let rawIdent = (raw["identifier"] as? String) ?? ""
        return rawIdent.count > maxTitleChars ? String(rawIdent.prefix(maxTitleChars)) : rawIdent
    }
    func value() -> String {
        let rawVal = (raw["value"] as? String) ?? ""
        return rawVal.count > maxValueChars ? String(rawVal.prefix(maxValueChars)) : rawVal
    }
    func actions() -> [String] { (raw["actions"] as? [String]) ?? [] }
    func children() -> [TreeNodeSource] {
        ((raw["children"] as? [[String: Any]]) ?? []).map { DictTreeNode(raw: $0) }
    }
    func sheets() -> [TreeNodeSource] {
        ((raw["sheets"] as? [[String: Any]]) ?? []).map { DictTreeNode(raw: $0) }
    }
    func nodePath(fallback: [Int]) -> [Int] { (raw["path"] as? [Int]) ?? fallback }
}
#endif

func serializeChildren(
    _ node: TreeNodeSource,
    depth: Int,
    maxDepth: Int,
    budget: inout Int,
    deadlineAt: Double,
    path: [Int],
    browserMode: Bool,
    bundleId: String = ""
) -> [[String: Any]] {
    guard depth < maxDepth && budget > 0 && ProcessInfo.processInfo.systemUptime < deadlineAt else { return [] }
    var out: [[String: Any]] = []
    for (idx, child) in node.children().enumerated() {
        guard budget > 0, ProcessInfo.processInfo.systemUptime < deadlineAt else { break }
        if let serialized = serializeNode(
            child, depth: depth + 1, maxDepth: maxDepth, budget: &budget,
            deadlineAt: deadlineAt, path: path + [idx], browserMode: browserMode, bundleId: bundleId
        ) {
            out.append(serialized)
        }
    }
    return out
}

func serializeNode(
    _ node: TreeNodeSource,
    depth: Int,
    maxDepth: Int,
    budget: inout Int,
    deadlineAt: Double,
    path: [Int],
    browserMode: Bool = false,
    bundleId: String = ""
) -> [String: Any]? {
    guard budget > 0, ProcessInfo.processInfo.systemUptime < deadlineAt, node.isAuthorized() else { return nil }
    let role = node.role()
    let subrole = node.subrole()
    if browserMode && (isWebAreaNode(role: role, subrole: subrole)
                       || !isAllowedBrowserRole(role: role, subrole: subrole, isRoot: depth == 0, bundleId: bundleId)) {
        return nil
    }
    let chromiumChild = browserMode && depth > 0 && isChromiumBundle(bundleId)
    let rawTitle = (chromiumChild && role == "AXButton") ? node.title() : ""
    if chromiumChild && role == "AXButton" && !isAllowedChromiumButtonTitle(rawTitle) {
        return nil
    }
    budget -= 1
    let enabled = node.enabled()
    // Never read title/description, AXIdentifier, AXValue, or descend into redacted/editable nodes.
    if isRedactedNode(role: role, subrole: subrole) {
        return ["role": role, "subrole": subrole, "title": "", "enabled": enabled]
    }
    let passThrough = browserMode && depth > 0 && isBrowserPassThroughRole(role, bundleId: bundleId)
    let title = passThrough ? "" : (chromiumChild && role == "AXButton" ? rawTitle : node.title())
    let identifier = passThrough ? "" : node.identifier()
    let value = (passThrough && role != "AXProgressIndicator") ? "" : node.value()
    let actions = passThrough ? [] : node.actions()
    let nodePath = node.nodePath(fallback: path)
    let childrenOut = serializeChildren(
        node, depth: depth, maxDepth: maxDepth, budget: &budget,
        deadlineAt: deadlineAt, path: nodePath, browserMode: browserMode, bundleId: bundleId
    )
    return [
        "role": role, "subrole": subrole, "title": title, "identifier": identifier,
        "value": value, "enabled": enabled, "actions": actions,
        "path": nodePath, "children": childrenOut,
    ]
}

func serializeTreeRoots(
    windowRoots: [TreeNodeSource],
    sheetRoots: [TreeNodeSource],
    bundleId: String,
    browserMode: Bool,
    maxDepth: Int,
    budget: inout Int,
    deadlineAt: Double
) -> (windows: [[String: Any]], sheets: [[String: Any]]) {
    var windows: [[String: Any]] = []
    var sheets: [[String: Any]] = []
    for (i, root) in windowRoots.enumerated() {
        guard budget > 0, ProcessInfo.processInfo.systemUptime < deadlineAt, root.isAuthorized() else { continue }
        let role = root.role()
        guard allowedTreeRootRoles.contains(role) else { continue }
        if browserMode && !isAllowedBrowserUpdateWindow(title: root.title(), role: role, subrole: root.subrole(), bundleId: bundleId) {
            continue
        }
        if let node = serializeNode(root, depth: 0, maxDepth: maxDepth, budget: &budget,
                                    deadlineAt: deadlineAt, path: [i], browserMode: browserMode, bundleId: bundleId) {
            if role == "AXSheet" { sheets.append(node) } else { windows.append(node) }
        }
        for (si, sh) in root.sheets().enumerated() {
            guard budget > 0, ProcessInfo.processInfo.systemUptime < deadlineAt, sh.isAuthorized() else { break }
            if browserMode && !isAllowedBrowserUpdateWindow(title: sh.title(), role: sh.role(), subrole: sh.subrole(), bundleId: bundleId) {
                continue
            }
            if let sNode = serializeNode(sh, depth: 0, maxDepth: maxDepth, budget: &budget,
                                         deadlineAt: deadlineAt, path: [i, si], browserMode: browserMode, bundleId: bundleId) {
                sheets.append(sNode)
            }
        }
    }
    for (si, sh) in sheetRoots.enumerated() {
        guard budget > 0, ProcessInfo.processInfo.systemUptime < deadlineAt, sh.isAuthorized() else { break }
        if browserMode && !isAllowedBrowserUpdateWindow(title: sh.title(), role: sh.role(), subrole: sh.subrole(), bundleId: bundleId) {
            continue
        }
        if let sNode = serializeNode(sh, depth: 0, maxDepth: maxDepth, budget: &budget,
                                     deadlineAt: deadlineAt, path: [si], browserMode: browserMode, bundleId: bundleId) {
            sheets.append(sNode)
        }
    }
    return (windows, sheets)
}

func handleTrusted(_ params: [String: Any]) -> [String: Any] {
    if let p = params["prompt"] as? NSNumber,
       CFGetTypeID(p) == CFBooleanGetTypeID(), p.boolValue {
        return [
            "ok": false,
            "error": "prompt_refused",
            "message": "trusted is read-only; grant Accessibility in System Settings from the Bosun dashboard",
        ]
    }
    let opts = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: false] as CFDictionary
    return ["ok": true, "trusted": AXIsProcessTrustedWithOptions(opts)]
}

func handleState(_ req: VerifiedRequest, pinnedPids: Set<pid_t>, reason: SessionReason) -> [String: Any] {
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids, reason: reason)
    let allowedPids = Set(apps.map { $0.processIdentifier })
    let pids = apps.map { Int($0.processIdentifier) }
    let browserMode = isBrowserBundle(req.bundleId)
    var windowsOut: [[String: Any]] = []
    var hasModal = false
    for app in apps {
        let axApp = makeAxApp(pid: app.processIdentifier, bundlePath: req.bundlePath)
        let (err, rawWins) = axCopy(axApp, kAXWindowsAttribute)
        if err == .cannotComplete { return ["ok": false, "error": "timeout", "message": "App did not respond"] }
        for win in asAXUIElementArray(rawWins) where elementBelongsToTarget(win, allowedPids: allowedPids) {
            let role = axString(win, kAXRoleAttribute)
            let subrole = axString(win, kAXSubroleAttribute)
            let title = shortTitle(win)
            if role == "AXSheet" || role == "AXDialog" || subrole == "AXDialog" || subrole == "AXSheet" {
                hasModal = true
            }
            if browserMode && !isAllowedBrowserUpdateWindow(title: title, role: role, subrole: subrole, bundleId: req.bundleId) {
                continue
            }
            windowsOut.append(["title": title, "role": role, "subrole": subrole, "size": axSize(win)])
        }
    }
    return ["ok": true, "running": !apps.isEmpty, "pids": pids, "windows": windowsOut,
            "has_modal": hasModal, "security_agent_active": isSecurityAgentActive()]
}

#if BOSUN_TEST_DIALOG
private func syntheticTreeResponse(
    bundleId: String,
    browserMode: Bool,
    maxDepth: Int,
    budget: inout Int,
    deadlineAt: Double
) -> [String: Any]? {
    guard let rawJSON = ProcessInfo.processInfo.environment["BOSUN_TEST_SYNTHETIC_TREE_JSON"],
          !rawJSON.isEmpty,
          let obj = try? JSONSerialization.jsonObject(with: Data(rawJSON.utf8), options: []),
          let dict = obj as? [String: Any] else { return nil }
    let winNodes: [TreeNodeSource] = ((dict["windows"] as? [[String: Any]]) ?? []).map { DictTreeNode(raw: $0) }
    let sheetNodes: [TreeNodeSource] = ((dict["sheets"] as? [[String: Any]]) ?? []).map { DictTreeNode(raw: $0) }
    let serialized = serializeTreeRoots(
        windowRoots: winNodes, sheetRoots: sheetNodes, bundleId: bundleId,
        browserMode: browserMode, maxDepth: maxDepth, budget: &budget, deadlineAt: deadlineAt
    )
    return [
        "ok": true, "bundle_id": bundleId, "windows": serialized.windows, "sheets": serialized.sheets,
        "truncated": budget <= 0, "security_agent_active": (dict["security_agent_active"] as? Bool) ?? false,
    ]
}
#endif

func handleTree(_ req: VerifiedRequest, pinnedPids: Set<pid_t>, reason: SessionReason, deadlineAt: Double) -> [String: Any] {
    let browserMode = isBrowserBundle(req.bundleId)
    let reqDepth = min(14, max(2, (req.params["max_depth"] as? Int) ?? 10))
    let reqNodes = min(600, max(50, (req.params["max_nodes"] as? Int) ?? 400))
    let maxDepth = browserMode ? min(browserTreeMaxDepth, reqDepth) : reqDepth
    var budget = browserMode ? min(browserTreeMaxNodes, reqNodes) : reqNodes

    #if BOSUN_TEST_DIALOG
    if let synthetic = syntheticTreeResponse(
        bundleId: req.bundleId, browserMode: browserMode, maxDepth: maxDepth, budget: &budget, deadlineAt: deadlineAt
    ) {
        return synthetic
    }
    #endif

    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids, reason: reason)
    guard let app = apps.first else { return ["ok": false, "error": "app_not_running"] }
    let allowedPids = Set(apps.map { $0.processIdentifier })
    let axApp = makeAxApp(pid: app.processIdentifier, bundlePath: req.bundlePath)
    let (wErr, rawWins) = axCopy(axApp, kAXWindowsAttribute)
    if wErr == .cannotComplete { return ["ok": false, "error": "timeout", "message": "App did not respond"] }
    let winNodes: [TreeNodeSource] = asAXUIElementArray(rawWins).map { LiveAXNode(element: $0, allowedPids: allowedPids) }
    let serialized = serializeTreeRoots(
        windowRoots: winNodes, sheetRoots: [], bundleId: req.bundleId,
        browserMode: browserMode, maxDepth: maxDepth, budget: &budget, deadlineAt: deadlineAt
    )
    return ["ok": true, "bundle_id": req.bundleId, "windows": serialized.windows, "sheets": serialized.sheets,
            "truncated": budget <= 0, "security_agent_active": isSecurityAgentActive()]
}
