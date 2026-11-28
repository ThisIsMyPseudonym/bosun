// macOS session checks, Accessibility helpers, and per-verb handlers scoped strictly to target PIDs.
import ApplicationServices
import Cocoa
import Darwin

let axTimeoutSeconds: Float = 2.0
let maxValueChars = 200
let allowedTreeRootRoles: Set<String> = ["AXWindow", "AXSheet", "AXDialog"]

func isScreenLocked() -> Bool {
    guard let info = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
    if (info["CGSSessionScreenIsLocked"] as? Bool) == true { return true }
    if (info[kCGSessionOnConsoleKey as String] as? Bool) == false { return true }
    return false
}

func isSecurityAgentActive() -> Bool {
    let ids: Set<String> = ["com.apple.SecurityAgent", "com.apple.authorizationhost"]
    let pids = Set(NSWorkspace.shared.runningApplications.filter {
        guard let bid = $0.bundleIdentifier else { return false }
        return ids.contains(bid)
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
    if let arr = obj as? [AnyObject] {
        return arr.compactMap(asAXUIElement)
    }
    if let single = asAXUIElement(obj) {
        return [single]
    }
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

func serializeNode(
    _ el: AXUIElement,
    allowedPids: Set<pid_t>,
    depth: Int,
    maxDepth: Int,
    budget: inout Int,
    deadlineAt: Double,
    path: [Int]
) -> [String: Any]? {
    guard budget > 0, ProcessInfo.processInfo.systemUptime < deadlineAt,
          elementBelongsToTarget(el, allowedPids: allowedPids) else { return nil }
    budget -= 1
    let role = axString(el, kAXRoleAttribute)
    let subrole = axString(el, kAXSubroleAttribute)
    let title = shortTitle(el)
    let enabled = axBool(el, kAXEnabledAttribute)
    // Never read AXIdentifier, AXValue, or descend into content for redacted roles or editable subroles.
    if isRedactedNode(role: role, subrole: subrole) {
        return ["role": role, "subrole": subrole, "title": title, "enabled": enabled]
    }
    let identifier = shortIdentifier(el)
    let rawVal = axString(el, kAXValueAttribute)
    let value = rawVal.count > maxValueChars ? String(rawVal.prefix(maxValueChars)) : rawVal
    var childrenOut: [[String: Any]] = []
    if depth < maxDepth && budget > 0 && ProcessInfo.processInfo.systemUptime < deadlineAt {
        for (idx, child) in axChildren(el).enumerated() {
            guard budget > 0, ProcessInfo.processInfo.systemUptime < deadlineAt else { break }
            if let serialized = serializeNode(
                child, allowedPids: allowedPids, depth: depth + 1, maxDepth: maxDepth,
                budget: &budget, deadlineAt: deadlineAt, path: path + [idx]
            ) {
                childrenOut.append(serialized)
            }
        }
    }
    return [
        "role": role, "subrole": subrole, "title": title, "identifier": identifier,
        "value": value, "enabled": enabled, "actions": axActions(el),
        "path": path, "children": childrenOut,
    ]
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

func handleState(_ req: VerifiedRequest, pinnedPids: Set<pid_t>) -> [String: Any] {
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids)
    let allowedPids = Set(apps.map { $0.processIdentifier })
    let pids = apps.map { Int($0.processIdentifier) }
    var windowsOut: [[String: Any]] = []
    var hasModal = false
    for app in apps {
        let axApp = makeAxApp(pid: app.processIdentifier, bundlePath: req.bundlePath)
        let (err, rawWins) = axCopy(axApp, kAXWindowsAttribute)
        if err == .cannotComplete { return ["ok": false, "error": "timeout", "message": "App did not respond"] }
        for win in asAXUIElementArray(rawWins) where elementBelongsToTarget(win, allowedPids: allowedPids) {
            let role = axString(win, kAXRoleAttribute)
            let subrole = axString(win, kAXSubroleAttribute)
            if role == "AXSheet" || role == "AXDialog" || subrole == "AXDialog" || subrole == "AXSheet" {
                hasModal = true
            }
            windowsOut.append(["title": shortTitle(win), "role": role,
                               "subrole": subrole, "size": axSize(win)])
        }
    }
    return ["ok": true, "running": !apps.isEmpty, "pids": pids, "windows": windowsOut,
            "has_modal": hasModal, "security_agent_active": isSecurityAgentActive()]
}

func handleTree(_ req: VerifiedRequest, pinnedPids: Set<pid_t>, deadlineAt: Double) -> [String: Any] {
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids)
    guard let app = apps.first else { return ["ok": false, "error": "app_not_running"] }
    let allowedPids = Set(apps.map { $0.processIdentifier })
    let axApp = makeAxApp(pid: app.processIdentifier, bundlePath: req.bundlePath)
    let maxDepth = min(14, max(2, (req.params["max_depth"] as? Int) ?? 10))
    var budget = min(600, max(50, (req.params["max_nodes"] as? Int) ?? 400))
    let (wErr, rawWins) = axCopy(axApp, kAXWindowsAttribute)
    if wErr == .cannotComplete { return ["ok": false, "error": "timeout", "message": "App did not respond"] }
    let roots = asAXUIElementArray(rawWins)
    var windows: [[String: Any]] = []
    var sheets: [[String: Any]] = []
    for (i, r) in roots.enumerated() {
        guard budget > 0, ProcessInfo.processInfo.systemUptime < deadlineAt,
              elementBelongsToTarget(r, allowedPids: allowedPids) else { continue }
        let role = axString(r, kAXRoleAttribute)
        guard allowedTreeRootRoles.contains(role) else { continue }
        if let node = serializeNode(r, allowedPids: allowedPids, depth: 0, maxDepth: maxDepth,
                                    budget: &budget, deadlineAt: deadlineAt, path: [i]) {
            if role == "AXSheet" { sheets.append(node) } else { windows.append(node) }
        }
        let (_, rawSheets) = axCopy(r, "AXSheets")
        for (si, sh) in asAXUIElementArray(rawSheets).enumerated() {
            guard budget > 0, ProcessInfo.processInfo.systemUptime < deadlineAt,
                  elementBelongsToTarget(sh, allowedPids: allowedPids) else { break }
            if let sNode = serializeNode(sh, allowedPids: allowedPids, depth: 0, maxDepth: maxDepth,
                                         budget: &budget, deadlineAt: deadlineAt, path: [i, si]) {
                sheets.append(sNode)
            }
        }
    }
    return ["ok": true, "bundle_id": req.bundleId, "windows": windows, "sheets": sheets,
            "truncated": budget <= 0, "security_agent_active": isSecurityAgentActive()]
}

func resolveElement(_ axApp: AXUIElement, allowedPids: Set<pid_t>, rootName: String, path: [Int]) -> AXUIElement? {
    let attr: String = rootName == "menu_bar" ? kAXMenuBarAttribute
        : (rootName == "menu_extras" ? "AXExtrasMenuBar" : kAXWindowsAttribute)
    let (_, raw) = axCopy(axApp, attr)
    let roots = asAXUIElementArray(raw)
    guard let first = path.first, first >= 0 && first < roots.count else { return nil }
    var cur = roots[first]
    guard elementBelongsToTarget(cur, allowedPids: allowedPids) else { return nil }
    for step in path.dropFirst() {
        let kids = axChildren(cur)
        guard step >= 0 && step < kids.count else { return nil }
        cur = kids[step]
        guard elementBelongsToTarget(cur, allowedPids: allowedPids) else { return nil }
    }
    return cur
}

func handlePress(_ req: VerifiedRequest, pinnedPids: Set<pid_t>) -> [String: Any] {
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids)
    guard let app = apps.first else { return ["ok": false, "error": "app_not_running"] }
    let allowedPids = Set(apps.map { $0.processIdentifier })
    guard let root = req.params["root"] as? String,
          let rawPath = req.params["path"] as? [Int], !rawPath.isEmpty,
          let wantRole = req.params["role"] as? String,
          let wantTitle = req.params["title"] as? String else {
        return ["ok": false, "error": "invalid_params"]
    }
    let axApp = makeAxApp(pid: app.processIdentifier, bundlePath: req.bundlePath)
    guard let el = resolveElement(axApp, allowedPids: allowedPids, rootName: root, path: rawPath) else {
        return ["ok": false, "error": "element_not_found"]
    }
    guard elementBelongsToTarget(el, allowedPids: allowedPids) else {
        return ["ok": false, "error": "pid_mismatch"]
    }
    let curRole = axString(el, kAXRoleAttribute)
    let curTitle = shortTitle(el)
    guard curRole == wantRole && curTitle == wantTitle else {
        return ["ok": false, "error": "element_changed", "role": curRole, "title": curTitle]
    }
    let err = AXUIElementPerformAction(el, kAXPressAction as CFString)
    if err == .cannotComplete { return ["ok": false, "error": "timeout"] }
    return err == .success ? ["ok": true] : ["ok": false, "error": "ax_error", "code": Int(err.rawValue)]
}

func handleKey(_ req: VerifiedRequest, pinnedPids: Set<pid_t>) -> [String: Any] {
    let keyTable: [String: (CGKeyCode, CGEventFlags)] = [
        "Return": (36, []), "Escape": (53, []), "Tab": (48, []), "Shift-Tab": (48, .maskShift),
        "Space": (49, []), "Left": (123, []), "Right": (124, []), "Down": (125, []), "Up": (126, []),
    ]
    guard let name = req.params["key"] as? String, let (code, flags) = keyTable[name] else {
        return ["ok": false, "error": "disallowed_key"]
    }
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids)
    guard let app = apps.first, !app.isTerminated, app.processIdentifier > 0 else {
        return ["ok": false, "error": "app_not_running"]
    }
    let allowedPids = Set(apps.map { $0.processIdentifier })
    let axApp = makeAxApp(pid: app.processIdentifier, bundlePath: req.bundlePath)
    let (_, rawFocused) = axCopy(axApp, kAXFocusedUIElementAttribute)
    if let el = asAXUIElement(rawFocused) {
        guard elementBelongsToTarget(el, allowedPids: allowedPids) else {
            return ["ok": false, "error": "pid_mismatch"]
        }
    }
    guard let down = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: true),
          let up = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: false) else {
        return ["ok": false, "error": "event_failed"]
    }
    down.flags = flags; up.flags = flags
    down.postToPid(app.processIdentifier)
    up.postToPid(app.processIdentifier)
    return ["ok": true]
}

func handleMenu(_ req: VerifiedRequest, pinnedPids: Set<pid_t>) -> [String: Any] {
    guard let titles = req.params["titles"] as? [String], !titles.isEmpty else {
        return ["ok": false, "error": "invalid_params"]
    }
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids)
    guard let app = apps.first else { return ["ok": false, "error": "app_not_running"] }
    let allowedPids = Set(apps.map { $0.processIdentifier })
    let useExtras = (req.params["extras"] as? Bool) == true
    let shouldActivate = (req.params["activate"] as? Bool) ?? true
    if !useExtras && shouldActivate { app.activate(options: []) }
    let axApp = makeAxApp(pid: app.processIdentifier, bundlePath: req.bundlePath)
    let (_, rawRoot) = axCopy(axApp, useExtras ? "AXExtrasMenuBar" : kAXMenuBarAttribute)
    guard var current = asAXUIElement(rawRoot) else { return ["ok": false, "error": "menu_not_found"] }
    guard elementBelongsToTarget(current, allowedPids: allowedPids) else {
        return ["ok": false, "error": "pid_mismatch"]
    }
    for title in titles {
        var next: AXUIElement?
        for child in axChildren(current) where elementBelongsToTarget(child, allowedPids: allowedPids) {
            let t = axString(child, kAXTitleAttribute)
            if t == title { next = child; break }
            for sub in axChildren(child)
            where elementBelongsToTarget(sub, allowedPids: allowedPids) && axString(sub, kAXTitleAttribute) == title {
                next = sub; break
            }
            if next != nil { break }
        }
        guard let found = next else { return ["ok": false, "error": "menu_item_not_found", "missing": title] }
        current = found
    }
    guard elementBelongsToTarget(current, allowedPids: allowedPids) else {
        return ["ok": false, "error": "pid_mismatch"]
    }
    let err = AXUIElementPerformAction(current, kAXPressAction as CFString)
    return err == .success ? ["ok": true] : ["ok": false, "error": "ax_error", "code": Int(err.rawValue)]
}

func handleQuit(_ req: VerifiedRequest, pinnedPids: Set<pid_t>) -> [String: Any] {
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids)
    var count = 0
    for app in apps where app.terminate() { count += 1 }
    return ["ok": true, "terminated": count]
}
