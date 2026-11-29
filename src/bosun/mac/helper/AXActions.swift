// Target-scoped Accessibility action handlers: press, key, menu, and quit.
import ApplicationServices
import Cocoa
import Darwin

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

private func ancestorRolesToWindow(
    _ el: AXUIElement, window: AXUIElement, allowedPids: Set<pid_t>
) -> [(role: String, subrole: String)]? {
    var roles: [(role: String, subrole: String)] = []
    var cur = el
    for _ in 0..<64 {
        let (_, rawParent) = axCopy(cur, kAXParentAttribute)
        guard let parent = asAXUIElement(rawParent),
              elementBelongsToTarget(parent, allowedPids: allowedPids) else { return nil }
        if CFEqual(parent, window) { return roles }
        let pRole = axString(parent, kAXRoleAttribute)
        if pRole == "AXApplication" { return nil }
        roles.append((role: pRole, subrole: axString(parent, kAXSubroleAttribute)))
        cur = parent
    }
    return nil
}

private func validateBrowserPressTarget(_ el: AXUIElement, allowedPids: Set<pid_t>, bundleId: String) -> String? {
    let (_, rawWin) = axCopy(el, kAXWindowAttribute)
    guard let win = asAXUIElement(rawWin), elementBelongsToTarget(win, allowedPids: allowedPids) else {
        return "Press in a browser is limited to its About/Update window"
    }
    guard let ancestors = ancestorRolesToWindow(el, window: win, allowedPids: allowedPids) else {
        return "Press in a browser could not verify element ancestry to its About/Update window"
    }
    return validateBrowserPressPolicy(
        windowTitle: shortTitle(win),
        windowRole: axString(win, kAXRoleAttribute),
        windowSubrole: axString(win, kAXSubroleAttribute),
        elementRole: axString(el, kAXRoleAttribute),
        elementSubrole: axString(el, kAXSubroleAttribute),
        elementTitle: shortTitle(el),
        ancestorRoles: ancestors,
        bundleId: bundleId
    )
}

#if BOSUN_TEST_DIALOG
private func syntheticPressResponse(_ req: VerifiedRequest) -> [String: Any]? {
    guard let rawJSON = ProcessInfo.processInfo.environment["BOSUN_TEST_SYNTHETIC_TREE_JSON"],
          !rawJSON.isEmpty,
          let obj = try? JSONSerialization.jsonObject(with: Data(rawJSON.utf8), options: []),
          let dict = obj as? [String: Any] else { return nil }
    guard let root = req.params["root"] as? String,
          let rawPath = req.params["path"] as? [Int], !rawPath.isEmpty,
          let wantRole = req.params["role"] as? String,
          let wantTitle = req.params["title"] as? String else {
        return ["ok": false, "error": "invalid_params"]
    }
    let roots = (dict[root] as? [[String: Any]]) ?? []
    guard let first = rawPath.first, first >= 0 && first < roots.count else {
        return ["ok": false, "error": "element_not_found"]
    }
    let winDict = roots[first]
    var cur = winDict
    var ancestors: [(role: String, subrole: String)] = []
    for (idx, step) in rawPath.dropFirst().enumerated() {
        let kids = (cur["children"] as? [[String: Any]]) ?? []
        guard step >= 0 && step < kids.count else { return ["ok": false, "error": "element_not_found"] }
        if idx > 0 {
            ancestors.append((role: (cur["role"] as? String) ?? "", subrole: (cur["subrole"] as? String) ?? ""))
        }
        cur = kids[step]
    }
    let curRole = (cur["role"] as? String) ?? ""
    let curSubrole = (cur["subrole"] as? String) ?? ""
    let curTitle = (cur["title"] as? String) ?? (cur["description"] as? String) ?? ""
    if isBrowserBundle(req.bundleId),
       let msg = validateBrowserPressPolicy(
           windowTitle: (winDict["title"] as? String) ?? "",
           windowRole: (winDict["role"] as? String) ?? "",
           windowSubrole: (winDict["subrole"] as? String) ?? "",
           elementRole: curRole, elementSubrole: curSubrole, elementTitle: curTitle,
           ancestorRoles: ancestors, bundleId: req.bundleId
       ) {
        return ["ok": false, "error": "target_refused", "message": msg]
    }
    guard curRole == wantRole && curTitle == wantTitle else {
        return ["ok": false, "error": "element_changed", "role": curRole, "title": curTitle]
    }
    return ["ok": true]
}
#endif

func handlePress(_ req: VerifiedRequest, pinnedPids: Set<pid_t>, reason: SessionReason) -> [String: Any] {
    if let denial = checkBrowserVerbAllowed(verb: "press", params: req.params, bundleId: req.bundleId, reason: reason) {
        return ["ok": false, "error": "verb_not_allowed", "message": denial]
    }
    #if BOSUN_TEST_DIALOG
    if let synthetic = syntheticPressResponse(req) { return synthetic }
    #endif
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids, reason: reason)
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
    if isBrowserBundle(req.bundleId),
       let msg = validateBrowserPressTarget(el, allowedPids: allowedPids, bundleId: req.bundleId) {
        return ["ok": false, "error": "target_refused", "message": msg]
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

func handleKey(_ req: VerifiedRequest, pinnedPids: Set<pid_t>, reason: SessionReason) -> [String: Any] {
    if let denial = checkBrowserVerbAllowed(verb: "key", params: req.params, bundleId: req.bundleId, reason: reason) {
        return ["ok": false, "error": "verb_not_allowed", "message": denial]
    }
    let keyTable: [String: (CGKeyCode, CGEventFlags)] = [
        "Return": (36, []), "Escape": (53, []), "Tab": (48, []), "Shift-Tab": (48, .maskShift),
        "Space": (49, []), "Left": (123, []), "Right": (124, []), "Down": (125, []), "Up": (126, []),
    ]
    guard let name = req.params["key"] as? String, let (code, flags) = keyTable[name] else {
        return ["ok": false, "error": "disallowed_key"]
    }
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids, reason: reason)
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

func handleMenu(_ req: VerifiedRequest, pinnedPids: Set<pid_t>, reason: SessionReason) -> [String: Any] {
    if let denial = checkBrowserVerbAllowed(verb: "menu", params: req.params, bundleId: req.bundleId, reason: reason) {
        return ["ok": false, "error": "verb_not_allowed", "message": denial]
    }
    guard let titles = req.params["titles"] as? [String], !titles.isEmpty else {
        return ["ok": false, "error": "invalid_params"]
    }
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids, reason: reason)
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
            if axString(child, kAXTitleAttribute) == title { next = child; break }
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

func handleQuit(_ req: VerifiedRequest, pinnedPids: Set<pid_t>, reason: SessionReason) -> [String: Any] {
    if let denial = checkBrowserVerbAllowed(verb: "quit", params: req.params, bundleId: req.bundleId, reason: reason) {
        return ["ok": false, "error": "verb_not_allowed", "message": denial]
    }
    let apps = targetApps(bundleId: req.bundleId, bundlePath: req.bundlePath, pinnedPids: pinnedPids, reason: reason)
    var count = 0
    for app in apps where app.terminate() { count += 1 }
    return ["ok": true, "terminated": count]
}
