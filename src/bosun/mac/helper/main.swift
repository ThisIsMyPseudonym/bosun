// Bosun Helper entrypoint: enforces an overall deadline, connects to Bosun's private 0700 Unix socket,
// receives the per-launch key handshake frame, requires a native user-confirmed `begin` session for all
// target-app verbs (except read-only `trusted`), enforces target/PID pinning, monitors peer disconnect,
// and exits on `end`, decline, disconnect, or deadline.
import ApplicationServices
import Cocoa
import Darwin
import Foundation

let defaultRequestDeadlineSeconds: Double = 20.0
let maxRequestDeadlineSeconds: Double = maxBeginSessionDeadlineSeconds
let minRequestDeadlineSeconds: Double = 0.1
let perStepDeadlineSeconds: Double = 20.0

struct ActiveSession {
    let bundleId: String
    let bundlePath: String
    let appName: String
    let reason: SessionReason
    var pinnedPids: Set<pid_t>
    var pinnedExecutablePath: String?
}

func startDeadlineWatchdog(seconds: Double) -> DispatchSourceTimer {
    let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
    let ns = Int(max(minRequestDeadlineSeconds, seconds) * 1_000_000_000)
    timer.schedule(deadline: .now() + .nanoseconds(ns))
    timer.setEventHandler {
        Darwin._exit(124)
    }
    timer.resume()
    return timer
}

func readAuthenticatedRequest(fd: Int32, key: String, seenNonces: inout Set<String>) -> (VerifiedRequest?, Int32) {
    guard let frame = readFrame(fd: fd, maxBytes: maxRequestBytes) else { return (nil, 0) }
    guard let rawObj = try? JSONSerialization.jsonObject(with: frame, options: []),
          let rawDict = rawObj as? [String: Any] else { return (nil, 4) }
    let nonce = (rawDict["nonce"] as? String) ?? ""
    guard let req = verifyRequest(key: key, raw: rawDict), !seenNonces.contains(req.nonce) else {
        if !nonce.isEmpty, let reply = signReply(key: key, nonce: nonce, payload: ["ok": false, "error": "auth_failed"]) {
            _ = writeFrame(fd: fd, data: reply, maxBytes: maxReplyBytes)
        }
        return (nil, 5)
    }
    seenNonces.insert(req.nonce)
    return (req, 0)
}

func sendSignedReply(fd: Int32, key: String, nonce: String, payload: [String: Any]) -> Bool {
    guard let reply = signReply(key: key, nonce: nonce, payload: payload) else { return false }
    return writeFrame(fd: fd, data: reply, maxBytes: maxReplyBytes)
}

func isProcessAlive(_ pid: pid_t) -> Bool {
    if let app = NSRunningApplication(processIdentifier: pid), !app.isTerminated {
        return true
    }
    if Darwin.kill(pid, 0) == 0 { return true }
    return errno == EPERM
}

func runningCandidates(bundleId: String, bundlePath: String, reason: SessionReason) -> [CandidateProcess] {
    targetApps(bundleId: bundleId, bundlePath: bundlePath, reason: reason).compactMap { app in
        guard let exe = app.executableURL?.path,
              let bUrl = app.bundleURL?.path,
              let bid = app.bundleIdentifier else { return nil }
        return CandidateProcess(pid: app.processIdentifier, bundleId: bid, bundlePath: bUrl, executablePath: exe)
    }
}

func checkSessionTarget(_ req: VerifiedRequest, session: inout ActiveSession) -> String? {
    let stdPath = URL(fileURLWithPath: req.bundlePath).standardizedFileURL.path
    guard req.bundleId == session.bundleId && stdPath == session.bundlePath else {
        return "Request target does not match confirmed session"
    }
    let repinned = resolveRepinnedPids(
        sessionBundleId: session.bundleId,
        sessionBundlePath: session.bundlePath,
        currentPinnedPids: session.pinnedPids,
        pinnedExecutablePath: session.pinnedExecutablePath,
        pidAlive: isProcessAlive,
        candidates: runningCandidates(bundleId: session.bundleId, bundlePath: session.bundlePath, reason: session.reason),
        reason: session.reason
    )
    session.pinnedPids = repinned.pids
    session.pinnedExecutablePath = repinned.executablePath
    if let pidNum = req.params["pid"] as? NSNumber, CFGetTypeID(pidNum) != CFBooleanGetTypeID() {
        let wantPid = pid_t(pidNum.int32Value)
        guard !session.pinnedPids.isEmpty && session.pinnedPids.contains(wantPid) else {
            return "Request PID does not match confirmed session"
        }
    }
    return nil
}

private func checkAccessibilityReady(verb: String) -> [String: Any]? {
    #if BOSUN_TEST_DIALOG
    let syntheticActive = (verb == "tree" || verb == "press")
        && !(ProcessInfo.processInfo.environment["BOSUN_TEST_SYNTHETIC_TREE_JSON"] ?? "").isEmpty
    if syntheticActive { return nil }
    #endif
    if isScreenLocked() { return ["ok": false, "error": "screen_locked", "message": "Unlock your Mac and try again"] }
    if !AXIsProcessTrusted() {
        return ["ok": false, "error": "untrusted", "message": "Accessibility permission is not granted"]
    }
    return nil
}

func dispatchSessionVerb(_ req: VerifiedRequest, session: inout ActiveSession, deadlineAt: Double) -> [String: Any] {
    if let mismatch = checkSessionTarget(req, session: &session) {
        return ["ok": false, "error": "target_mismatch", "message": mismatch]
    }
    if let refusal = validateTarget(bundleId: session.bundleId, bundlePath: session.bundlePath, reason: session.reason) {
        return ["ok": false, "error": "target_refused", "message": refusal]
    }
    if session.reason == .recordTree && req.verb != "tree" && req.verb != "state" {
        return ["ok": false, "error": "verb_not_allowed", "message": "This session is read-only (record_tree)"]
    }
    if let denial = checkBrowserVerbAllowed(
        verb: req.verb, params: req.params, bundleId: session.bundleId, reason: session.reason
    ) {
        return ["ok": false, "error": "verb_not_allowed", "message": denial]
    }
    #if BOSUN_TEST_SLOW_PATH
    if let sleepMs = req.params["_test_sleep_ms"] as? Int, sleepMs > 0 {
        usleep(useconds_t(min(sleepMs, 30_000) * 1000))
    }
    #endif
    let pids = session.pinnedPids
    if req.verb == "quit" { return handleQuit(req, pinnedPids: pids, reason: session.reason) }
    if let blocked = checkAccessibilityReady(verb: req.verb) { return blocked }
    let stepDeadline = min(deadlineAt, ProcessInfo.processInfo.systemUptime + perStepDeadlineSeconds)
    switch req.verb {
    case "state": return handleState(req, pinnedPids: pids, reason: session.reason)
    case "tree": return handleTree(req, pinnedPids: pids, reason: session.reason, deadlineAt: stepDeadline)
    case "press": return handlePress(req, pinnedPids: pids, reason: session.reason)
    case "key": return handleKey(req, pinnedPids: pids, reason: session.reason)
    case "menu": return handleMenu(req, pinnedPids: pids, reason: session.reason)
    default: return ["ok": false, "error": "unsupported_verb"]
    }
}

private func buildAllowedSession(
    bundleId: String,
    stdPath: String,
    appName: String,
    reason: SessionReason,
    sessionSeconds: Int
) -> (ActiveSession, [String: Any]) {
    let initialApps = targetApps(bundleId: bundleId, bundlePath: stdPath, reason: reason)
    let initialPids = Set(initialApps.map { $0.processIdentifier })
    let initialExec = initialApps.first?.executableURL?.resolvingSymlinksInPath().standardizedFileURL.path
        ?? expectedExecutablePath(bundlePath: stdPath)
    let session = ActiveSession(
        bundleId: bundleId, bundlePath: stdPath, appName: appName,
        reason: reason, pinnedPids: initialPids, pinnedExecutablePath: initialExec
    )
    let payload: [String: Any] = [
        "ok": true, "confirmed": true, "app_name": appName, "bundle_id": session.bundleId,
        "bundle_path": session.bundlePath, "deadline_seconds": sessionSeconds,
        "pids": initialPids.map { Int($0) }.sorted(),
    ]
    return (session, payload)
}

func handleBegin(_ req: VerifiedRequest, fd: Int32, sessionDeadlineSeconds: Double) -> (ActiveSession?, [String: Any]) {
    guard let rawReason = req.params["reason"] as? String,
          let reason = SessionReason(rawValue: rawReason) else {
        return (nil, ["ok": false, "error": "invalid_reason", "message": "Unsupported confirmation reason"])
    }
    if let refusal = validateTarget(bundleId: req.bundleId, bundlePath: req.bundlePath, reason: reason) {
        return (nil, ["ok": false, "error": "target_refused", "message": refusal])
    }
    if otherHelperInstanceRunning() {
        return (nil, ["ok": false, "error": "busy", "message": "Another Bosun Helper dialog or session is already active."])
    }
    let dialogLock: DialogLock
    switch acquireDialogLock() {
    case .acquired(let lock): dialogLock = lock
    case .busy:
        return (nil, ["ok": false, "error": "busy", "message": "Another Bosun Helper confirmation dialog is already open."])
    case .rateLimited:
        return (nil, ["ok": false, "error": "rate_limited", "message": "A confirmation dialog was just shown. Wait a few seconds and try again."])
    }
    let stdPath = URL(fileURLWithPath: req.bundlePath).standardizedFileURL.path
    let appName = resolveAppDisplayName(bundlePath: stdPath, bundleId: req.bundleId)
    let cappedDeadline = min(maxBeginSessionDeadlineSeconds, max(minRequestDeadlineSeconds, sessionDeadlineSeconds))
    let content = buildDialogContent(appName: appName, reason: reason, sessionSeconds: cappedDeadline, bundleId: req.bundleId)
    let peerMonitor = PeerDisconnectMonitor(fd: fd)
    let outcome = showConfirmationDialog(content: content, timeoutSeconds: dialogTimeoutSeconds)
    peerMonitor.stop()
    dialogLock.touchAndRelease()

    switch outcome {
    case .cancelled:
        return (nil, ["ok": false, "error": "declined", "reason": "cancelled", "message": "Cancelled by user"])
    case .timedOut:
        return (nil, ["ok": false, "error": "declined", "reason": "timeout", "message": "Confirmation dialog timed out"])
    case .allowed:
        let (session, payload) = buildAllowedSession(
            bundleId: req.bundleId, stdPath: stdPath, appName: appName,
            reason: reason, sessionSeconds: content.sessionSeconds
        )
        return (session, payload)
    }
}

func runSessionLoop(fd: Int32, key: String, session: inout ActiveSession, seenNonces: inout Set<String>, deadlineAt: Double) -> Int32 {
    while true {
        let remaining = deadlineAt - ProcessInfo.processInfo.systemUptime
        if remaining <= 0 { return 124 }
        setSocketReadTimeout(fd: fd, seconds: remaining)
        let (maybeReq, errCode) = readAuthenticatedRequest(fd: fd, key: key, seenNonces: &seenNonces)
        guard let req = maybeReq else { return errCode }

        if req.verb == "end" {
            return sendSignedReply(fd: fd, key: key, nonce: req.nonce, payload: ["ok": true, "ended": true]) ? 0 : 6
        }
        if req.verb == "begin" {
            let refusal: [String: Any] = [
                "ok": false, "error": "session_already_active",
                "message": "Only one begin per helper launch is allowed",
            ]
            if !sendSignedReply(fd: fd, key: key, nonce: req.nonce, payload: refusal) { return 6 }
            continue
        }
        if req.verb == "trusted" {
            let refusal: [String: Any] = [
                "ok": false, "error": "unsupported_in_session",
                "message": "trusted cannot run inside a session",
            ]
            if !sendSignedReply(fd: fd, key: key, nonce: req.nonce, payload: refusal) { return 6 }
            continue
        }
        let peerMonitor = PeerDisconnectMonitor(fd: fd)
        let payload = dispatchSessionVerb(req, session: &session, deadlineAt: deadlineAt)
        peerMonitor.stop()
        if !sendSignedReply(fd: fd, key: key, nonce: req.nonce, payload: payload) { return 6 }
    }
}

func parseArg(_ flag: String) -> String? {
    let args = CommandLine.arguments
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

func parseDeadlineArg() -> Double {
    guard let raw = parseArg("--deadline"), let val = Double(raw), val.isFinite else {
        return defaultRequestDeadlineSeconds
    }
    return min(maxRequestDeadlineSeconds, max(minRequestDeadlineSeconds, val))
}

func run() -> Int32 {
    let deadline = parseDeadlineArg()
    let handshakeTimeout = min(defaultRequestDeadlineSeconds, deadline)
    var watchdog = startDeadlineWatchdog(seconds: handshakeTimeout)
    defer { watchdog.cancel() }

    guard let sockPath = parseArg("--sock") else { return 2 }
    guard let fd = connectSocket(sockPath, timeoutSeconds: handshakeTimeout) else { return 3 }
    defer { Darwin.close(fd) }
    guard let key = readLaunchKey(fd: fd) else { return 2 }

    var seenNonces: Set<String> = []
    let (maybeFirst, errCode) = readAuthenticatedRequest(fd: fd, key: key, seenNonces: &seenNonces)
    guard let firstReq = maybeFirst else { return errCode == 0 ? 4 : errCode }

    if firstReq.verb == "trusted" {
        let peerMonitor = PeerDisconnectMonitor(fd: fd)
        let payload = handleTrusted(firstReq.params)
        peerMonitor.stop()
        return sendSignedReply(fd: fd, key: key, nonce: firstReq.nonce, payload: payload) ? 0 : 6
    }
    if firstReq.verb != "begin" {
        let refusal: [String: Any] = [
            "ok": false, "error": "session_required",
            "message": "A confirmed begin frame is required before running verbs",
        ]
        return sendSignedReply(fd: fd, key: key, nonce: firstReq.nonce, payload: refusal) ? 0 : 6
    }

    // The confirmation dialog has its own 60 s timeout; do not burn the session deadline while waiting for Allow.
    watchdog.cancel()
    watchdog = startDeadlineWatchdog(seconds: dialogTimeoutSeconds + 10.0)
    let (maybeSession, beginPayload) = handleBegin(firstReq, fd: fd, sessionDeadlineSeconds: deadline)
    guard sendSignedReply(fd: fd, key: key, nonce: firstReq.nonce, payload: beginPayload) else { return 6 }
    guard var session = maybeSession else { return 0 }

    // Start the confirmed session deadline at Allow, not at helper launch.
    watchdog.cancel()
    watchdog = startDeadlineWatchdog(seconds: deadline)
    let sessionDeadlineAt = ProcessInfo.processInfo.systemUptime + deadline
    return runSessionLoop(fd: fd, key: key, session: &session, seenNonces: &seenNonces, deadlineAt: sessionDeadlineAt)
}

exit(run())
