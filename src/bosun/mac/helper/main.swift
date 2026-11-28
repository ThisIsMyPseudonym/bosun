// Bosun Helper entrypoint: enforces an overall request deadline, connects to Bosun's private 0700 Unix
// socket, receives the per-launch key handshake frame, verifies the HMAC-signed request, enforces target
// policy, monitors peer disconnect while dispatching once, and exits immediately.
import ApplicationServices
import Darwin
import Foundation

let defaultRequestDeadlineSeconds: Double = 20.0
let maxRequestDeadlineSeconds: Double = 20.0
let minRequestDeadlineSeconds: Double = 0.1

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

func dispatch(_ req: VerifiedRequest, deadlineAt: Double) -> [String: Any] {
    if req.verb == "trusted" { return handleTrusted(req.params) }
    if let refusal = validateTarget(bundleId: req.bundleId, bundlePath: req.bundlePath) {
        return ["ok": false, "error": "target_refused", "message": refusal]
    }
    #if BOSUN_TEST_SLOW_PATH
    if let sleepMs = req.params["_test_sleep_ms"] as? Int, sleepMs > 0 {
        usleep(useconds_t(min(sleepMs, 30_000) * 1000))
    }
    #endif
    if req.verb == "quit" { return handleQuit(req) }
    if isScreenLocked() { return ["ok": false, "error": "screen_locked", "message": "Unlock your Mac and try again"] }
    if !AXIsProcessTrusted() { return ["ok": false, "error": "untrusted", "message": "Accessibility permission is not granted"] }
    switch req.verb {
    case "state": return handleState(req)
    case "tree": return handleTree(req, deadlineAt: deadlineAt)
    case "press": return handlePress(req)
    case "key": return handleKey(req)
    case "menu": return handleMenu(req)
    default: return ["ok": false, "error": "unsupported_verb"]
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
    let watchdog = startDeadlineWatchdog(seconds: deadline)
    defer { watchdog.cancel() }
    let deadlineAt = ProcessInfo.processInfo.systemUptime + deadline

    guard let sockPath = parseArg("--sock") else { return 2 }
    guard let fd = connectSocket(sockPath, timeoutSeconds: deadline) else { return 3 }
    defer { Darwin.close(fd) }
    guard let key = readLaunchKey(fd: fd) else { return 2 }
    guard let frame = readFrame(fd: fd, maxBytes: maxRequestBytes),
          let rawObj = try? JSONSerialization.jsonObject(with: frame, options: []),
          let rawDict = rawObj as? [String: Any] else { return 4 }
    let nonce = (rawDict["nonce"] as? String) ?? ""
    guard let req = verifyRequest(key: key, raw: rawDict) else {
        if !nonce.isEmpty, let reply = signReply(key: key, nonce: nonce, payload: ["ok": false, "error": "auth_failed"]) {
            _ = writeFrame(fd: fd, data: reply, maxBytes: maxReplyBytes)
        }
        return 5
    }
    let peerMonitor = PeerDisconnectMonitor(fd: fd)
    let payload = dispatch(req, deadlineAt: deadlineAt)
    peerMonitor.stop()
    guard let reply = signReply(key: key, nonce: req.nonce, payload: payload),
          writeFrame(fd: fd, data: reply, maxBytes: maxReplyBytes) else { return 6 }
    return 0
}

exit(run())
