// Bosun Helper entrypoint: connects to Bosun's private 0700 Unix socket, receives the per-launch key
// handshake frame, verifies the HMAC-signed request, enforces target policy, dispatches once, and exits.
import ApplicationServices
import Darwin
import Foundation

func dispatch(_ req: VerifiedRequest) -> [String: Any] {
    if req.verb == "trusted" { return handleTrusted(req.params) }
    if let refusal = validateTarget(bundleId: req.bundleId, bundlePath: req.bundlePath) {
        return ["ok": false, "error": "target_refused", "message": refusal]
    }
    if req.verb == "quit" { return handleQuit(req) }
    if isScreenLocked() { return ["ok": false, "error": "screen_locked", "message": "Unlock your Mac and try again"] }
    if !AXIsProcessTrusted() { return ["ok": false, "error": "untrusted", "message": "Accessibility permission is not granted"] }
    switch req.verb {
    case "state": return handleState(req)
    case "tree": return handleTree(req)
    case "press": return handlePress(req)
    case "key": return handleKey(req)
    case "menu": return handleMenu(req)
    default: return ["ok": false, "error": "unsupported_verb"]
    }
}

func parseSockArg() -> String? {
    let args = CommandLine.arguments
    guard let idx = args.firstIndex(of: "--sock"), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

func run() -> Int32 {
    guard let sockPath = parseSockArg() else { return 2 }
    guard let fd = connectSocket(sockPath) else { return 3 }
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
    let payload = dispatch(req)
    guard let reply = signReply(key: key, nonce: req.nonce, payload: payload),
          writeFrame(fd: fd, data: reply, maxBytes: maxReplyBytes) else { return 6 }
    return 0
}

exit(run())
