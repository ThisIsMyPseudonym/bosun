// Private 0700 Unix domain socket IPC, peer-UID verification, socket key handshake, and HMAC-SHA256 framing.
// LaunchServices `open` delegates app spawning to launchd and cannot inherit caller pipe fds, while env vars
// remain readable via KERN_PROCARGS2. Bosun therefore delivers the per-launch key as frame 1 over the socket
// inside a 0700 user-owned directory after both ends verify peer UID.
import CryptoKit
import Darwin
import Foundation

let maxKeyFrameBytes = 256
let maxRequestBytes = 256 * 1024
let maxReplyBytes = 16 * 1024 * 1024
let requestTtlSeconds: Double = 30.0
let maxClockSkewSeconds: Double = 5.0
let minKeyLength = 32

func readLaunchKey(fd: Int32) -> String? {
    guard let data = readFrame(fd: fd, maxBytes: maxKeyFrameBytes),
          let raw = String(data: data, encoding: .utf8) else { return nil }
    let key = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard key.count >= minKeyLength else { return nil }
    return key
}

func escapeJSONString(_ s: String) -> String {
    var out = "\""
    for scalar in s.unicodeScalars {
        switch scalar.value {
        case 0x22: out += "\\\""
        case 0x5C: out += "\\\\"
        case 0x08: out += "\\b"
        case 0x0C: out += "\\f"
        case 0x0A: out += "\\n"
        case 0x0D: out += "\\r"
        case 0x09: out += "\\t"
        case 0x00..<0x20: out += String(format: "\\u%04x", scalar.value)
        default: out.unicodeScalars.append(scalar)
        }
    }
    out += "\""
    return out
}

func canonicalJSON(_ value: Any) -> String? {
    if value is NSNull { return "null" }
    if let s = value as? String { return escapeJSONString(s) }
    if let num = value as? NSNumber {
        if CFGetTypeID(num) == CFBooleanGetTypeID() { return num.boolValue ? "true" : "false" }
        let objCType = String(cString: num.objCType)
        if objCType == "d" || objCType == "f" {
            let d = num.doubleValue
            if !d.isFinite { return nil }
            return d.rounded(.towardZero) == d && abs(d) < 1e15 ? String(format: "%.1f", d) : String(d)
        }
        return String(num.int64Value)
    }
    if let arr = value as? [Any] {
        var parts: [String] = []
        parts.reserveCapacity(arr.count)
        for item in arr {
            guard let enc = canonicalJSON(item) else { return nil }
            parts.append(enc)
        }
        return "[" + parts.joined(separator: ",") + "]"
    }
    if let dict = value as? [String: Any] {
        var parts: [String] = []
        parts.reserveCapacity(dict.count)
        for k in dict.keys.sorted() {
            guard let v = dict[k], let enc = canonicalJSON(v) else { return nil }
            parts.append(escapeJSONString(k) + ":" + enc)
        }
        return "{" + parts.joined(separator: ",") + "}"
    }
    return nil
}

func sha256Hex(_ text: String) -> String {
    SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
}

func hmacHex(key: String, message: String) -> String {
    let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: Data(key.utf8)))
    return mac.map { String(format: "%02x", $0) }.joined()
}

func constantTimeEquals(_ a: String, _ b: String) -> Bool {
    let ab = Array(a.utf8), bb = Array(b.utf8)
    guard ab.count == bb.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<ab.count { diff |= ab[i] ^ bb[i] }
    return diff == 0
}

struct VerifiedRequest {
    let verb: String
    let bundleId: String
    let bundlePath: String
    let params: [String: Any]
    let nonce: String
}

func verifyRequest(key: String, raw: [String: Any]) -> VerifiedRequest? {
    guard let verb = raw["verb"] as? String, allowedVerbs.contains(verb),
          let bundleId = raw["bundle_id"] as? String,
          let bundlePath = raw["bundle_path"] as? String,
          let params = raw["params"] as? [String: Any],
          let tsNum = raw["ts"] as? NSNumber, CFGetTypeID(tsNum) != CFBooleanGetTypeID(),
          let nonce = raw["nonce"] as? String, !nonce.isEmpty,
          let mac = raw["mac"] as? String, !mac.isEmpty else { return nil }
    let ts = tsNum.int64Value
    let age = Date().timeIntervalSince1970 - Double(ts)
    guard age >= -maxClockSkewSeconds && age <= requestTtlSeconds else { return nil }
    guard let paramsJSON = canonicalJSON(params) else { return nil }
    let msg = "helper-req|\(ts)|\(nonce)|\(verb)|\(bundleId)|\(bundlePath)|\(sha256Hex(paramsJSON))"
    guard constantTimeEquals(mac, hmacHex(key: key, message: msg)) else { return nil }
    return VerifiedRequest(verb: verb, bundleId: bundleId, bundlePath: bundlePath, params: params, nonce: nonce)
}

func signReply(key: String, nonce: String, payload: [String: Any]) -> Data? {
    guard let payloadJSON = canonicalJSON(payload) else { return nil }
    let mac = hmacHex(key: key, message: "helper-reply|\(nonce)|\(sha256Hex(payloadJSON))")
    let envelope: [String: Any] = ["nonce": nonce, "payload": payload, "mac": mac]
    guard let text = canonicalJSON(envelope) else { return nil }
    return Data(text.utf8)
}

func isPrivateSocketPath(_ path: String) -> Bool {
    guard path.hasPrefix("/") else { return false }
    let parent = URL(fileURLWithPath: path).deletingLastPathComponent().path
    var dirStat = stat()
    guard lstat(parent, &dirStat) == 0 else { return false }
    guard (dirStat.st_mode & S_IFMT) == S_IFDIR,
          dirStat.st_uid == geteuid(),
          (dirStat.st_mode & 0o077) == 0 else { return false }
    var sockStat = stat()
    guard lstat(path, &sockStat) == 0 else { return false }
    guard (sockStat.st_mode & S_IFMT) == S_IFSOCK,
          sockStat.st_uid == geteuid(),
          (sockStat.st_mode & 0o077) == 0 else { return false }
    return true
}

func makeTimeval(_ seconds: Double) -> timeval {
    let clamped = max(0.1, seconds)
    let secs = Int(clamped)
    let usecs = Int32((clamped - Double(secs)) * 1_000_000)
    return timeval(tv_sec: secs, tv_usec: usecs)
}

func setSocketReadTimeout(fd: Int32, seconds: Double) {
    var tv = makeTimeval(seconds)
    _ = withUnsafePointer(to: &tv) {
        Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
    }
}

func connectSocket(_ path: String, timeoutSeconds: Double = 5.0) -> Int32? {
    guard isPrivateSocketPath(path) else { return nil }
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    var tv = makeTimeval(min(5.0, timeoutSeconds))
    _ = withUnsafePointer(to: &tv) {
        Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
    }
    _ = withUnsafePointer(to: &tv) {
        Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, $0, socklen_t(MemoryLayout<timeval>.size))
    }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(path.utf8)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    guard !pathBytes.isEmpty, pathBytes.count < maxLen else { Darwin.close(fd); return nil }
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: UInt8.self, capacity: maxLen) { dst in
            for (i, b) in pathBytes.enumerated() { dst[i] = b }
            dst[pathBytes.count] = 0
        }
    }
    let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
    let rc = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, addrLen) }
    }
    guard rc == 0 else { Darwin.close(fd); return nil }
    var peerUID: uid_t = 0
    var peerGID: gid_t = 0
    guard getpeereid(fd, &peerUID, &peerGID) == 0, peerUID == geteuid() else {
        Darwin.close(fd)
        return nil
    }
    return fd
}

func readExact(fd: Int32, count: Int) -> Data? {
    var out = Data(capacity: count)
    var buf = [UInt8](repeating: 0, count: min(65536, max(count, 1)))
    while out.count < count {
        let want = min(buf.count, count - out.count)
        let n = Darwin.read(fd, &buf, want)
        if n > 0 { out.append(contentsOf: buf[0..<n]) }
        else if n == 0 { return nil }
        else if errno == EINTR { continue }
        else { return nil }
    }
    return out
}

func readFrame(fd: Int32, maxBytes: Int) -> Data? {
    guard let hdr = readExact(fd: fd, count: 4) else { return nil }
    let length = Int(hdr[0]) << 24 | Int(hdr[1]) << 16 | Int(hdr[2]) << 8 | Int(hdr[3])
    guard length > 0 && length <= maxBytes else { return nil }
    return readExact(fd: fd, count: length)
}

func writeFrame(fd: Int32, data: Data, maxBytes: Int) -> Bool {
    guard !data.isEmpty && data.count <= maxBytes else { return false }
    var frame = Data(capacity: 4 + data.count)
    var beLen = UInt32(data.count).bigEndian
    withUnsafeBytes(of: &beLen) { frame.append(contentsOf: $0) }
    frame.append(data)
    return frame.withUnsafeBytes { raw -> Bool in
        guard let base = raw.baseAddress else { return false }
        var sent = 0
        while sent < frame.count {
            let n = Darwin.write(fd, base.advanced(by: sent), frame.count - sent)
            if n > 0 { sent += n }
            else if n < 0 && errno == EINTR { continue }
            else { return false }
        }
        return true
    }
}

final class PeerDisconnectMonitor {
    private var stopPipe: [Int32] = [-1, -1]
    private var stopped = false
    private let done = DispatchSemaphore(value: 0)

    init(fd: Int32) {
        guard Darwin.pipe(&stopPipe) == 0 else {
            done.signal()
            return
        }
        let readEnd = stopPipe[0]
        DispatchQueue.global(qos: .userInitiated).async { [done] in
            defer { done.signal() }
            var fds = [
                pollfd(fd: fd, events: Int16(POLLIN | POLLHUP | POLLERR), revents: 0),
                pollfd(fd: readEnd, events: Int16(POLLIN), revents: 0),
            ]
            while true {
                let rc = Darwin.poll(&fds, 2, -1)
                if rc < 0 {
                    if errno == EINTR { continue }
                    return
                }
                if (fds[1].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                    return
                }
                let ev = fds[0].revents
                if (ev & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0 {
                    Darwin._exit(125)
                }
                if (ev & Int16(POLLIN)) != 0 {
                    var byte: UInt8 = 0
                    let n = Darwin.recv(fd, &byte, 1, MSG_PEEK)
                    if n <= 0 {
                        Darwin._exit(125)
                    }
                    return
                }
            }
        }
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        if stopPipe[1] >= 0 {
            var b: UInt8 = 1
            _ = Darwin.write(stopPipe[1], &b, 1)
            Darwin.close(stopPipe[1])
            stopPipe[1] = -1
        }
        _ = done.wait(timeout: .now() + .milliseconds(250))
        if stopPipe[0] >= 0 {
            Darwin.close(stopPipe[0])
            stopPipe[0] = -1
        }
    }

    deinit {
        stop()
    }
}
