// Native NSAlert confirmation dialog, fixed-template copy, and cross-launch 0700 rate limiter.
import Cocoa
import Darwin
import Foundation

// Darwin imports both `struct flock` and `func flock(2)`; bind the C function directly to avoid shadowing.
@_silgen_name("flock")
private func posixFlock(_ fd: Int32, _ operation: Int32) -> Int32

let dialogTimeoutSeconds: Double = 60.0
let allowEnableDelaySeconds: Double = 0.75
let defaultDialogCooldownSeconds: Double = 5.0

struct DialogContent {
    let message: String
    let informative: String
    let buttons: [String]
    let defaultButton: String
    let appName: String
    let reason: SessionReason
}

enum ConfirmOutcome {
    case allowed
    case cancelled
    case timedOut
}

func buildDialogContent(appName: String, reason: SessionReason) -> DialogContent {
    let message: String
    switch reason {
    case .inAppUpdate:
        message = "Bosun wants to click inside \(appName) to install its update."
    case .aiInAppUpdate:
        message = "Bosun wants to click inside \(appName) with an AI assistant to install its update."
    }
    let informative =
        "Only Allow if you started this update. Bosun Helper will control only \(appName) for this run. " +
        "If you do nothing, this request cancels in 60 seconds."
    return DialogContent(
        message: message,
        informative: informative,
        buttons: ["Cancel", "Allow"],
        defaultButton: "Cancel",
        appName: appName,
        reason: reason
    )
}

func systemBootSeconds() -> Int64 {
    var tv = timeval()
    var size = MemoryLayout<timeval>.size
    var mib: [Int32] = [CTL_KERN, KERN_BOOTTIME]
    if sysctl(&mib, 2, &tv, &size, nil, 0) == 0 {
        return Int64(tv.tv_sec)
    }
    return 0
}

func dialogCooldownSeconds() -> Double {
    #if BOSUN_TEST_DIALOG
    if let raw = ProcessInfo.processInfo.environment["BOSUN_TEST_COOLDOWN_SECONDS"],
       let val = Double(raw), val.isFinite, val >= 0 {
        return val
    }
    #endif
    return defaultDialogCooldownSeconds
}

func rateLimitStateDirPath() -> String {
    #if BOSUN_TEST_DIALOG
    if let raw = ProcessInfo.processInfo.environment["BOSUN_TEST_STATE_DIR"], !raw.isEmpty {
        return URL(fileURLWithPath: raw).standardizedFileURL.path
    }
    #endif
    return URL(fileURLWithPath: NSHomeDirectory())
        .appendingPathComponent("Library")
        .appendingPathComponent("Application Support")
        .appendingPathComponent("com.bosun.helper")
        .standardizedFileURL.path
}

func ensurePrivateStateDir(_ dirPath: String) -> Bool {
    var st = stat()
    if lstat(dirPath, &st) == 0 {
        guard (st.st_mode & S_IFMT) == S_IFDIR,
              st.st_uid == geteuid() else { return false }
        if (st.st_mode & 0o077) != 0 {
            guard Darwin.chmod(dirPath, 0o700) == 0 else { return false }
        }
        return true
    }
    let fm = FileManager.default
    do {
        try fm.createDirectory(
            atPath: dirPath,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
    } catch {
        return false
    }
    guard Darwin.chmod(dirPath, 0o700) == 0, lstat(dirPath, &st) == 0 else { return false }
    return (st.st_mode & S_IFMT) == S_IFDIR && st.st_uid == geteuid() && (st.st_mode & 0o077) == 0
}

func openLockedRateLimitFile(_ dirPath: String) -> Int32? {
    guard ensurePrivateStateDir(dirPath) else { return nil }
    let filePath = URL(fileURLWithPath: dirPath).appendingPathComponent("last_dialog").path
    let fd = Darwin.open(filePath, O_RDWR | O_CREAT | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { return nil }
    guard posixFlock(fd, LOCK_EX) == 0 else {
        Darwin.close(fd)
        return nil
    }
    var st = stat()
    guard fstat(fd, &st) == 0,
          (st.st_mode & S_IFMT) == S_IFREG,
          st.st_uid == geteuid() else {
        _ = posixFlock(fd, LOCK_UN)
        Darwin.close(fd)
        return nil
    }
    if (st.st_mode & 0o077) != 0 {
        _ = Darwin.fchmod(fd, 0o600)
    }
    return fd
}

func readRateLimitStamp(fd: Int32) -> (Int64, Double)? {
    _ = Darwin.lseek(fd, 0, SEEK_SET)
    var buf = [UInt8](repeating: 0, count: 128)
    let n = Darwin.read(fd, &buf, buf.count)
    guard n > 0, let text = String(bytes: buf[0..<n], encoding: .utf8) else { return nil }
    let parts = text.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ")
    guard parts.count == 2, let boot = Int64(parts[0]), let uptime = Double(parts[1]), uptime.isFinite else {
        return nil
    }
    return (boot, uptime)
}

func writeRateLimitStamp(fd: Int32, boot: Int64, uptime: Double) {
    let line = "\(boot) \(String(format: "%.6f", uptime))\n"
    let bytes = Array(line.utf8)
    _ = Darwin.lseek(fd, 0, SEEK_SET)
    _ = Darwin.ftruncate(fd, 0)
    _ = bytes.withUnsafeBytes { raw -> Int in
        guard let base = raw.baseAddress else { return -1 }
        return Darwin.write(fd, base, bytes.count)
    }
    _ = Darwin.fsync(fd)
}

func checkAndMarkDialogRateLimit() -> Bool {
    let dirPath = rateLimitStateDirPath()
    guard let fd = openLockedRateLimitFile(dirPath) else { return false }
    defer {
        _ = posixFlock(fd, LOCK_UN)
        Darwin.close(fd)
    }
    let boot = systemBootSeconds()
    let nowUptime = ProcessInfo.processInfo.systemUptime
    let cooldown = dialogCooldownSeconds()
    if cooldown > 0, let (savedBoot, savedUptime) = readRateLimitStamp(fd: fd),
       savedBoot == boot, nowUptime >= savedUptime, (nowUptime - savedUptime) < cooldown {
        return false
    }
    writeRateLimitStamp(fd: fd, boot: boot, uptime: nowUptime)
    return true
}

func touchDialogRateLimitAfterClose() {
    let dirPath = rateLimitStateDirPath()
    guard let fd = openLockedRateLimitFile(dirPath) else { return }
    defer {
        _ = posixFlock(fd, LOCK_UN)
        Darwin.close(fd)
    }
    writeRateLimitStamp(fd: fd, boot: systemBootSeconds(), uptime: ProcessInfo.processInfo.systemUptime)
}

#if BOSUN_TEST_DIALOG
func showConfirmationDialog(content: DialogContent, timeoutSeconds: Double) -> ConfirmOutcome {
    let env = ProcessInfo.processInfo.environment
    if let outPath = env["BOSUN_TEST_DIALOG_OUT"], !outPath.isEmpty {
        let payload: [String: Any] = [
            "message": content.message,
            "informative": content.informative,
            "buttons": content.buttons,
            "default_button": content.defaultButton,
            "app_name": content.appName,
            "reason": content.reason.rawValue,
            "timeout_seconds": timeoutSeconds,
        ]
        if let encoded = canonicalJSON(payload) {
            try? Data(encoded.utf8).write(to: URL(fileURLWithPath: outPath))
        }
    }
    if let rawDelay = env["BOSUN_TEST_DIALOG_DELAY_MS"], let ms = Int(rawDelay), ms > 0 {
        usleep(useconds_t(min(ms, 30_000) * 1000))
    }
    switch (env["BOSUN_TEST_DIALOG_ANSWER"] ?? "cancel").lowercased() {
    case "allow": return .allowed
    case "timeout": return .timedOut
    default: return .cancelled
    }
}
#else
func activateHelperWindow(_ alert: NSAlert) {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    alert.layout()
    alert.window.level = .floating
    alert.window.collectionBehavior.insert(.moveToActiveSpace)
    if #available(macOS 14.0, *) {
        app.activate()
    } else {
        app.activate(ignoringOtherApps: true)
    }
    NSRunningApplication.current.activate(options: [.activateAllWindows])
    alert.window.makeKeyAndOrderFront(nil)
}

func showConfirmationDialog(content: DialogContent, timeoutSeconds: Double) -> ConfirmOutcome {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)

    let alert = NSAlert()
    alert.alertStyle = .warning
    alert.messageText = content.message
    alert.informativeText = content.informative

    // Cancel is added first so it is the default (Return) button; Allow cannot take keyboard focus
    // and starts disabled briefly to resist synthetic clicks timed to dialog appearance.
    let cancelBtn = alert.addButton(withTitle: "Cancel")
    cancelBtn.keyEquivalent = "\r"
    let allowBtn = alert.addButton(withTitle: "Allow")
    allowBtn.keyEquivalent = ""
    allowBtn.refusesFirstResponder = true
    allowBtn.isEnabled = false

    activateHelperWindow(alert)

    var timedOut = false
    let enableTimer = Timer(timeInterval: allowEnableDelaySeconds, repeats: false) { _ in
        allowBtn.isEnabled = true
    }
    let timeoutTimer = Timer(timeInterval: max(1.0, timeoutSeconds), repeats: false) { _ in
        timedOut = true
        alert.window.orderOut(nil)
        app.abortModal()
    }
    RunLoop.main.add(enableTimer, forMode: .common)
    RunLoop.main.add(enableTimer, forMode: .modalPanel)
    RunLoop.main.add(timeoutTimer, forMode: .common)
    RunLoop.main.add(timeoutTimer, forMode: .modalPanel)

    let response = alert.runModal()
    enableTimer.invalidate()
    timeoutTimer.invalidate()
    alert.window.orderOut(nil)

    if timedOut { return .timedOut }
    if response == .alertSecondButtonReturn && allowBtn.isEnabled { return .allowed }
    return .cancelled
}
#endif
