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
let maxBeginSessionDeadlineSeconds: Double = 300.0
let helperBundleIdentifier = "com.bosun.helper"

func otherHelperInstanceRunning() -> Bool {
    #if BOSUN_TEST_DIALOG
    if ProcessInfo.processInfo.environment["BOSUN_TEST_OTHER_INSTANCE"] == "1" {
        return true
    }
    #endif
    let myPid = ProcessInfo.processInfo.processIdentifier
    return NSRunningApplication.runningApplications(withBundleIdentifier: helperBundleIdentifier).contains { app in
        app.processIdentifier != myPid && !app.isTerminated
    }
}

final class DialogLock {
    private var fd: Int32

    init(fd: Int32) {
        self.fd = fd
    }

    func touchAndRelease() {
        guard fd >= 0 else { return }
        writeRateLimitStamp(fd: fd, boot: systemBootSeconds(), uptime: ProcessInfo.processInfo.systemUptime)
        _ = posixFlock(fd, LOCK_UN)
        Darwin.close(fd)
        fd = -1
    }

    func release() {
        guard fd >= 0 else { return }
        _ = posixFlock(fd, LOCK_UN)
        Darwin.close(fd)
        fd = -1
    }

    deinit {
        release()
    }
}

enum DialogLockResult {
    case acquired(DialogLock)
    case busy
    case rateLimited
}

struct DialogContent {
    let message: String
    let informative: String
    let buttons: [String]
    let defaultButton: String
    let appName: String
    let reason: SessionReason
    let sessionSeconds: Int
}

enum ConfirmOutcome {
    case allowed
    case cancelled
    case timedOut
}

func formatSessionDuration(_ seconds: Int) -> String {
    let clamped = max(1, min(Int(maxBeginSessionDeadlineSeconds), seconds))
    if clamped < 60 {
        return clamped == 1 ? "1 second" : "\(clamped) seconds"
    }
    let mins = clamped / 60
    let rem = clamped % 60
    let minLabel = mins == 1 ? "1 minute" : "\(mins) minutes"
    if rem == 0 {
        return minLabel
    }
    let secLabel = rem == 1 ? "1 second" : "\(rem) seconds"
    return "\(minLabel) \(secLabel)"
}

func buildDialogContent(appName: String, reason: SessionReason, sessionSeconds: Double) -> DialogContent {
    let capped = max(1, min(Int(maxBeginSessionDeadlineSeconds), Int(ceil(sessionSeconds))))
    let duration = formatSessionDuration(capped)
    let message: String
    let firstLine: String
    let scopeLine: String
    switch reason {
    case .inAppUpdate:
        message = "Allow Bosun Helper to read \(appName)'s windows and press its buttons for up to \(duration), to install \(appName)'s update?"
        firstLine = "Only click Allow if you just asked Bosun to update \(appName)."
        scopeLine = "Bosun Helper can only act on \(appName) during this run. "
    case .agentInAppUpdate:
        message = "Allow Bosun Helper to read \(appName)'s windows and press its buttons for up to \(duration), to install \(appName)'s update?"
        firstLine = "An AI agent asked Bosun to update \(appName). Only click Allow if you want this update to run."
        scopeLine = "Bosun Helper can only act on \(appName) during this run. "
    case .assistantInAppUpdate:
        message = "Allow Bosun Helper to read \(appName)'s windows and press its buttons for up to \(duration), to install \(appName)'s update?"
        firstLine = "Ask Bosun asked to update \(appName). Only click Allow if you want this update to run."
        scopeLine = "Bosun Helper can only act on \(appName) during this run. "
    case .offerInAppUpdate:
        message = "Allow Bosun Helper to read \(appName)'s windows and press its buttons for up to \(duration), to install \(appName)'s update?"
        firstLine = "An automation you set up asked to update \(appName); you approved it in Bosun. Only click Allow if you want this update to run."
        scopeLine = "Bosun Helper can only act on \(appName) during this run. "
    case .aiInAppUpdate:
        message = "Allow Bosun Helper to read \(appName)'s windows and press its buttons with an AI assistant for up to \(duration), to install \(appName)'s update?"
        firstLine = "Only click Allow if you just asked Bosun to update \(appName) with an AI assistant."
        scopeLine = "Bosun Helper can only act on \(appName) during this run. "
    case .recordTree:
        message = "Allow Bosun Helper to read \(appName)'s windows for up to \(duration) and save their text to a file, to record a test example?"
        firstLine = "Only click Allow if you just ran `bosun dev record-ax` for \(appName)."
        scopeLine = "Bosun Helper can only read \(appName) during this run. "
    }
    let informative =
        "\(firstLine)\n\n" +
        scopeLine +
        "If you do nothing, this request cancels in 60 seconds."
    return DialogContent(
        message: message,
        informative: informative,
        buttons: ["Cancel", "Allow"],
        defaultButton: "Cancel",
        appName: appName,
        reason: reason,
        sessionSeconds: capped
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

func unlockAndClose(_ fd: Int32) {
    _ = posixFlock(fd, LOCK_UN)
    Darwin.close(fd)
}

func openStampFile(_ filePath: String) -> (Int32, Bool)? {
    let existing = Darwin.open(filePath, O_RDWR | O_NOFOLLOW, 0o600)
    if existing >= 0 {
        return (existing, false)
    }
    guard errno == ENOENT else { return nil }
    let created = Darwin.open(filePath, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    if created >= 0 {
        return (created, true)
    }
    if errno == EEXIST {
        let retry = Darwin.open(filePath, O_RDWR | O_NOFOLLOW, 0o600)
        if retry >= 0 {
            return (retry, false)
        }
    }
    return nil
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

func acquireDialogLock() -> DialogLockResult {
    let dirPath = rateLimitStateDirPath()
    var dirStat = stat()
    let dirExisted = lstat(dirPath, &dirStat) == 0
    guard ensurePrivateStateDir(dirPath) else { return .rateLimited }
    let filePath = URL(fileURLWithPath: dirPath).appendingPathComponent("last_dialog").path
    guard let (fd, fileCreated) = openStampFile(filePath) else { return .rateLimited }
    if posixFlock(fd, LOCK_EX | LOCK_NB) != 0 {
        let err = errno
        Darwin.close(fd)
        return (err == EWOULDBLOCK || err == EAGAIN) ? .busy : .rateLimited
    }
    var st = stat()
    guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == geteuid() else {
        unlockAndClose(fd)
        return .rateLimited
    }
    if (st.st_mode & 0o077) != 0 {
        _ = Darwin.fchmod(fd, 0o600)
    }
    let boot = systemBootSeconds()
    let nowUptime = ProcessInfo.processInfo.systemUptime
    let cooldown = dialogCooldownSeconds()
    if fileCreated {
        writeRateLimitStamp(fd: fd, boot: boot, uptime: nowUptime)
        if dirExisted {
            unlockAndClose(fd)
            return .rateLimited
        }
        return .acquired(DialogLock(fd: fd))
    }
    guard let (savedBoot, savedUptime) = readRateLimitStamp(fd: fd),
          savedBoot > 0, savedBoot <= boot, savedUptime >= 0,
          (savedBoot < boot || savedUptime <= nowUptime) else {
        writeRateLimitStamp(fd: fd, boot: boot, uptime: nowUptime)
        unlockAndClose(fd)
        return .rateLimited
    }
    if cooldown > 0 && savedBoot == boot && (nowUptime - savedUptime) < cooldown {
        unlockAndClose(fd)
        return .rateLimited
    }
    writeRateLimitStamp(fd: fd, boot: boot, uptime: nowUptime)
    return .acquired(DialogLock(fd: fd))
}

struct OnScreenWindow {
    let ownerPid: pid_t
    let bounds: CGRect
    let isOnScreen: Bool
}

func parseWindowList(_ rawList: [[String: Any]]) -> [OnScreenWindow] {
    rawList.compactMap { entry in
        let pidNum = (entry[kCGWindowOwnerPID as String] as? NSNumber) ?? (entry["owner_pid"] as? NSNumber)
        guard let pidNum else { return nil }
        let onScreen: Bool
        if let flag = (entry[kCGWindowIsOnscreen as String] as? NSNumber) ?? (entry["is_onscreen"] as? NSNumber) {
            onScreen = flag.boolValue
        } else {
            onScreen = true
        }
        let boundsDict = (entry[kCGWindowBounds as String] as? [String: Any]) ?? (entry["bounds"] as? [String: Any])
        guard let boundsDict, let rect = CGRect(dictionaryRepresentation: boundsDict as CFDictionary) else {
            return OnScreenWindow(ownerPid: pid_t(pidNum.int32Value), bounds: .infinite, isOnScreen: onScreen)
        }
        return OnScreenWindow(ownerPid: pid_t(pidNum.int32Value), bounds: rect, isOnScreen: onScreen)
    }
}

func hasOverlappingForeignWindow(
    windows: [OnScreenWindow],
    alertFrame: CGRect,
    selfPid: pid_t
) -> Bool {
    guard !alertFrame.isEmpty, alertFrame.width > 0, alertFrame.height > 0 else {
        return true
    }
    for win in windows {
        guard win.isOnScreen else { continue }
        if win.ownerPid == selfPid { continue }
        if !win.bounds.isEmpty && win.bounds.intersects(alertFrame) {
            return true
        }
    }
    return false
}

func appKitRectToCG(_ nsRect: NSRect, primaryScreenHeight: CGFloat) -> CGRect {
    CGRect(
        x: nsRect.origin.x,
        y: primaryScreenHeight - nsRect.origin.y - nsRect.size.height,
        width: nsRect.size.width,
        height: nsRect.size.height
    )
}

#if BOSUN_TEST_DIALOG
func evaluateSyntheticClickjacking(_ env: [String: String]) -> Bool {
    if env["BOSUN_TEST_WINDOW_KEY"] == "0" || env["BOSUN_TEST_APP_ACTIVE"] == "0" {
        return false
    }
    guard let rawJSON = env["BOSUN_TEST_WINDOWS_JSON"], !rawJSON.isEmpty else {
        return true
    }
    guard let obj = try? JSONSerialization.jsonObject(with: Data(rawJSON.utf8), options: []),
          let dict = obj as? [String: Any],
          let frameDict = dict["alert_frame"] as? [String: Any],
          let alertFrame = CGRect(dictionaryRepresentation: frameDict as CFDictionary),
          let rawWindows = dict["windows"] as? [[String: Any]] else {
        return false
    }
    let selfPid = pid_t((dict["self_pid"] as? NSNumber)?.int32Value ?? ProcessInfo.processInfo.processIdentifier)
    let parsed = parseWindowList(rawWindows)
    return !hasOverlappingForeignWindow(windows: parsed, alertFrame: alertFrame, selfPid: selfPid)
}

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
            "session_seconds": content.sessionSeconds,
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
    case "allow":
        return evaluateSyntheticClickjacking(env) ? .allowed : .cancelled
    case "timeout":
        return .timedOut
    default:
        return .cancelled
    }
}
#else
final class AllowClickGuard: NSObject {
    let alert: NSAlert
    var allowed = false

    init(alert: NSAlert) {
        self.alert = alert
    }

    @objc func handleAllow(_ sender: NSButton) {
        let app = NSApplication.shared
        let win = alert.window
        guard sender.isEnabled,
              app.isActive,
              win.isKeyWindow,
              win.isVisible,
              win.windowNumber > 0,
              let primaryHeight = NSScreen.screens.first?.frame.height,
              primaryHeight > 0 else {
            app.abortModal()
            return
        }
        let cgFrame = appKitRectToCG(win.frame, primaryScreenHeight: primaryHeight)
        let winNum = CGWindowID(win.windowNumber)
        guard let rawAbove = CGWindowListCopyWindowInfo(
            [.optionOnScreenAboveWindow, .excludeDesktopElements],
            winNum
        ) as? [[String: Any]] else {
            app.abortModal()
            return
        }
        let parsed = parseWindowList(rawAbove)
        let selfPid = ProcessInfo.processInfo.processIdentifier
        if hasOverlappingForeignWindow(windows: parsed, alertFrame: cgFrame, selfPid: selfPid) {
            app.abortModal()
            return
        }
        allowed = true
        app.stopModal(withCode: .alertSecondButtonReturn)
    }
}

func activateHelperWindow(_ alert: NSAlert) {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    alert.layout()
    alert.window.level = .popUpMenu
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

    // Cancel is added first so it is the default (Return) button; Allow cannot take keyboard focus,
    // starts disabled briefly, and validates key/active state + non-overlapping windows on click.
    let cancelBtn = alert.addButton(withTitle: "Cancel")
    cancelBtn.keyEquivalent = "\r"
    let allowBtn = alert.addButton(withTitle: "Allow")
    allowBtn.keyEquivalent = ""
    allowBtn.refusesFirstResponder = true
    allowBtn.isEnabled = false
    let allowGuard = AllowClickGuard(alert: alert)
    allowBtn.target = allowGuard
    allowBtn.action = #selector(AllowClickGuard.handleAllow(_:))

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
    if response == .alertSecondButtonReturn && allowGuard.allowed { return .allowed }
    return .cancelled
}
#endif
