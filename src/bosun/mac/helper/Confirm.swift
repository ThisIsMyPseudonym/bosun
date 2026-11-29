// Native NSAlert confirmation dialog, fixed-template copy, and anti-clickjacking guard.
import Cocoa
import Darwin
import Foundation

let dialogTimeoutSeconds: Double = 60.0
let allowEnableDelaySeconds: Double = 0.75
let maxBeginSessionDeadlineSeconds: Double = 300.0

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

private func dialogTemplateLines(appName: String, reason: SessionReason, duration: String) -> (String, String, String) {
    let stdMsg = "Allow Bosun Helper to read \(appName)'s windows and press its buttons for up to \(duration), to install \(appName)'s update?"
    let stdScope = "Bosun Helper can only act on \(appName) during this run. "
    switch reason {
    case .inAppUpdate:
        return (stdMsg, "Only click Allow if you just asked Bosun to update \(appName).", stdScope)
    case .agentInAppUpdate:
        return (stdMsg, "An AI agent asked Bosun to update \(appName). Only click Allow if you want this update to run.", stdScope)
    case .assistantInAppUpdate:
        return (stdMsg, "Ask Bosun asked to update \(appName). Only click Allow if you want this update to run.", stdScope)
    case .offerInAppUpdate:
        return (stdMsg, "An automation you set up asked to update \(appName); you approved it in Bosun. Only click Allow if you want this update to run.", stdScope)
    case .aiInAppUpdate:
        let aiMsg = "Allow Bosun Helper to read \(appName)'s windows and press its buttons with an AI assistant for up to \(duration), to install \(appName)'s update?"
        return (aiMsg, "Only click Allow if you just asked Bosun to update \(appName) with an AI assistant.", stdScope)
    case .recordTree:
        let recMsg = "Allow Bosun Helper to read \(appName)'s windows for up to \(duration) and save their text to a file, to record a test example?"
        return (recMsg, "Only click Allow if you just ran `bosun dev record-ax` for \(appName).", "Bosun Helper can only read \(appName) during this run. ")
    }
}

func buildDialogContent(
    appName: String,
    reason: SessionReason,
    sessionSeconds: Double,
    bundleId: String = ""
) -> DialogContent {
    let capped = max(1, min(Int(maxBeginSessionDeadlineSeconds), Int(ceil(sessionSeconds))))
    let duration = formatSessionDuration(capped)
    let (message, firstLine, scopeLine) = dialogTemplateLines(appName: appName, reason: reason, duration: duration)
    let relaunchLine = (isBrowserBundle(bundleId) && reason.isTier1Update)
        ? "\(appName) will be quit and reopened to finish the update; unsaved downloads or private windows may be lost. "
        : ""
    let informative =
        "\(firstLine)\n\n" +
        scopeLine +
        relaunchLine +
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
    for mode in [RunLoop.Mode.common, RunLoop.Mode.modalPanel] {
        RunLoop.main.add(enableTimer, forMode: mode)
        RunLoop.main.add(timeoutTimer, forMode: mode)
    }

    let response = alert.runModal()
    enableTimer.invalidate()
    timeoutTimer.invalidate()
    alert.window.orderOut(nil)

    if timedOut { return .timedOut }
    if response == .alertSecondButtonReturn && allowGuard.allowed { return .allowed }
    return .cancelled
}
#endif
