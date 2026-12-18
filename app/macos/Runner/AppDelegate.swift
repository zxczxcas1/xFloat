import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  private var noNap: NSObjectProtocol?

  override func applicationDidFinishLaunching(_ notification: Notification) {
    noNap = ProcessInfo.processInfo.beginActivity(
      options: [.userInitiatedAllowingIdleSystemSleep],
      reason: "xFloat отвечает службе: запросы PIN и подтверждения")
    super.applicationDidFinishLaunching(notification)
  }

  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }
}
