import Cocoa
import CryptoKit
import FlutterMacOS
import LocalAuthentication

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    BioPin.register(messenger: flutterViewController.engine.binaryMessenger)

    super.awakeFromNib()
  }
}

/// Touch ID вместо ввода PIN.
///
/// Копия PIN зашифрована ключом из Secure Enclave этого Мака. Ключ не
/// покидает чип никогда и работает только после отпечатка
/// (`.biometryCurrentSet`: добавили палец в системе — ключ умер, включать
/// заново). На диске лежит лишь непригодный вне этого чипа блоб ключа и
/// шифротекст. Схема — ECIES: эфемерный P-256 + согласование с ключом SE
/// → HKDF → AES-GCM. Запечатать можно без пальца (нужен только открытый
/// ключ), открыть — только с ним.
enum BioPin {
  static var file: URL {
    FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent("Library/Application Support/secrets-yubikey/biopin.json")
  }

  static func register(messenger: FlutterBinaryMessenger) {
    let ch = FlutterMethodChannel(name: "xfloat/bio", binaryMessenger: messenger)
    ch.setMethodCallHandler { call, result in
      let args = call.arguments as? [String: Any] ?? [:]
      switch call.method {
      case "status":
        let la = LAContext()
        var err: NSError?
        let ok = la.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
          && SecureEnclave.isAvailable
        result(["available": ok, "enrolled": FileManager.default.fileExists(atPath: file.path)])
      case "enroll":
        guard let pin = args["pin"] as? String, !pin.isEmpty else { result(false); return }
        do { try enroll(pin); result(true) } catch { result(FlutterError(code: "enroll", message: "\(error)", details: nil)) }
      case "unlock":
        let reason = args["reason"] as? String ?? "Подтвердите PIN ключа"
        unlock(reason: reason) { out in DispatchQueue.main.async { result(out) } }
      case "clear":
        try? FileManager.default.removeItem(at: file)
        result(true)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }

  static func key(from shared: SharedSecret) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data("xfloat-biopin".utf8),
                                   sharedInfo: Data(), outputByteCount: 32)
  }

  static func enroll(_ pin: String) throws {
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                    [.privateKeyUsage, .biometryCurrentSet], nil) else {
      throw NSError(domain: "bio", code: 1)
    }
    let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
    let eph = P256.KeyAgreement.PrivateKey()
    let shared = try eph.sharedSecretFromKeyAgreement(with: se.publicKey)
    let box = try AES.GCM.seal(Data(pin.utf8), using: key(from: shared))
    let json: [String: String] = [
      "se": se.dataRepresentation.base64EncodedString(),
      "eph": eph.publicKey.rawRepresentation.base64EncodedString(),
      "box": box.combined!.base64EncodedString(),
    ]
    let data = try JSONSerialization.data(withJSONObject: json)
    try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
    try data.write(to: file, options: .atomic)
    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
  }

  /// Ответ: строка PIN — открыто; nil — человек отменил; "invalid" — копия
  /// умерла (сменили отпечатки) и удалена.
  static func unlock(reason: String, done: @escaping (Any?) -> Void) {
    guard let data = try? Data(contentsOf: file),
          let j = try? JSONSerialization.jsonObject(with: data) as? [String: String],
          let seB = j["se"].flatMap({ Data(base64Encoded: $0) }),
          let ephB = j["eph"].flatMap({ Data(base64Encoded: $0) }),
          let boxB = j["box"].flatMap({ Data(base64Encoded: $0) }) else {
      done(nil); return
    }
    let ctx = LAContext()
    ctx.localizedCancelTitle = "Ввести PIN"
    // Пароль от Мака PIN ключа не заменит — кнопку «Использовать пароль…»
    // не показываем: пустой заголовок её прячет.
    ctx.localizedFallbackTitle = ""
    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, _ in
      guard ok else { done(nil); return }
      do {
        let se = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: seB, authenticationContext: ctx)
        let eph = try P256.KeyAgreement.PublicKey(rawRepresentation: ephB)
        let shared = try se.sharedSecretFromKeyAgreement(with: eph)
        let pin = try AES.GCM.open(AES.GCM.SealedBox(combined: boxB), using: key(from: shared))
        done(String(decoding: pin, as: UTF8.self))
      } catch {
        // Ключ SE больше не открывается (сменились отпечатки) — копия мертва.
        try? FileManager.default.removeItem(at: file)
        done("invalid")
      }
    }
  }
}
