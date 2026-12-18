//
//  Мост Safari: сообщения расширения → unix-сокет демона.
//
//  Safari не читает манифесты native messaging. Вместо этого расширение
//  живёт внутри приложения-обёртки, и browser.runtime.sendNativeMessage
//  приходит сюда, в обработчик appex. Мы пересылаем запрос демону и
//  возвращаем ответ — ровно то, что для Chrome и Firefox делает
//  `agent native-host`.
//
//  ВНИМАНИЕ: appex Safari обязан жить в песочнице, а из песочницы виден
//  только групповой контейнер. Поэтому демон должен слушать второй сокет
//  внутри контейнера группы:
//
//      agent daemon --extra-socket \
//        ~/Library/Group\ Containers/<TEAMID>.com.code-nox.secrets-yubikey/agent.sock
//
//  <TEAMID> появится вместе с Apple Developer аккаунтом. Код НЕ ПРОВЕРЕН
//  запуском: на машине разработки нет Xcode. Собрать: см. README рядом.
//

import SafariServices
import Foundation

// Подставить настоящий Team ID перед сборкой; тот же ID — в entitlements
// приложения и расширения (App Groups).
let appGroup = "TEAMID.com.code-nox.secrets-yubikey"
let socketName = "agent.sock"

class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {

    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey]
        let reply = bridge(message ?? [:])
        let out = NSExtensionItem()
        out.userInfo = [SFExtensionMessageKey: reply]
        context.completeRequest(returningItems: [out], completionHandler: nil)
    }

    private func fail(_ text: String) -> [String: Any] {
        return ["ok": false, "error": text]
    }

    private func bridge(_ message: Any) -> Any {
        guard let container = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: appGroup)
        else {
            return fail("нет группового контейнера \(appGroup) — проверьте entitlements")
        }
        let path = container.appendingPathComponent(socketName).path

        guard let data = try? JSONSerialization.data(withJSONObject: message) else {
            return fail("не разобрать запрос")
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return fail("socket: \(String(cString: strerror(errno)))") }
        defer { close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let ok = path.withCString { cs -> Bool in
            let max = MemoryLayout.size(ofValue: addr.sun_path) - 1
            guard strlen(cs) <= max else { return false }
            withUnsafeMutableBytes(of: &addr.sun_path) { dst in
                dst.baseAddress!.assumingMemoryBound(to: CChar.self)
                    .update(from: cs, count: strlen(cs) + 1)
            }
            return true
        }
        guard ok else { return fail("путь к сокету длиннее sun_path") }

        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            return fail("демон не запущен (или слушает без --extra-socket): "
                        + String(cString: strerror(errno)))
        }

        // Протокол демона: строка JSON + \n, одна строка ответа.
        var out = data
        out.append(0x0a)
        guard out.withUnsafeBytes({ write(fd, $0.baseAddress, out.count) }) == out.count else {
            return fail("запись в сокет оборвана")
        }

        var resp = Data()
        var byte: UInt8 = 0
        while true {
            let n = read(fd, &byte, 1)
            if n <= 0 { return fail("ответ демона оборван") }
            if byte == 0x0a { break }
            resp.append(byte)
            if resp.count > 1_048_576 { return fail("ответ демона неправдоподобно велик") }
        }
        guard let obj = try? JSONSerialization.jsonObject(with: resp) else {
            return fail("не разобрать ответ демона")
        }
        return obj
    }
}
