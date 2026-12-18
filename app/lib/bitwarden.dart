import 'models.dart';

/// Хост из адреса/URL: схему, путь, порт, пользователя — прочь.
String bwHost(String s) {
  if (s.isEmpty) return '';
  var h = s.trim().replaceFirst(RegExp(r'^[a-z][a-z0-9+.\-]*://', caseSensitive: false), '');
  h = h.split('/').first.split('?').first;
  h = h.split('@').last;
  h = h.split(':').first;
  return h.replaceFirst(RegExp(r'^\.'), '').toLowerCase();
}

/// Семя TOTP из строки Bitwarden: там либо голый секрет base32, либо
/// otpauth://…?secret=…. Приводим к голому секрету — служба ждёт его.
String bwTotpSecret(String s) {
  s = s.trim();
  if (s.isEmpty) return '';
  if (s.toLowerCase().startsWith('otpauth://')) {
    final m = RegExp(r'[?&]secret=([^&]+)', caseSensitive: false).firstMatch(s);
    return m == null ? '' : Uri.decodeComponent(m.group(1)!);
  }
  return s;
}

/// Пасскей из fido2Credentials Bitwarden.
class BwPasskey {
  final String rpId, userName, userHandle, credId, keyPkcs8;
  BwPasskey(this.rpId, this.userName, this.userHandle, this.credId, this.keyPkcs8);
}

/// Один вход из выгрузки: логин + (может быть) пароль, семя, пасскеи.
class BwLogin {
  final String name, username, password, totp, host, note;
  final List<BwPasskey> passkeys;
  BwLogin(this.name, this.username, this.password, this.totp, this.host,
      this.note, this.passkeys);
}

/// Разобрать JSON выгрузки Bitwarden в список входов. Терпимо к формату:
/// нас интересуют только type==1 (login) и внутри — login{}.
List<BwLogin> parseBitwarden(Map<String, dynamic> json) {
  final items = (json['items'] as List?) ?? const [];
  final out = <BwLogin>[];
  for (final it in items) {
    if (it is! Map) continue;
    if (it['type'] != 1) continue; // только логины
    final login = it['login'];
    if (login is! Map) continue;
    final uris = (login['uris'] as List?) ?? const [];
    final firstUri = uris.isNotEmpty && uris.first is Map
        ? '${(uris.first as Map)['uri'] ?? ''}'
        : '';
    final host = bwHost(firstUri);
    final passkeys = <BwPasskey>[];
    for (final f in (login['fido2Credentials'] as List?) ?? const []) {
      if (f is! Map) continue;
      final key = '${f['keyValue'] ?? ''}';
      if (key.isEmpty) continue;
      passkeys.add(BwPasskey(
        '${f['rpId'] ?? host}',
        '${f['userName'] ?? login['username'] ?? ''}',
        '${f['userHandle'] ?? ''}',
        '${f['credentialId'] ?? ''}',
        key,
      ));
    }
    out.add(BwLogin(
      '${it['name'] ?? ''}',
      '${login['username'] ?? ''}',
      '${login['password'] ?? ''}',
      bwTotpSecret('${login['totp'] ?? ''}'),
      host,
      '${it['notes'] ?? ''}',
      passkeys,
    ));
  }
  return out;
}

/// Что сделает импорт с одним куском данных.
enum BwActKind { createLogin, addPass, addTotp, createPasskey, skipDup }

class BwAction {
  final BwActKind kind;
  final BwLogin src;
  final BwPasskey? passkey;
  /// Имя существующей записи, в которую дописываем (для add*/skip).
  final String? into;
  BwAction(this.kind, this.src, {this.passkey, this.into});
}

/// План импорта: сверка входов с тем, что уже в Vault.
///
/// Запись считаем «той же», если совпал ХОСТ адреса; нет адреса —
/// по имени без регистра. Совпала — дописываем недостающее, не совпала —
/// заводим. Пасскей ищем среди passkey_soft того же сайта и аккаунта.
List<BwAction> planBitwardenImport(
    List<BwLogin> logins, List<VaultRecord> existing) {
  String recHost(VaultRecord r) => r.addr.isNotEmpty ? bwHost(r.addr) : '';
  VaultRecord? findLogin(BwLogin b) {
    if (b.host.isNotEmpty) {
      for (final r in existing) {
        if (recHost(r) == b.host) return r;
      }
    }
    final n = b.name.trim().toLowerCase();
    if (n.isEmpty) return null;
    for (final r in existing) {
      if (r.name.trim().toLowerCase() == n) return r;
    }
    return null;
  }

  bool passkeyDup(BwPasskey p) {
    final rp = p.rpId.toLowerCase();
    final un = p.userName.toLowerCase();
    for (final r in existing) {
      if (!r.auth.contains('passkey_soft')) continue;
      if (bwHost(r.addr).toLowerCase() == rp &&
          r.username.toLowerCase() == un) {
        return true;
      }
    }
    return false;
  }

  final out = <BwAction>[];
  for (final b in logins) {
    // ── логин: пароль/семя ──
    final hasLoginData = b.password.isNotEmpty || b.totp.isNotEmpty;
    if (hasLoginData) {
      final ex = findLogin(b);
      if (ex == null) {
        out.add(BwAction(BwActKind.createLogin, b));
      } else {
        // Дописываем только то, чего в записи НЕТ.
        final needPass = b.password.isNotEmpty && !ex.auth.contains('pass');
        final needTotp = b.totp.isNotEmpty && !ex.hasTotp;
        if (needPass) {
          out.add(BwAction(BwActKind.addPass, b, into: ex.name));
        }
        if (needTotp) {
          out.add(BwAction(BwActKind.addTotp, b, into: ex.name));
        }
        if (!needPass && !needTotp) {
          out.add(BwAction(BwActKind.skipDup, b, into: ex.name));
        }
      }
    }
    // ── пасскеи: отдельными записями, без дублей ──
    for (final p in b.passkeys) {
      if (passkeyDup(p)) {
        out.add(BwAction(BwActKind.skipDup, b, passkey: p));
      } else {
        out.add(BwAction(BwActKind.createPasskey, b, passkey: p));
      }
    }
  }
  return out;
}
