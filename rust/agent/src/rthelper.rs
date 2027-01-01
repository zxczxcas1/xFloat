//! Помощник для Рутокена: отдельный процесс, в котором живёт вендорская
//! библиотека PKCS#11.
//!
//! **Зачем процесс, а не вызов.** Библиотека `librtpkcs11ecp` — чужой
//! код, а демон держит в памяти РАСШИФРОВАННЫЙ Vault, пока он открыт.
//! Загрузить одно в другое значит поставить весь Vault под чужой код на
//! всё время работы. Помощник разрывает это: у него в руках только то,
//! что нужно для операции, а разбор Vault идёт у демона.
//!
//! **Зачем ДОЛГОЖИВУЩИЙ процесс.** Состояние «PIN проверен» в PKCS#11
//! живёт в сессии — ровно как у PIV оно живёт в соединении PC/SC (см.
//! card.rs). Запускать помощника на каждую операцию значило бы держать
//! PIN в памяти демона, чтобы каждый раз входить заново, — а PIN мы в
//! памяти не держим. Поэтому помощник запускается при разблокировке,
//! входит один раз и живёт, пока живёт разблокировка. Умер помощник или
//! вынули токен — сессия забыта, следующая операция честно отказывает.
//!
//! **Протокол.** По строке JSON в каждую сторону, двоичное — base64.
//! PIN идёт по трубе, а не аргументом: аргументы видны в `ps`.

use crate::daemon::t2;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use zeroize::Zeroizing;

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

// ————————————————————— сторона помощника —————————————————————

/// Тело помощника: читаем команды со stdin, отвечаем в stdout.
/// Печатать что-либо ещё в stdout здесь нельзя — там протокол.
pub fn run() -> Result<()> {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    let mut sess: Option<crate::rutoken::Session> = None;

    for line in stdin.lock().lines() {
        let line = line.context(t2("чтение команды", "reading the command"))?;
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                writeln!(out, "{}", json!({"ok": false, "error": e.to_string()}))?;
                out.flush()?;
                continue;
            }
        };
        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
        if cmd == "bye" {
            break;
        }
        let ans = handle(cmd, &req, &mut sess)
            .unwrap_or_else(|e| json!({"ok": false, "error": e.to_string()}));
        writeln!(out, "{ans}")?;
        out.flush()?;
    }
    Ok(())
}

fn arg_bytes(req: &Value, key: &str) -> Result<Vec<u8>> {
    let s = req
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("{}", crate::f2!("в команде нет поля {key}", "the command has no field {key}")))?;
    b64().decode(s).with_context(|| format!("поле {key} не base64"))
}

fn need(
    sess: &mut Option<crate::rutoken::Session>,
) -> Result<&mut crate::rutoken::Session> {
    sess.as_mut()
        .ok_or_else(|| anyhow!("{}", t2("сессия с токеном не открыта", "no session with the token is open")))
}

fn handle(cmd: &str, req: &Value, sess: &mut Option<crate::rutoken::Session>) -> Result<Value> {
    match cmd {
        "ping" => Ok(json!({"ok": true})),
        "open" => {
            let pin = req
                .get("pin")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("{}", t2("нет PIN", "no PIN")))?;
            let slot = req.get("slot").and_then(Value::as_str);
            let s = crate::rutoken::Session::open(slot, pin)?;
            let info = json!({
                "ok": true,
                "serial": s.serial(),
                "slot": s.slot(),
                "has_vault": s.has_vault(),
                "has_key": s.has_wrap_key().unwrap_or(false),
            });
            *sess = Some(s);
            Ok(info)
        }
        // Заголовок отдаём СЫРЫМИ байтами: разбирать формат — дело
        // одного места (vault.rs), и это место у демона.
        "header" => {
            let s = need(sess)?;
            Ok(json!({"ok": true, "header": b64().encode(s.read_header_raw()?)}))
        }
        "blob" => {
            let n = req.get("chunks").and_then(Value::as_u64).unwrap_or(0) as usize;
            let s = need(sess)?;
            Ok(json!({"ok": true, "blob": b64().encode(s.read_blob(n)?)}))
        }
        "write" => {
            let blob = arg_bytes(req, "blob")?;
            let header = arg_bytes(req, "header")?;
            let s = need(sess)?;
            let chunks = s.write_vault_raw(&blob, &header)?;
            Ok(json!({"ok": true, "chunks": chunks}))
        }
        "wrap" => {
            let dek = Zeroizing::new(arg_bytes(req, "dek")?);
            if dek.len() != 32 {
                bail!("DEK не 32 байта");
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&dek);
            let s = need(sess)?;
            let w = s.wrap_dek(&k)?;
            Ok(json!({"ok": true, "wrapped": b64().encode(w)}))
        }
        "unwrap" => {
            let w = arg_bytes(req, "wrapped")?;
            let s = need(sess)?;
            let dek = s.unwrap_dek(&w)?;
            Ok(json!({"ok": true, "dek": b64().encode(dek.as_slice())}))
        }
        // ГОСТ-согласование. Секрет уходит по трубе так же, как у карты
        // ECDH: разбор Vault — дело демона, железки — только выработка.
        "gostseal" => {
            let s = need(sess)?;
            let (eph, ukm, shared) = s.gost_seal()?;
            Ok(json!({
                "ok": true,
                "eph": b64().encode(eph),
                "ukm": b64().encode(ukm),
                "shared": b64().encode(shared.as_slice()),
            }))
        }
        "gostopen" => {
            let eph = arg_bytes(req, "eph")?;
            let ukm = arg_bytes(req, "ukm")?;
            let s = need(sess)?;
            let shared = s.gost_open(&eph, &ukm)?;
            Ok(json!({"ok": true, "shared": b64().encode(shared.as_slice())}))
        }
        "gostkey" => {
            let s = need(sess)?;
            Ok(json!({"ok": true, "has": s.has_gost_key()?}))
        }
        // Смена PIN токена. Идёт по УЖЕ ОТКРЫТОЙ сессии: текущий PIN
        // тем самым проверен, и попытка на неверном не тратится дважды.
        "setpin" => {
            let old = req.get("old").and_then(Value::as_str).unwrap_or("");
            let new = req.get("new").and_then(Value::as_str).unwrap_or("");
            let s = need(sess)?;
            s.set_pin(old, new)?;
            Ok(json!({"ok": true}))
        }
        // Откат оборванной записи — по журналу, снятому перед ней.
        "rollback" => {
            let s = need(sess)?;
            s.rollback()?;
            Ok(json!({"ok": true}))
        }
        "wipe" => {
            let s = need(sess)?;
            Ok(json!({"ok": true, "removed": s.wipe()}))
        }
        // ── подпись SSH ключом на борту токена ──
        // Приватная часть отсюда не выходит: наружу уезжают только
        // открытая часть и готовая подпись — ровно как у PIV.
        "sshinit" => {
            let s = need(sess)?;
            let (n, e) = s.ensure_ssh_key()?;
            Ok(json!({"ok": true, "n": b64().encode(&n), "e": b64().encode(&e)}))
        }
        "sshkey" => {
            let s = need(sess)?;
            Ok(json!({"ok": true, "has": s.has_ssh_key()?}))
        }
        "sshpub" => {
            let s = need(sess)?;
            let (n, e) = s.ssh_pubkey()?;
            Ok(json!({"ok": true, "n": b64().encode(&n), "e": b64().encode(&e)}))
        }
        "sshsign" => {
            let di = b64()
                .decode(req.get("di").and_then(Value::as_str).unwrap_or(""))
                .context("DigestInfo не base64")?;
            let s = need(sess)?;
            Ok(json!({"ok": true, "sig": b64().encode(s.ssh_sign(&di)?)}))
        }
        other => bail!("{}", crate::f2!("неизвестная команда «{other}»", "unknown command “{other}”")),
    }
}

// ————————————————————— сторона демона —————————————————————

/// Живой помощник. Падение процесса — это и есть «сессия умерла»:
/// отличать «токен вынули» от «библиотека упала» тут не нужно, ответ
/// человеку в обоих случаях один — вставьте токен и введите PIN.
pub struct Helper {
    child: Child,
    inp: ChildStdin,
    out: BufReader<ChildStdout>,
    pub serial: String,
    pub slot: u64,
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = writeln!(self.inp, "{}", json!({"cmd": "bye"}));
        let _ = self.inp.flush();
        // Вежливо попросили — и всё равно убеждаемся: висящий помощник
        // держал бы сессию с токеном после того, как Vault заперт.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Helper {
    /// Запустить помощника и войти на токен. `slot` — номер или серийник.
    pub fn open(slot: Option<&str>, pin: &str) -> Result<Helper> {
        let exe = std::env::current_exe().context(t2("не знаем, чем себя запустить", "we do not know what to launch ourselves with"))?;
        let mut child = Command::new(exe)
            .arg("rt-helper")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // stderr наследуем: сообщения библиотеки видны в журнале
            // демона, а протокол они не портят — он в stdout.
            .spawn()
            .context(t2("не удалось запустить помощника Рутокена", "could not start the Rutoken helper"))?;
        let inp = child.stdin.take().expect("труба запрошена");
        let out = BufReader::new(child.stdout.take().expect("труба запрошена"));
        let mut h = Helper { child, inp, out, serial: String::new(), slot: 0 };
        let mut req = json!({"cmd": "open", "pin": pin});
        if let Some(s) = slot {
            req["slot"] = json!(s);
        }
        let ans = h.call(req)?;
        h.serial = ans.get("serial").and_then(Value::as_str).unwrap_or_default().to_string();
        h.slot = ans.get("slot").and_then(Value::as_u64).unwrap_or(0);
        Ok(h)
    }

    fn call(&mut self, req: Value) -> Result<Value> {
        writeln!(self.inp, "{req}").context(t2("помощник не слушает — процесс жив?", "the helper is not listening — is the process alive?"))?;
        self.inp.flush().ok();
        // Читаем до первой строки протокола. Вендорская библиотека
        // может что-нибудь напечатать в stdout — своё же мы туда не
        // печатаем сознательно, но чужому коду не запретишь.
        let mut line = String::new();
        loop {
            line.clear();
            let n = self
                .out
                .read_line(&mut line)
                .context(t2("помощник не ответил", "the helper did not answer"))?;
            if n == 0 {
                let why = self.exit_reason();
                bail!(
                    "{}",
                    crate::f2!(
                        "помощник Рутокена закрылся ({why}) — связь с токеном потеряна, попытка PIN не потрачена",
                        "the Rutoken helper exited ({why}) — the link to the token is lost, no PIN attempt was spent"
                    )
                );
            }
            if line.trim_start().starts_with('{') {
                break;
            }
        }
        let v: Value = serde_json::from_str(line.trim())
            .with_context(|| format!("помощник ответил не по-нашему: {}", line.trim()))?;
        if v.get("ok").and_then(Value::as_bool) != Some(true) {
            bail!(
                "{}",
                v.get("error").and_then(Value::as_str).unwrap_or("помощник отказал")
            );
        }
        Ok(v)
    }

    /// Чем кончился процесс помощника: код выхода или сигнал. Ждём его
    /// недолго — труба уже закрыта, значит процесс на выходе.
    fn exit_reason(&mut self) -> String {
        for _ in 0..20 {
            match self.child.try_wait() {
                Ok(Some(st)) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::process::ExitStatusExt;
                        if let Some(sig) = st.signal() {
                            return format!("signal {sig}");
                        }
                    }
                    return match st.code() {
                        // Коды Windows вида 0xC0000005 читаются в hex.
                        Some(c) if c < 0 => format!("0x{:08X}", c as u32),
                        Some(c) => format!("code {c}"),
                        None => "?".into(),
                    };
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                Err(_) => break,
            }
        }
        "?".into()
    }

    fn bytes(&mut self, req: Value, field: &str) -> Result<Vec<u8>> {
        let v = self.call(req)?;
        let s = v
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("{}", crate::f2!("в ответе нет поля {field}", "the reply has no field {field}")))?;
        b64().decode(s).context("ответ помощника не base64")
    }

    pub fn alive(&mut self) -> bool {
        self.call(json!({"cmd": "ping"})).is_ok()
    }

    pub fn read_header(&mut self) -> Result<crate::vault::RtHeader> {
        let raw = self.bytes(json!({"cmd": "header"}), "header")?;
        crate::vault::decode_rt_header(&raw)
    }

    pub fn read_blob(&mut self, chunks: usize) -> Result<Vec<u8>> {
        self.bytes(json!({"cmd": "blob", "chunks": chunks}), "blob")
    }

    pub fn write_vault(&mut self, blob: &[u8], h: &crate::vault::RtHeader) -> Result<usize> {
        let header = crate::vault::encode_rt_header(0, h); // число чанков считает токен
        let v = self.call(json!({
            "cmd": "write",
            "blob": b64().encode(blob),
            "header": b64().encode(header),
        }))?;
        Ok(v.get("chunks").and_then(Value::as_u64).unwrap_or(0) as usize)
    }

    fn wrap_dek(&mut self, dek: &[u8; 32]) -> Result<Vec<u8>> {
        self.bytes(json!({"cmd": "wrap", "dek": b64().encode(dek)}), "wrapped")
    }

    pub fn unwrap_dek(&mut self, wrapped: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let raw = Zeroizing::new(self.bytes(
            json!({"cmd": "unwrap", "wrapped": b64().encode(wrapped)}),
            "dek",
        )?);
        if raw.len() != 32 {
            bail!("помощник вернул {} байт вместо DEK", raw.len());
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&raw);
        Ok(dek)
    }

    /// Развернуть ОБА ключа Vault по заголовку токена — что бы в нём ни
    /// лежало. Единственное место, где разбирается разница между
    /// обёртками: вызывающему она не нужна.
    pub fn open_deks(&mut self, h: &crate::vault::RtHeader) -> Result<crate::device::Deks> {
        use crate::vault::RtWrap;
        match &h.wrap {
            RtWrap::Rsa { n, c } => Ok((self.unwrap_dek(n)?, self.unwrap_dek(c)?)),
            RtWrap::Gost { eph_pub, ukm, n_nonce, n, c_nonce, c } => {
                let shared = self.gost_open(eph_pub, ukm)?;
                let curve = crate::wrap::Curve::Gost512;
                Ok((
                    crate::wrap::open_dek(curve, &shared, crate::wrap::Tier::Norm, n_nonce, n)?,
                    crate::wrap::open_dek(curve, &shared, crate::wrap::Tier::Crit, c_nonce, c)?,
                ))
            }
        }
    }

    /// Закрыть оба ключа Vault СИЛЬНЕЙШИМ, что умеет эта железка.
    /// Новые токены получают ГОСТ-обёртку; RSA остаётся только для
    /// чтения тех, что уже заведены.
    pub fn seal_deks(
        &mut self,
        dek_n: &[u8; 32],
        dek_c: &[u8; 32],
    ) -> Result<crate::vault::RtWrap> {
        // Стенд: `AGENT_RT_WRAP=rsa` заводит токен «прежней сборкой» —
        // им проверяется, что такой токен продолжает открываться и
        // усиливается на месте. В продукте этой ветки не бывает.
        if std::env::var("AGENT_RT_WRAP").ok().as_deref() == Some("rsa") {
            return Ok(crate::vault::RtWrap::Rsa {
                n: self.wrap_dek(dek_n)?,
                c: self.wrap_dek(dek_c)?,
            });
        }
        let (eph_pub, ukm, shared) = self.gost_seal()?;
        let (n_nonce, n, c_nonce, c) = crate::wrap::seal_deks_with_shared(
            crate::wrap::Curve::Gost512,
            &shared,
            dek_n,
            dek_c,
        )?;
        Ok(crate::vault::RtWrap::Gost { eph_pub, ukm, n_nonce, n, c_nonce, c })
    }

    fn gost_seal(&mut self) -> Result<crate::rutoken::GostAgreed> {
        let v = self.call(json!({"cmd": "gostseal"}))?;
        let get = |k: &str| -> Result<Vec<u8>> {
            b64().decode(
                v.get(k)
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("{}", crate::f2!("в ответе нет поля {k}", "the reply has no field {k}")))?,
            )
            .context("ответ помощника не base64")
        };
        let eph = get("eph")?;
        let ukm: [u8; 8] = get("ukm")?
            .try_into()
            .map_err(|_| anyhow!("{}", t2("UKM не 8 байт", "the UKM is not 8 bytes")))?;
        Ok((eph, ukm, Zeroizing::new(get("shared")?)))
    }

    fn gost_open(&mut self, eph: &[u8], ukm: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(self.bytes(
            json!({"cmd": "gostopen", "eph": b64().encode(eph), "ukm": b64().encode(ukm)}),
            "shared",
        )?))
    }

    /// Завести ключ SSH на токене и получить его открытую часть.
    pub fn ssh_init(&mut self) -> Result<(Vec<u8>, Vec<u8>)> {
        self.ssh_parts(json!({"cmd": "sshinit"}))
    }

    /// Открытая часть ключа SSH: модуль и экспонента.
    pub fn ssh_pubkey(&mut self) -> Result<(Vec<u8>, Vec<u8>)> {
        self.ssh_parts(json!({"cmd": "sshpub"}))
    }

    pub fn has_ssh_key(&mut self) -> Result<bool> {
        Ok(self.call(json!({"cmd": "sshkey"}))?
            .get("has")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    fn ssh_parts(&mut self, req: Value) -> Result<(Vec<u8>, Vec<u8>)> {
        let v = self.call(req)?;
        let get = |k: &str| -> Result<Vec<u8>> {
            b64().decode(
                v.get(k)
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("{}", crate::f2!("в ответе нет поля {k}", "the reply has no field {k}")))?,
            )
            .context("ответ помощника не base64")
        };
        Ok((get("n")?, get("e")?))
    }

    /// Подписать DigestInfo ключом SSH токена.
    pub fn ssh_sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>> {
        self.bytes(json!({"cmd": "sshsign", "di": b64().encode(digest_info)}), "sig")
    }

    pub fn set_pin(&mut self, old: &str, new: &str) -> Result<()> {
        self.call(json!({"cmd": "setpin", "old": old, "new": new}))?;
        Ok(())
    }

    pub fn rollback(&mut self) -> Result<()> {
        self.call(json!({"cmd": "rollback"}))?;
        Ok(())
    }

}
