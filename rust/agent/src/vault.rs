//! Vault: упаковка → шифрование → нарезка на объекты ключа и обратно.
//!
//! На ключе лежит только шифротекст. Раскладка совпадает с проверенной
//! спайком: OBJ_HEADER = число чанков + обёрнутый DEK, OBJ_CHUNK0.. = чанки
//! AES-256-GCM. DEK разворачивается закрытым ключом слота 9D (RSA-OAEP);
//! приватная часть ключа наружу не выходит.

use crate::daemon::t2;
use crate::token::{CHUNK, OBJ_CHUNK0, OBJ_HEADER};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use yubikey::YubiKey;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const AAD: &[u8] = b"vault-v1";
const MAGIC: &[u8; 4] = b"SYV1";

/// Один ДОСТУП карточки (v2): свой метод, логин, секрет и УРОВЕНЬ.
///
/// Карточка (`Record`) в v2 — это хост/сервис, а внутри список доступов
/// (`creds`): у каждого своя учётка и своя чувствительность — веб обычный
/// (кэш), боевой ssh критичный (PIN + касание). До v2 всё это жило
/// плоскими полями записи; они остаются для чтения старых вольтов и как
/// основа лифта в `creds[0]`.
#[derive(Serialize, Deserialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct Access {
    /// Стабильный адрес доступа: 32 hex (128 бит). Он же AAD критичного
    /// секрета — НЕ завязан на имя карточки, поэтому переименование больше
    /// не требует пересеала (в отличие от привязки к имени в v1).
    pub id: String,
    /// Грубый метод для группировки и Администрирования: web|ssh|rdp|smb…
    #[serde(default)]
    pub kind: String,
    /// Тонкие метки (pass/ssh/totp/passkey/cert/token) — что доступ умеет;
    /// переносятся со старого `auth[]` записи и рисуют строки в карточке.
    #[serde(default)]
    pub auth: Vec<String>,
    #[serde(default)]
    pub username: String,
    /// Адрес ИМЕННО этого доступа — хост с портом. Пусто значит «берём
    /// адрес карточки», поэтому старые доступы работают как работали.
    ///
    /// Зачем отдельно от карточки: на одном хосте живут разные входы, и
    /// адрес у них РАЗНЫЙ. docs.acme-biz.example — это Plesk на :8443,
    /// WordPress на :443 и SSH на :22; один адрес карточки обслужить их
    /// не может, и до этого поля такой хост приходилось держать тремя
    /// отдельными карточками.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub addr: String,
    /// Уровень ЭТОГО доступа: "crit" | "norm". Решается на доступ, не на
    /// карточку — веб может быть обычным, а prod-ssh рядом — критичным.
    #[serde(default)]
    pub tier: String,
    /// Обычный секрет — внутри общего шифротекста Vault.
    #[serde(default)]
    pub secret: String,
    /// Критичный секрет — второй слой под dek_c. AAD = `id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<Sealed>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub totp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub passkey: String,
    /// Файл-секрет (.p12): всегда под критичным DEK. AAD = `id` + "/blob".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<Sealed>,
    #[serde(default)]
    pub changed: u64,
    /// Прежний секрет на время смены токена (ротация транзакционна).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_sealed: Option<Sealed>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub prev_changed: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jump: String,
    // Волна 5A: сроки и «где ещё используется». Все три пустыми не
    // пишутся — старые вольты побайтно те же, а ключ не тратит байты
    // на доступы без сроков (бюджет объектов на ключе ограничен).
    /// «Сменить до», unix-секунды; 0 — срока нет. Разовый срок: новая
    /// запись пароля его закрывает (см. `Access::secret_written`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub change_by: u64,
    /// Политика «менять каждые N дней»; 0 — без политики. Срок считается
    /// от `changed`, поэтому после смены пароля сдвигается сам.
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub rotate_days: u32,
    /// Где ещё лежит этот пароль: «.env портала /srv/portal/.env»,
    /// «служба postgres на 10.0.0.50». Без этого смена пароля ломает то, о чём
    /// забыли, — список и есть план «что поправить после смены».
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_in: Vec<String>,
    /// Где менять пароль этого входа автоматически: linux | postgres |
    /// forgejo | proxmox | windows. Пусто — по приметам входа (волна 5C).
    /// Пустое не пишется — старые Vault на диске побайтно те же.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pw_backend: String,
    /// Закрытый SSH-ключ входа (OpenSSH, без пароля) обычного уровня —
    /// внутри общего шифротекста, как `secret`. Наружу не отдаётся: ssh
    /// получает его от службы разовым агентом (sshkey.rs).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sshkey: String,
    /// Он же у критичного входа — вторым слоем под dek_c, AAD = id + "/sshkey".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sshkey_sealed: Option<Sealed>,
    /// Отпечаток ключа (SHA256:…): показать и узнать, не открывая.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sshkey_fp: String,
}

/// Одна учётная запись. Человекочитаемое живёт ВНУТРИ шифротекста —
/// на ключ в открытом виде не попадают даже имена доменов.
/// Значения зануляются при уничтожении: строки в Rust иначе остаются
/// в куче до перезаписи чужими данными.
#[derive(Serialize, Deserialize, Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct Record {
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub tier: String, // "crit" | "norm"
    #[serde(default)]
    pub auth: Vec<String>, // pass, ssh, totp, passkey, fido, token, cert
    /// Секрет ОБЫЧНОЙ записи — внутри общего шифротекста Vault.
    ///
    /// Отдельным слоем его не закрываем сознательно: слой стоит 28 байт
    /// несжимаемой накладки на запись, что на 1084 записях даёт 29,6 КБ
    /// при бюджете ключа 46,9 КБ — не влезает. А выигрыш был бы мал:
    /// обычные секреты и так лежат под ключом, который кэшируется, и
    /// добравшийся до памяти открыл бы их в любом виде.
    #[serde(default)]
    pub secret: String,

    /// Секрет КРИТИЧНОЙ записи — второй слой под ключом, который не
    /// кэшируется никогда. Здесь накладка оправдана: критичных записей
    /// единицы, а свойство настоящее — без нового касания не открыть.
    #[serde(default)]
    pub sealed: Option<Sealed>,
    #[serde(default)]
    pub username: String,
    /// Адрес для кнопок «Открыть»: хост или URL (10.0.0.1,
    /// https://panel.example, host.local). Отделён от имени, чтобы имя
    /// было свободным названием с эмодзи, а открытие шло по адресу.
    /// Пусто — берём имя, как раньше (обратная совместимость).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub addr: String,
    /// Короткое описание — «что это». Читается в списке под именем.
    #[serde(default)]
    pub desc: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Когда секрет менялся последний раз, unix-секунды. 0 — неизвестно.
    /// Нужно для «Смены доступов»: показать давно не менявшиеся.
    #[serde(default)]
    pub changed: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub mtime: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub verified: u64,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_sealed: Option<Sealed>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub prev_changed: u64,

    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub totp: String,

    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub passkey: String,

    /// Файл-секрет (например, .p12 ЭЦП): ВСЕГДА под критичным DEK —
    /// выдача файла требует PIN и касания независимо от уровня записи.
    /// Внутри Sealed — base64 самих байт файла. AAD — имя записи + "/blob".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<Sealed>,

    /// v2: доступы карточки. Пусто — запись ещё в старой (плоской) форме;
    /// `lift_flat` раскладывает плоские поля в `creds[0]`. Пустой список
    /// не сериализуется — старые вольты на диске побайтно не меняются.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub creds: Vec<Access>,
    /// id основного доступа: обратная совместимость (`list`/`get` без
    /// `access`) и «что заполнять по умолчанию». Пусто — берём `creds[0]`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub primary: String,
}

pub fn diff_lines(here: &Record, there: &Record) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut put = |what: &str, a: &str, b: &str| {
        if a != b {
            let show = |x: &str| if x.is_empty() { t2("пусто", "empty").to_string() } else { x.to_string() };
            out.push((what.to_string(), show(a), show(b)));
        }
    };
    let pw = |secret: &str, sealed: bool| -> &'static str {
        if sealed { t2("есть (критичный)", "set (critical)") }
        else if secret.is_empty() { "" }
        else { t2("есть", "set") }
    };
    put(t2("логин", "login"), &here.username, &there.username);
    put(t2("адрес", "address"), &here.addr, &there.addr);
    put(t2("папка", "folder"), here.tag.as_deref().unwrap_or(""), there.tag.as_deref().unwrap_or(""));
    put(t2("тип", "type"), &here.category, &there.category);
    put(t2("уровень", "level"), &here.tier, &there.tier);
    if here.desc != there.desc {
        put(t2("описание", "description"), t2("одно", "one"), t2("другое", "another"));
    }
    if here.note != there.note {
        put(t2("заметка", "note"), t2("одна", "one"), t2("другая", "another"));
    }
    let (hp, tp) = (pw(&here.secret, here.sealed.is_some()), pw(&there.secret, there.sealed.is_some()));
    if hp != tp {
        put(t2("пароль", "password"), hp, tp);
    } else if !here.secret.is_empty() && here.secret != there.secret {
        put(t2("пароль", "password"), t2("один", "one"), t2("другой", "another"));
    }
    if here.creds.len() != there.creds.len() {
        put(t2("входов", "logins"), &here.creds.len().to_string(), &there.creds.len().to_string());
    }
    for a in &here.creds {
        let Some(b) = there.creds.iter().find(|b| b.id == a.id) else { continue };
        let who = if a.username.is_empty() { a.kind.clone() } else { format!("{} {}", a.kind, a.username) };
        let lab = |w: &str| format!("{who}: {w}");
        put(&lab(t2("логин", "login")), &a.username, &b.username);
        put(&lab(t2("адрес", "address")), &a.addr, &b.addr);
        put(&lab(t2("назначение", "purpose")), &a.label, &b.label);
        put(&lab(t2("уровень", "level")), &a.tier, &b.tier);
        let (ap, bp) = (pw(&a.secret, a.sealed.is_some()), pw(&b.secret, b.sealed.is_some()));
        if ap != bp {
            put(&lab(t2("пароль", "password")), ap, bp);
        } else if !a.secret.is_empty() && a.secret != b.secret {
            put(&lab(t2("пароль", "password")), t2("один", "one"), t2("другой", "another"));
        }
    }
    out
}

impl Record {
    /// Ревизия для слияния: самое позднее из «правили запись», «сменили
    /// секрет записи» и «сменили пароль любого доступа». Старые записи без
    /// `mtime` сравниваются как прежде; пароль, вписанный в доступ, теперь
    /// двигает ревизию даже без `mtime`.
    pub fn rev(&self) -> u64 {
        let creds = self.creds.iter().map(|a| a.changed).max().unwrap_or(0);
        self.mtime.max(self.changed).max(creds)
    }
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

fn is_zero32(v: &u32) -> bool {
    *v == 0
}

/// Пересеалить одно критичное значение с одного AAD на другой под тем же
/// критичным DEK. Идемпотентно: если значение УЖЕ под новым AAD (повтор
/// после оборванной миграции) — не трогаем. Открыть чужим AAD нельзя
/// (AEAD аутентифицирует AAD), поэтому «уже мигрировано» определяется
/// честной пробой, а не флагом.
fn reseal_field(
    dek_c: &[u8; 32],
    slot: &mut Option<Sealed>,
    old_aad: &str,
    new_aad: &str,
) -> Result<()> {
    if let Some(s) = slot.as_ref() {
        if s.open(dek_c, new_aad).is_ok() {
            return Ok(()); // уже под новым AAD — повтор ничего не портит
        }
        let plain = s.open(dek_c, old_aad)?;
        *slot = Some(Sealed::seal(dek_c, &plain, new_aad)?);
    }
    Ok(())
}

impl Access {
    /// Свежий адрес доступа: 16 случайных байт в hex (128 бит). Широкий,
    /// чтобы независимая выдача на двух машинах не давала коллизий; при
    /// миграции через экспорт/импорт id раздаётся ОДИН раз на одной машине.
    pub fn fresh_id() -> String {
        let mut b = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Пересеалить критичное доступа (sealed/prev_sealed/blob) с AAD старого
    /// ИМЕНИ записи на AAD = `id` доступа. До v2 AAD критичного слоя = имя
    /// карточки; в v2 — стабильный id (переименование больше не требует
    /// пересеала). Файл-блоб: суффикс "/blob" сохраняется.
    fn reseal_to_id(&mut self, dek_c: &[u8; 32], old_name: &str) -> Result<()> {
        let id = self.id.clone();
        reseal_field(dek_c, &mut self.sealed, old_name, &id)?;
        reseal_field(dek_c, &mut self.prev_sealed, old_name, &id)?;
        reseal_field(
            dek_c,
            &mut self.blob,
            &format!("{old_name}/blob"),
            &format!("{id}/blob"),
        )?;
        Ok(())
    }
}

impl Record {
    /// Лифт v1→v2: разложить плоские поля записи в один доступ `creds[0]`.
    ///
    /// Идемпотентно (если `creds` уже есть — не трогаем) и без потерь:
    /// плоские поля КОПИРУЮТСЯ, а не переносятся, — на время переходного
    /// окна они остаются для необновлённых клиентов, а снимет их отдельная
    /// уборка. Это фундамент миграции: одна старая запись → карточка с
    /// одним доступом, слияние хостов — уже ручной аудит после.
    pub fn lift_flat(&mut self) {
        if !self.creds.is_empty() {
            return;
        }
        let a = self.flat_access();
        self.primary = a.id.clone();
        self.creds.push(a);
    }

    pub fn lift_orphan_flat(&mut self) -> bool {
        if self.creds.is_empty() || self.tier == "crit" || self.sealed.is_some() {
            return false;
        }
        if self.username.trim().is_empty() || (self.secret.is_empty() && self.passkey.is_empty()) {
            return false;
        }
        let taken = self.creds.iter().any(|a| {
            (a.kind != "token" && a.username == self.username)
                || (!self.secret.is_empty() && a.secret == self.secret)
                || (!self.passkey.is_empty() && a.passkey == self.passkey)
        });
        if taken {
            return false;
        }
        let mut a = self.flat_access();
        // Метки токенов приехали с перенесёнными входами — не этому логину.
        a.auth.retain(|t| t != "token");
        if a.auth.is_empty() {
            a.auth.push("pass".into());
        }
        a.kind = Self::kind_of(&a.auth);
        self.primary = a.id.clone();
        self.creds.insert(0, a);
        true
    }

    fn flat_access(&self) -> Access {
        Access {
            id: Access::fresh_id(),
            kind: Self::kind_of(&self.auth),
            auth: self.auth.clone(),
            username: self.username.clone(),
            // Пусто — «адрес карточки»: у плоской записи он и был один.
            addr: String::new(),
            tier: if self.tier == "crit" { "crit".into() } else { "norm".into() },
            secret: self.secret.clone(),
            sealed: self.sealed.clone(),
            totp: self.totp.clone(),
            passkey: self.passkey.clone(),
            blob: self.blob.clone(),
            changed: self.changed,
            prev_secret: self.prev_secret.clone(),
            prev_sealed: self.prev_sealed.clone(),
            prev_changed: self.prev_changed,
            label: String::new(),
            jump: String::new(),
            change_by: 0,
            rotate_days: 0,
            used_in: Vec::new(),
            pw_backend: String::new(),
            sshkey: String::new(),
            sshkey_sealed: None,
            sshkey_fp: String::new(),
        }
    }

    /// Грубый метод доступа из старых меток `auth[]`: ssh/rdp/smb — как
    /// есть, иначе web (пароль/пасскей/сертификат — это «веб»-класс).
    fn kind_of(auth: &[String]) -> String {
        for k in ["ssh", "rdp", "smb"] {
            if auth.iter().any(|a| a == k) {
                return k.to_string();
            }
        }
        "web".to_string()
    }
}

impl Vault {
    /// Миграция v1→v2 ОДНИМ проходом: каждую запись лифтим в карточку с
    /// одним доступом и пересеаливаем критичное под новый AAD (id доступа).
    ///
    /// Требует критичный DEK (`dek_c`) — потому и живёт внутри одной
    /// транзакции с касанием, а не «при загрузке» под обычным ключом.
    /// Идемпотентно и повторяемо после сбоя: `schema >= 3` → no-op; уже
    /// пересеаленное `reseal_field` пропускает, так что оборванный прогон
    /// дозакрывается. `presence_totp` НЕ трогаем — его AAD константа
    /// (`presence::TOTP_AAD`), а не имя записи.
    pub fn migrate_to_v2(&mut self, dek_c: &[u8; 32]) -> Result<()> {
        if self.schema >= 3 {
            return Ok(());
        }
        for r in &mut self.records {
            let name = r.name.clone();
            r.lift_flat();
            for a in &mut r.creds {
                a.reseal_to_id(dek_c, &name)?;
            }
        }
        self.schema = 3;
        Ok(())
    }
}

/// Отдельно закрытое значение: nonce + шифротекст под критичным DEK.
/// Хранится в base64: массив байт в JSON превратился бы в «123,45,…»
/// и раздулся бы втрое.
#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct Sealed {
    pub nonce: String,
    pub ct: String,
}

impl Sealed {
    pub fn seal(dek: &[u8; 32], plain: &str, aad: &str) -> Result<Sealed> {
        let mut nonce = [0u8; 12];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);
        let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(dek))
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain.as_bytes(), aad: aad.as_bytes() })
            .map_err(|_| anyhow!("{}", t2("шифрование критичного секрета", "encrypting the critical secret")))?;
        use base64::Engine;
        Ok(Sealed {
            nonce: base64::engine::general_purpose::STANDARD.encode(nonce),
            ct: base64::engine::general_purpose::STANDARD.encode(&ct),
        })
    }

    pub fn open(&self, dek: &[u8; 32], aad: &str) -> Result<Zeroizing<String>> {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        let nonce = b64.decode(&self.nonce).map_err(|_| anyhow!("nonce не base64"))?;
        let ct = b64.decode(&self.ct).map_err(|_| anyhow!("шифротекст не base64"))?;
        if nonce.len() != 12 {
            bail!("nonce критичной записи не 12 байт");
        }
        let pt = Zeroizing::new(
            Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(dek))
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload { msg: &ct, aad: aad.as_bytes() },
                )
                .map_err(|_| anyhow!("{}", t2("критичный секрет не расшифровать", "the critical secret cannot be decrypted")))?,
        );
        Ok(Zeroizing::new(String::from_utf8(pt.to_vec()).context(t2("критичный секрет не UTF-8", "the critical secret is not UTF-8"))?))
    }
}

/// Надгробие: запись «имя» удалена в момент ts. Без него слияние
/// воскрешало бы удалённое — у второй стороны запись «новее отсутствия».
/// Живёт полгода (GRAVE_TTL) и вычищается при слиянии: за это время
/// удаление доедет до всех копий.
#[derive(Serialize, Deserialize, Clone, Zeroize, ZeroizeOnDrop)]
pub struct Grave {
    pub name: String,
    pub ts: u64,
}

/// Полгода — с запасом больше любого разумного интервала между синками.
const GRAVE_TTL: u64 = 180 * 86400;

#[derive(Serialize, Deserialize, Default, Zeroize, ZeroizeOnDrop)]
pub struct Vault {
    #[serde(default = "one")]
    pub schema: u32,
    pub records: Vec<Record>,
    /// Удалённые записи (см. [`Grave`]). Пустой список не сериализуется —
    /// старые Vault читаются как есть.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub graves: Vec<Grave>,
    /// Секрет TOTP для доказательства присутствия — запечатан КРИТИЧНЫМ
    /// ключом и наружу не отдаётся никогда.
    ///
    /// Почему не обычной записью Vault, как токен бота: обычную запись
    /// можно прочитать действием `get`. А вредонос, против которого
    /// второй фактор и заводится, умеет ровно одно — дёргать сокет от
    /// имени человека. Он просто взял бы секрет и посчитал код сам.
    /// Второй фактор, который атакующий вычисляет, — не фактор.
    ///
    /// Поэтому отдельным полем: ни `list`, ни `get` его не видят, а
    /// критичный ключ закрывает его от того, у кого на руках только
    /// шифротекст Vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence_totp: Option<Sealed>,
}
fn one() -> u32 {
    1
}

/// Сколько раз служба писала заголовок на железку. Кто держит в памяти
/// прочитанное из заголовка, по этому числу видит, что оно устарело.
static HEADER_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn header_gen() -> u64 {
    HEADER_GEN.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn header_changed() {
    HEADER_GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

impl Vault {
    /// Полная копия. Не `Clone`: копия секретов в памяти должна быть видна
    /// в коде словом, а не случаться сама.
    pub fn copy(&self) -> Vault {
        Vault {
            schema: self.schema,
            records: self.records.to_vec(),
            graves: self.graves.to_vec(),
            presence_totp: self.presence_totp.clone(),
        }
    }

    /// Совпадает ли содержимое до последнего байта. По нему решается,
    /// нужна ли запись на ключ: память ключа изнашивается записью, и
    /// класть туда то же самое незачем.
    pub fn same(&self, other: &Vault) -> bool {
        let bytes = |v: &Vault| serde_json::to_vec(v).ok().map(zeroize::Zeroizing::new);
        match (bytes(self), bytes(other)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// Удалить запись с надгробием: слияние разнесёт удаление по копиям.
    /// Возвращает false, если записи не было.
    pub fn bury(&mut self, name: &str, now: u64) -> bool {
        let before = self.records.len();
        self.records.retain(|x| x.name != name);
        if self.records.len() == before {
            return false;
        }
        self.graves.retain(|g| g.name != name);
        self.graves.push(Grave { name: name.to_string(), ts: now });
        true
    }

    /// Имя ушло (запись переименована): надгробие на прежнее имя, чтобы
    /// слияние не привезло запись обратно из копии, где имя ещё старое.
    /// В отличие от `bury` записей не трогает — их под этим именем уже нет.
    pub fn mark_renamed(&mut self, old: &str, now: u64) {
        self.graves.retain(|g| g.name != old);
        self.graves.push(Grave { name: old.to_string(), ts: now });
    }

    /// Запись создаётся заново — её надгробие больше не действует.
    pub fn unbury(&mut self, name: &str) {
        self.graves.retain(|g| g.name != name);
    }
}

impl Vault {
    /// Сериализовать → brotli → AES-256-GCM(DEK). Возвращает nonce||ciphertext.
    /// DEK и промежуточный plaintext зануляются.
    pub fn seal(&self, dek: &[u8; 32], nonce12: &[u8; 12]) -> Result<Vec<u8>> {
        let mut json = serde_json::to_vec(self).context(t2("сериализация vault", "serialising the vault"))?;
        let mut packed = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut packed, 4096, 11, 22);
            w.write_all(&json).context("brotli")?;
        }
        json.zeroize();

        let key = Key::<Aes256Gcm>::from_slice(dek);
        let ct = Aes256Gcm::new(key)
            .encrypt(Nonce::from_slice(nonce12), Payload { msg: &packed, aad: AAD })
            .map_err(|_| anyhow!("AEAD encrypt"))?;
        packed.zeroize();

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(nonce12);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// nonce||ciphertext → расшифровка → распаковка → разбор. Обратное к seal.
    pub fn open(dek: &[u8; 32], blob: &[u8]) -> Result<Vault> {
        if blob.len() < 12 + 16 {
            bail!("{}", t2("шифротекст короче минимума", "the ciphertext is shorter than the minimum"));
        }
        let (nonce, ct) = blob.split_at(12);
        let key = Key::<Aes256Gcm>::from_slice(dek);
        let packed = Zeroizing::new(
            Aes256Gcm::new(key)
                .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: AAD })
                .map_err(|_| anyhow!("AEAD: не расшифровать (не тот ключ или битые данные)"))?,
        );

        let mut json = Vec::new();
        {
            use std::io::Read;
            let mut r = brotli::Decompressor::new(&packed[..], 4096);
            r.read_to_end(&mut json).context("brotli decompress")?;
        }
        let json = Zeroizing::new(json);
        serde_json::from_slice(&json).context(t2("разбор vault", "parsing the vault"))
    }
}

/// Результат слияния двух Vault: сведённый Vault и настоящие конфликты,
/// которые обязан разрешить человек.
pub struct Merged {
    pub vault: Vault,
    pub conflicts: Vec<Conflict>,
    /// Сколько записей пришло только из второго Vault.
    pub took_theirs: usize,
}

/// Настоящий конфликт: одна и та же запись менялась в обоих Vault
/// в одну и ту же секунду с разным содержимым — автоматика не решает.
pub struct Conflict {
    pub name: String,
    /// В сведённый Vault положен НАШ вариант; чужой ждёт решения.
    pub theirs: Record,
}

impl Vault {
    fn merge_presence(ours: &Vault, theirs: &Vault) -> Option<Sealed> {
        ours.presence_totp.clone().or_else(|| theirs.presence_totp.clone())
    }

    pub fn merge(ours: &Vault, theirs: &Vault) -> Merged {
        let mut out: Vec<Record> = ours.records.to_vec();
        let mut conflicts = Vec::new();
        let mut took = 0usize;
        for t in &theirs.records {
            match out.iter_mut().find(|r| r.name == t.name) {
                None => {
                    out.push(t.clone());
                    took += 1;
                }
                Some(o) => {
                    let (tr, or) = (t.rev(), o.rev());
                    if tr > or {
                        *o = t.clone();
                        took += 1;
                    } else if tr == or && !Self::same_enough(o, t) {
                        conflicts.push(Conflict { name: t.name.clone(), theirs: t.clone() });
                    }
                    // tr < or — наша новее, оставляем.
                }
            }
        }

        // Надгробия обеих сторон: для каждого имени — старшее. Запись
        // МОЛОЖЕ надгробия (создана заново после удаления) хоронит само
        // надгробие; иначе надгробие хоронит запись — удаление доезжает.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut graves: Vec<Grave> = Vec::new();
        for g in ours.graves.iter().chain(theirs.graves.iter()) {
            if now.saturating_sub(g.ts) > GRAVE_TTL {
                continue; // отслужило: удаление давно доехало до всех
            }
            match graves.iter_mut().find(|x| x.name == g.name) {
                None => graves.push(g.clone()),
                Some(x) => x.ts = x.ts.max(g.ts),
            }
        }
        out.retain(|r| {
            !graves.iter().any(|g| g.name == r.name && g.ts >= r.rev())
        });
        graves.retain(|g| !out.iter().any(|r| r.name == g.name));
        conflicts.retain(|c| out.iter().any(|r| r.name == c.name));

        Merged { vault: Vault { schema: ours.schema.max(theirs.schema), records: out, graves,
                                presence_totp: Self::merge_presence(ours, theirs) },
                 conflicts, took_theirs: took }
    }

    /// «Одно и то же»: открытые поля и обычный секрет совпадают; наличие
    /// критичного слоя совпадает (байты sealed не сравниваем — разные
    /// nonce у одинакового значения дали бы ложный конфликт).
    fn same_enough(a: &Record, b: &Record) -> bool {
        a.category == b.category
            && a.tag == b.tag
            && a.tier == b.tier
            && a.auth == b.auth
            && a.secret == b.secret
            && a.username == b.username
            && a.desc == b.desc
            && a.note == b.note
            && a.sealed.is_some() == b.sealed.is_some()
            && a.blob.is_some() == b.blob.is_some()
            && a.primary == b.primary
            && creds_same_enough(&a.creds, &b.creds)
    }
}

/// «Достаточно ли одинаковы» списки доступов для merge: те же id и у
/// каждого совпадают метаданные и НАЛИЧИЕ секретов. Байты sealed/blob не
/// сравниваем — один и тот же секрет перешифровывается с другим nonce
/// (та же оговорка, что для sealed на уровне записи). Порядок не важен —
/// сверяем по id. Без этого две копии с разошедшимися доступами, но равным
/// `changed`, слились бы как «одинаковые» и один набор пропал бы молча.
fn creds_same_enough(a: &[Access], b: &[Access]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().all(|x| {
        b.iter().any(|y| {
            x.id == y.id
                && x.kind == y.kind
                && x.auth == y.auth
                && x.username == y.username
                && x.tier == y.tier
                && x.secret == y.secret
                && x.totp == y.totp
                && x.passkey == y.passkey
                && x.sealed.is_some() == y.sealed.is_some()
                && x.blob.is_some() == y.blob.is_some()
                // Сроки и «где используется» (волна 5A): разошлись при
                // равной ревизии — пусть решит человек, а не пропадут молча.
                && x.change_by == y.change_by
                && x.rotate_days == y.rotate_days
                && x.used_in == y.used_in
                && x.sshkey == y.sshkey
                && x.sshkey_fp == y.sshkey_fp
                && x.sshkey_sealed.is_some() == y.sshkey_sealed.is_some()
        })
    })
}

/// Обёрнутый DEK и всё, что нужно, чтобы его раскрыть.
pub struct Header {
    pub chunks: usize,
    /// Кривая обёртки. В v2/v3 её нет — там всегда P-256, и это
    /// подразумевалось. В v4 она названа явно: ключи на P-384 и P-256
    /// живут рядом, и догадываться по длине точки — способ однажды
    /// ошибиться.
    pub curve: crate::wrap::Curve,
    pub eph_point: Vec<u8>,
    /// Обычный DEK: кэшируется после разблокировки.
    pub n_nonce: [u8; 12],
    pub n_wrapped: Vec<u8>,
    /// Критичный DEK: НЕ кэшируется, разворачивается на каждую выдачу.
    pub c_nonce: [u8; 12],
    pub c_wrapped: Vec<u8>,
    /// Получатель-фраза (второй получатель для случая одного ключа).
    /// None — фразы нет. Формат v3; v2 читается со None.
    pub recovery: Option<Recovery>,
}

/// Обёртки DEK ключом восстановления из резервного кода.
#[derive(Clone)]
pub struct Recovery {
    pub salt: Vec<u8>,
    pub n_nonce: [u8; 12],
    pub n_wrapped: Vec<u8>,
    pub c_nonce: [u8; 12],
    pub c_wrapped: Vec<u8>,
}

/// Нарезать шифротекст на объекты ключа и записать вместе с заголовком.
/// Требует аутентификации management-ключом.
///
/// Кодирование вынесено в чистую [`encode_header`], чтобы формат можно
/// было проверять юнит-тестами без карты — v2 обязан читаться, пока
/// растёт v3.
/// Сколько объектов данных отдано под чанки Vault. Держим рядом с
/// write_blob: по этому же пределу затирается хвост прежнего Vault.
const MAX_CHUNKS: usize = 15;

/// Журнал отката: снимок объектов карты ПЕРЕД записью Vault.
///
/// Запись Vault не атомарна и быть такой не может: заголовок и чанки —
/// разные объекты карты, а между ними ключ можно выдернуть. Обрыв
/// оставлял бы новый заголовок при старых чанках, то есть Vault,
/// нечитаемый ничем.
///
/// Поэтому пишем по-журнальному: снимок прежнего состояния ложится на
/// диск ДО первой записи и убирается только после последней. Если Vault
/// потом не открывается, а журнал на месте — значит запись оборвали, и
/// прежнее состояние восстанавливается целиком. Повторный обрыв не
/// страшен: журнал живёт до успеха, попытки сходятся.
///
/// Секретов в журнале нет — тот же шифротекст и тот же заголовок, что
/// и на карте. Права всё равно 0600: инвариант общий для всего каталога.
fn rollback_path() -> std::path::PathBuf {
    crate::daemon::dir().join("vault-rollback.bin")
}

/// Снимок копии Vault ВНЕ ключа. Она часть того же согласованного
/// состояния: заголовок на карте несёт обёртки для резервного кода, а
/// расшифровывает фраза именно этот файл. Откатив только карту, мы
/// оставили бы старый заголовок при новом файле — и восстановление по
/// фразе, ради которого фраза и заводится, перестало бы работать.
fn rollback_copy_path() -> std::path::PathBuf {
    crate::daemon::dir().join("vault-rollback-copy.bin")
}

/// Кадр журнала: [4 байта длины][данные] на каждый объект.
/// Первый кадр — заголовок, дальше чанки по порядку.
fn frame(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn unframe(buf: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 4 <= buf.len() {
        let n = u32::from_le_bytes(buf[at..at + 4].try_into().ok()?) as usize;
        at += 4;
        if at + n > buf.len() {
            return None;
        }
        out.push(buf[at..at + n].to_vec());
        at += n;
    }
    Some(out)
}

/// Снять снимок прежнего состояния перед записью. Отсутствие заголовка
/// (ключ ещё не подготовлен) — не ошибка: откатывать нечего.
fn save_rollback(yk: &mut YubiKey) -> Result<()> {
    let Ok(header) = yk.fetch_object(OBJ_HEADER) else {
        let _ = std::fs::remove_file(rollback_path());
        return Ok(());
    };
    let mut out = Vec::new();
    frame(&mut out, &header);
    for i in 0..MAX_CHUNKS {
        match yk.fetch_object(OBJ_CHUNK0 + i as u32) {
            Ok(b) if !b.is_empty() => frame(&mut out, &b),
            _ => break,
        }
    }
    use crate::plat::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(rollback_path())
        .context(t2("журнал отката", "the rollback log"))?;
    f.write_all(&out).context(t2("запись журнала отката", "writing the rollback log"))?;
    f.sync_all().context(t2("сброс журнала отката на диск", "flushing the rollback log to disk"))?;

    // Копия вне ключа — часть того же состояния, снимаем вместе с картой.
    let copy = crate::recovery::backup_path();
    if copy.exists() {
        use crate::plat::fs::PermissionsExt as _;
        std::fs::copy(&copy, rollback_copy_path()).context(t2("снимок копии Vault", "a snapshot of the vault copy"))?;
        let _ = std::fs::set_permissions(
            rollback_copy_path(),
            std::fs::Permissions::from_mode(0o600),
        );
    } else {
        let _ = std::fs::remove_file(rollback_copy_path());
    }
    Ok(())
}

fn clear_rollback() {
    let _ = std::fs::remove_file(rollback_path());
    let _ = std::fs::remove_file(rollback_copy_path());
}

/// Есть ли неубранный журнал — признак оборванной записи.
pub fn rollback_pending() -> bool {
    rollback_path().exists()
}

/// Вернуть карту к состоянию до оборванной записи. Журнал НЕ убираем:
/// снимаем его только когда Vault доказанно открылся (см. вызывающего) —
/// иначе повторный обрыв уже посреди отката оставил бы нас без сети.
pub fn rollback(yk: &mut YubiKey) -> Result<()> {
    let raw = std::fs::read(rollback_path()).context(t2("журнал отката не читается", "the rollback log cannot be read"))?;
    let objs = unframe(&raw).context(t2("журнал отката повреждён", "the rollback log is damaged"))?;
    let Some((header, chunks)) = objs.split_first() else {
        bail!("{}", t2("журнал отката пуст", "the rollback log is empty"));
    };
    let mut h = header.clone();
    header_changed();
    yk.save_object(OBJ_HEADER, &mut h)
        .context(t2("восстановление заголовка (аутентифицирован ли mgmt-ключ?)", "restoring the header (is the mgmt key authenticated?)"))?;
    for (i, ch) in chunks.iter().enumerate() {
        let mut b = ch.clone();
        yk.save_object(OBJ_CHUNK0 + i as u32, &mut b)
            .with_context(|| format!("восстановление чанка {i}"))?;
    }
    // Хвост за восстановленным концом — из оборванной записи, он лишний.
    for i in chunks.len()..MAX_CHUNKS {
        match yk.fetch_object(OBJ_CHUNK0 + i as u32) {
            Ok(b) if !b.is_empty() => {
                let mut empty = Vec::new();
                let _ = yk.save_object(OBJ_CHUNK0 + i as u32, &mut empty);
            }
            _ => break,
        }
    }

    // И копию вне ключа — иначе заголовок будет прежним, а файл новым,
    // и фраза перестанет открывать Vault.
    if rollback_copy_path().exists() {
        std::fs::copy(rollback_copy_path(), crate::recovery::backup_path())
            .context(t2("восстановление копии Vault вне ключа", "restoring the off-key copy of the vault"))?;
    }
    Ok(())
}

/// Журнал больше не нужен: Vault открылся, состояние согласовано.
pub fn rollback_done() {
    clear_rollback();
}

pub fn write_blob(yk: &mut YubiKey, blob: &[u8], h: &Header) -> Result<usize> {
    let chunks = blob.chunks(CHUNK).collect::<Vec<_>>();
    if chunks.len() > MAX_CHUNKS {
        bail!(
            "Vault не влезает: {} байт при пределе {} — это потолок объектов PIV, \
             и он же общий для всех железок",
            blob.len(),
            CHUNK * MAX_CHUNKS
        );
    }

    // Снимок ПЕРЕД первой записью: заголовок и чанки — разные объекты
    // карты, и обрыв между ними оставил бы Vault нечитаемым. Журнал
    // снимается только после успеха.
    save_rollback(yk)?;
    header_changed();

    let mut header = encode_header(chunks.len() as u8, h);
    yk.save_object(OBJ_HEADER, &mut header)
        .context(t2("запись заголовка (аутентифицирован ли mgmt-ключ?)", "writing the header (is the mgmt key authenticated?)"))?;

    for (i, ch) in chunks.iter().enumerate() {
        let mut buf = ch.to_vec();
        yk.save_object(OBJ_CHUNK0 + i as u32, &mut buf)
            .with_context(|| format!("запись чанка {i}"))?;
        buf.zeroize();
    }

    // Затереть объекты за новым хвостом. Vault мог укоротиться, а при
    // переводе ключа в профиль «только обёртка» чанков не остаётся вовсе —
    // и тогда прежнее ЗЕРКАЛО молча продолжало лежать на ключе. Для этого
    // профиля обещано прямо обратное: «на борту нечего расшифровывать,
    // украли и знают PIN — не прочитали» (backup.rs). Без затирания
    // обещание было ложным: старые чанки открываются тем же обычным DEK,
    // который заворачивается в новый заголовок.
    for i in chunks.len()..MAX_CHUNKS {
        match yk.fetch_object(OBJ_CHUNK0 + i as u32) {
            Ok(b) if !b.is_empty() => {
                let mut empty = Vec::new();
                yk.save_object(OBJ_CHUNK0 + i as u32, &mut empty)
                    .with_context(|| format!("затирание старого чанка {i}"))?;
            }
            // Пусто или объекта нет — дальше хвоста прежнего Vault не было.
            _ => break,
        }
    }
    // Дошли до конца — состояние на карте согласовано, откатывать нечего.
    clear_rollback();
    Ok(chunks.len())
}

/// Прочитать заголовок. PIN не нужен — объекты данных публичны,
/// а их значение бесполезно без ключа.
pub fn read_header(yk: &mut YubiKey) -> Result<Header> {
    let h = yk.fetch_object(OBJ_HEADER).context(t2("нет заголовка — ключ не подготовлен", "no header — the key is not prepared"))?;
    decode_header(&h)
}

/// Чистое кодирование заголовка.
///
/// v2/v3 — только для P-256, где кривая подразумевалась:
/// MAGIC(4) | версия(1) | чанков(1) | точка(65) |
/// карта: nonce(12)+len(1)+обёртка обычного | то же критичного |
/// [v3] флаг фразы(1); если 1: len(1)+соль | фраза-обёртки norm|crit
///
/// v4 — то же, но кривая названа и длина точки написана:
/// MAGIC(4) | 4 | чанков(1) | кривая(1) | len точки(1) | точка | дальше как в v3.
///
/// Версию выбираем по кривой, а не по наличию фразы: P-256 продолжает
/// писаться как v2/v3, иначе ключ, подготовленный этой сборкой, не
/// открылся бы прежней.
pub fn encode_header(chunks: u8, h: &Header) -> Vec<u8> {
    let mut header = Vec::with_capacity(300);
    header.extend_from_slice(MAGIC);
    if h.curve == crate::wrap::Curve::P256 {
        header.push(if h.recovery.is_some() { 3 } else { 2 });
        header.push(chunks);
    } else {
        header.push(4);
        header.push(chunks);
        header.push(h.curve.tag());
        header.push(h.eph_point.len() as u8);
    }
    header.extend_from_slice(&h.eph_point);
    for (nonce, wrapped) in [(&h.n_nonce, &h.n_wrapped), (&h.c_nonce, &h.c_wrapped)] {
        header.extend_from_slice(nonce);
        header.push(wrapped.len() as u8);
        header.extend_from_slice(wrapped);
    }
    if let Some(rec) = &h.recovery {
        header.push(1);
        header.push(rec.salt.len() as u8);
        header.extend_from_slice(&rec.salt);
        for (nonce, wrapped) in [(&rec.n_nonce, &rec.n_wrapped), (&rec.c_nonce, &rec.c_wrapped)] {
            header.extend_from_slice(nonce);
            header.push(wrapped.len() as u8);
            header.extend_from_slice(wrapped);
        }
    }
    header
}

/// Чистый разбор заголовка. Обратное к [`encode_header`].
pub fn decode_header(h: &[u8]) -> Result<Header> {
    use crate::wrap::{Curve, POINT_LEN};
    if h.len() < 8 || &h[..4] != MAGIC {
        bail!("чужой или битый заголовок Vault");
    }
    let version = h[4];
    if !(2..=4).contains(&version) {
        bail!("{}", crate::f2!("версия заголовка {version} нам незнакома — ключ подготовлен другой сборкой", "header version {version} is unknown to us — the key was prepared by another build"));
    }
    // Где начинается точка и какой она длины — зависит от версии. В
    // v2/v3 кривая одна и не записана, в v4 записаны обе.
    let (curve, point_at, point_len) = if version == 4 {
        let c = Curve::from_tag(h[6])?;
        let len = h[7] as usize;
        if len != c.point_len() {
            bail!("{}", crate::f2!("точка {len} байт не подходит кривой {}", "a point of {len} bytes does not fit curve {}", c.name()));
        }
        (c, 8, len)
    } else {
        (Curve::P256, 6, POINT_LEN)
    };
    if h.len() < point_at + point_len {
        bail!("заголовок оборван на точке эфемерного ключа");
    }
    let at = std::cell::Cell::new(point_at + point_len);
    let take = |at: &std::cell::Cell<usize>| -> Result<([u8; 12], Vec<u8>)> {
        let p = at.get();
        if h.len() < p + 13 {
            bail!("заголовок оборван");
        }
        let mut n = [0u8; 12];
        n.copy_from_slice(&h[p..p + 12]);
        let len = h[p + 12] as usize;
        if h.len() < p + 13 + len {
            bail!("заголовок оборван на обёртке DEK");
        }
        let w = h[p + 13..p + 13 + len].to_vec();
        at.set(p + 13 + len);
        Ok((n, w))
    };
    let (n_nonce, n_wrapped) = take(&at)?;
    let (c_nonce, c_wrapped) = take(&at)?;

    let recovery = if version >= 3 {
        let p = at.get();
        if h.len() > p && h[p] == 1 {
            let sp = p + 1;
            if h.len() < sp + 1 {
                bail!("заголовок оборван на соли");
            }
            let slen = h[sp] as usize;
            let salt_start = sp + 1;
            if h.len() < salt_start + slen {
                bail!("заголовок оборван на соли");
            }
            let salt = h[salt_start..salt_start + slen].to_vec();
            at.set(salt_start + slen);
            let (rn, rnw) = take(&at)?;
            let (rc, rcw) = take(&at)?;
            Some(Recovery {
                salt,
                n_nonce: rn,
                n_wrapped: rnw,
                c_nonce: rc,
                c_wrapped: rcw,
            })
        } else {
            None
        }
    } else {
        None
    };

    Ok(Header {
        chunks: h[5] as usize,
        curve,
        eph_point: h[point_at..point_at + point_len].to_vec(),
        n_nonce,
        n_wrapped,
        c_nonce,
        c_wrapped,
        recovery,
    })
}

/// Журнал отката для токена — тот же смысл, что у [`rollback_path`],
/// но своё место: у человека в портах может быть и ключ, и токен, и
/// один журнал на двоих откатывал бы чужое состояние.
///
/// Здесь он ВАЖНЕЕ, чем на PIV. Запись на Рутокен идёт со скоростью
/// 3 КБ/с: полное зеркало пишется
/// пятнадцать секунд, и всё это время токен можно выдернуть.
fn rt_rollback_path() -> std::path::PathBuf {
    crate::daemon::dir().join("vault-rollback-rt.bin")
}

fn rt_rollback_copy_path() -> std::path::PathBuf {
    crate::daemon::dir().join("vault-rollback-rt-copy.bin")
}

pub fn rt_rollback_pending() -> bool {
    rt_rollback_path().exists()
}

/// Снимок прежнего состояния токена перед записью: заголовок и чанки как
/// есть. Пусто (токен не подготовлен) — откатывать нечего.
pub fn rt_save_rollback(header: Option<&[u8]>, chunks: &[Vec<u8>]) -> Result<()> {
    let Some(header) = header else {
        let _ = std::fs::remove_file(rt_rollback_path());
        return Ok(());
    };
    let mut out = Vec::new();
    frame(&mut out, header);
    for ch in chunks {
        frame(&mut out, ch);
    }
    use crate::plat::fs::OpenOptionsExt as _;
    let path = rt_rollback_path();
    // Каталог может ещё не существовать: токеном можно работать и без
    // демона, из терминала, на свежей машине.
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("каталог для журнала отката: {}", dir.display()))?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("журнал отката токена: {}", path.display()))?;
    f.write_all(&out).context(t2("запись журнала отката токена", "writing the token rollback log"))?;
    f.sync_all().context(t2("сброс журнала отката токена на диск", "flushing the token rollback log to disk"))?;

    let copy = crate::recovery::backup_path();
    if copy.exists() {
        use crate::plat::fs::PermissionsExt as _;
        std::fs::copy(&copy, rt_rollback_copy_path()).context(t2("снимок копии Vault", "a snapshot of the vault copy"))?;
        let _ = std::fs::set_permissions(
            rt_rollback_copy_path(),
            std::fs::Permissions::from_mode(0o600),
        );
    } else {
        let _ = std::fs::remove_file(rt_rollback_copy_path());
    }
    Ok(())
}

/// Что лежит в журнале: (заголовок, чанки). Восстанавливает вызывающий —
/// писать на токен умеет только он.
pub fn rt_rollback_frames() -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let raw = std::fs::read(rt_rollback_path()).context(t2("журнал отката токена не читается", "the token rollback log cannot be read"))?;
    let objs = unframe(&raw).context(t2("журнал отката токена повреждён", "the token rollback log is damaged"))?;
    let Some((header, chunks)) = objs.split_first() else {
        bail!("{}", t2("журнал отката токена пуст", "the token rollback log is empty"));
    };
    if rt_rollback_copy_path().exists() {
        std::fs::copy(rt_rollback_copy_path(), crate::recovery::backup_path())
            .context(t2("восстановление копии Vault вне токена", "restoring the off-token copy of the vault"))?;
    }
    Ok((header.clone(), chunks.to_vec()))
}

/// Журнал больше не нужен: Vault на токене открылся.
pub fn rt_rollback_done() {
    let _ = std::fs::remove_file(rt_rollback_path());
    let _ = std::fs::remove_file(rt_rollback_copy_path());
}

/// Заголовок Vault на PKCS#11-токене (Рутокен, KazToken).
///
/// Смысл ровно тот же, что у [`Header`], механизм другой. У PIV обёртка
/// строится на ECDH: карта считает общий секрет, из него выводятся два
/// KEK, и DEK лежат под AES-GCM — поэтому в заголовке YubiKey есть точка
/// эфемерного ключа и по nonce на каждый DEK. У Рутокена ECDH идёт по
/// ГОСТ-кривым, P-256 там нет, поэтому DEK шифруются прямо RSA-OAEP на
/// неизвлекаемом ключе токена. Нонсов и точки не нужно вовсе: OAEP сам
/// вероятностный.
///
/// Отсюда и отдельный формат, а не «версия 4» общего: сложить два разных
/// механизма в один разбор значит завести поля, которые в половине
/// случаев обязаны быть пустыми, — и первый же невнимательный читатель
/// решит, что их можно заполнить.
///
/// Получатель-фраза копируется как есть: она разворачивает ТЕ ЖЕ DEK
/// своим ключом из резервного кода и от железки не зависит.
pub struct RtHeader {
    pub chunks: usize,
    /// Чем закрыты DEK на этом токене.
    pub wrap: RtWrap,
    pub recovery: Option<Recovery>,
}

/// Две обёртки, два формата — и оба обязаны читаться.
#[derive(Clone)]
pub enum RtWrap {
    /// `XFR1`: DEK зашифрованы ПРЯМО RSA-OAEP на ключе токена. Так были
    /// заведены первые токены. Новых таких не делаем — RSA у Рутокена
    /// упирается в 2048 бит, а это 112, — но читать обязаны: у человека
    /// на руках может лежать токен той сборки.
    Rsa { n: Vec<u8>, c: Vec<u8> },
    /// `XFR2`: согласование ГОСТ Р 34.10-2012 (512) на борту токена
    /// (VKO), дальше ровно тот же путь, что на YubiKey, — HKDF и
    /// AES-256-GCM. 256 бит.
    Gost {
        /// Открытая часть эфемерной пары; приватная уничтожена сразу.
        eph_pub: Vec<u8>,
        /// UKM согласования — без него секрет не воспроизвести.
        ukm: [u8; 8],
        n_nonce: [u8; 12],
        n: Vec<u8>,
        c_nonce: [u8; 12],
        c: Vec<u8>,
    },
}

impl RtWrap {
    /// Как называть человеку и сколько это бит.
    pub fn name(&self) -> &'static str {
        match self {
            RtWrap::Rsa { .. } => "RSA-2048 · OAEP",
            RtWrap::Gost { .. } => "ГОСТ Р 34.10-2012 (512)",
        }
    }
    pub fn bits(&self) -> u16 {
        match self {
            RtWrap::Rsa { .. } => 112,
            RtWrap::Gost { .. } => 256,
        }
    }
    /// На потолке ли эта железка.
    pub fn at_ceiling(&self) -> bool {
        matches!(self, RtWrap::Gost { .. })
    }
}

const MAGIC_RT: &[u8; 4] = b"XFR1";
/// Заголовок с ГОСТ-согласованием. Отдельный маркер, а не версия
/// внутри прежнего: механизмы разные настолько, что общих полей у них
/// почти нет, и «версия 2» первого формата означала бы, что половина
/// его полей обязана пустовать.
const MAGIC_RT2: &[u8; 4] = b"XFR2";

/// `XFR1` (RSA): версия(1) | чанков(1) | len(2)+обёртка обычного |
/// len(2)+обёртка критичного | блок фразы.
///
/// `XFR2` (ГОСТ): версия(1) | чанков(1) | len(2)+открытая часть
/// эфемерной пары | UKM(8) | nonce(12)+len(2)+обычный |
/// nonce(12)+len(2)+критичный | блок фразы.
///
/// Длина обёртки — ДВА байта: у RSA-2048 шифротекст ровно 256 байт и в
/// один байт не влезает. Обёртки фразы остаются однобайтовыми — они
/// AES-GCM, те же 48 байт.
pub fn encode_rt_header(chunks: u8, h: &RtHeader) -> Vec<u8> {
    let mut out = Vec::with_capacity(700);
    fn put2(out: &mut Vec<u8>, b: &[u8]) {
        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
        out.extend_from_slice(b);
    }
    match &h.wrap {
        RtWrap::Rsa { n, c } => {
            out.extend_from_slice(MAGIC_RT);
            out.push(1);
            out.push(chunks);
            put2(&mut out, n);
            put2(&mut out, c);
        }
        RtWrap::Gost { eph_pub, ukm, n_nonce, n, c_nonce, c } => {
            out.extend_from_slice(MAGIC_RT2);
            out.push(1);
            out.push(chunks);
            put2(&mut out, eph_pub);
            out.extend_from_slice(ukm);
            out.extend_from_slice(n_nonce);
            put2(&mut out, n);
            out.extend_from_slice(c_nonce);
            put2(&mut out, c);
        }
    }
    match &h.recovery {
        Some(rec) => {
            out.push(1);
            out.push(rec.salt.len() as u8);
            out.extend_from_slice(&rec.salt);
            for (nonce, wrapped) in [(&rec.n_nonce, &rec.n_wrapped), (&rec.c_nonce, &rec.c_wrapped)] {
                out.extend_from_slice(nonce);
                out.push(wrapped.len() as u8);
                out.extend_from_slice(wrapped);
            }
        }
        None => out.push(0),
    }
    out
}

/// Обратное к [`encode_rt_header`]. Чужой заголовок не «чинится» и не
/// угадывается: на токене мог оказаться объект другой программы.
pub fn decode_rt_header(b: &[u8]) -> Result<RtHeader> {
    if b.len() < 7 {
        bail!("чужой или битый заголовок Vault на токене");
    }
    let gost = if &b[..4] == MAGIC_RT {
        false
    } else if &b[..4] == MAGIC_RT2 {
        true
    } else {
        bail!("чужой или битый заголовок Vault на токене");
    };
    if b[4] != 1 {
        bail!("{}", crate::f2!("версия заголовка токена {} нам незнакома — токен подготовлен другой сборкой", "token header version {} is unknown to us — the token was prepared by another build", b[4]));
    }
    let at = std::cell::Cell::new(6usize);
    let take2 = |at: &std::cell::Cell<usize>| -> Result<Vec<u8>> {
        let p = at.get();
        if b.len() < p + 2 {
            bail!("заголовок токена оборван");
        }
        let len = u16::from_le_bytes([b[p], b[p + 1]]) as usize;
        if b.len() < p + 2 + len {
            bail!("заголовок токена оборван на обёртке DEK");
        }
        at.set(p + 2 + len);
        Ok(b[p + 2..p + 2 + len].to_vec())
    };
    let fixed = |at: &std::cell::Cell<usize>, n: usize| -> Result<Vec<u8>> {
        let p = at.get();
        if b.len() < p + n {
            bail!("заголовок токена оборван");
        }
        at.set(p + n);
        Ok(b[p..p + n].to_vec())
    };

    let wrap = if gost {
        let eph_pub = take2(&at)?;
        let ukm: [u8; 8] = fixed(&at, 8)?.try_into().expect("ровно 8");
        let n_nonce: [u8; 12] = fixed(&at, 12)?.try_into().expect("ровно 12");
        let n = take2(&at)?;
        let c_nonce: [u8; 12] = fixed(&at, 12)?.try_into().expect("ровно 12");
        let c = take2(&at)?;
        RtWrap::Gost { eph_pub, ukm, n_nonce, n, c_nonce, c }
    } else {
        let n = take2(&at)?;
        let c = take2(&at)?;
        RtWrap::Rsa { n, c }
    };

    let p = at.get();
    let recovery = if b.len() > p && b[p] == 1 {
        let sp = p + 1;
        if b.len() < sp + 1 {
            bail!("заголовок токена оборван на соли");
        }
        let slen = b[sp] as usize;
        if b.len() < sp + 1 + slen {
            bail!("заголовок токена оборван на соли");
        }
        let salt = b[sp + 1..sp + 1 + slen].to_vec();
        at.set(sp + 1 + slen);
        let take1 = |at: &std::cell::Cell<usize>| -> Result<([u8; 12], Vec<u8>)> {
            let p = at.get();
            if b.len() < p + 13 {
                bail!("заголовок токена оборван на обёртке фразы");
            }
            let mut n = [0u8; 12];
            n.copy_from_slice(&b[p..p + 12]);
            let len = b[p + 12] as usize;
            if b.len() < p + 13 + len {
                bail!("заголовок токена оборван на обёртке фразы");
            }
            at.set(p + 13 + len);
            Ok((n, b[p + 13..p + 13 + len].to_vec()))
        };
        let (rn, rnw) = take1(&at)?;
        let (rc, rcw) = take1(&at)?;
        Some(Recovery { salt, n_nonce: rn, n_wrapped: rnw, c_nonce: rc, c_wrapped: rcw })
    } else {
        None
    };

    Ok(RtHeader { chunks: b[5] as usize, wrap, recovery })
}

/// Шифротекст Vault для этого заголовка. Зеркало (chunks > 0) читается
/// с самого ключа; у ключа-«только обёртки» (chunks == 0) на борту нечего
/// читать — берём копию Vault вне ключа. DEK у них общие, поэтому копия
/// открывается обёрткой любого из ключей.
pub fn read_payload(yk: &mut YubiKey, h: &Header) -> Result<Vec<u8>> {
    if h.chunks > 0 {
        return read_blob(yk, h.chunks);
    }
    std::fs::read(crate::recovery::backup_path())
        .context(t2("у ключа только обёртка, а копии Vault вне ключа нет", "the key has only the wrap, and there is no copy of the vault outside it"))
}

/// Собрать шифротекст Vault из чанков.
pub fn read_blob(yk: &mut YubiKey, n: usize) -> Result<Vec<u8>> {
    let mut blob = Vec::new();
    for i in 0..n {
        let part = yk
            .fetch_object(OBJ_CHUNK0 + i as u32)
            .with_context(|| format!("чанк {i} отсутствует"))?;
        blob.extend_from_slice(&part);
    }
    Ok(blob)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(recovery: bool) -> Header {
        sample_on(crate::wrap::Curve::P256, recovery)
    }

    fn sample_on(curve: crate::wrap::Curve, recovery: bool) -> Header {
        Header {
            chunks: 0,
            curve,
            eph_point: vec![7u8; curve.point_len()],
            n_nonce: [1u8; 12],
            n_wrapped: vec![2u8; 48],
            c_nonce: [3u8; 12],
            c_wrapped: vec![4u8; 48],
            recovery: if recovery {
                Some(Recovery {
                    salt: vec![9u8; 16],
                    n_nonce: [5u8; 12],
                    n_wrapped: vec![6u8; 48],
                    c_nonce: [7u8; 12],
                    c_wrapped: vec![8u8; 48],
                })
            } else {
                None
            },
        }
    }

    fn eq(a: &Header, b: &Header) {
        // chunks — транспортный параметр encode_header, проверяется отдельно.
        assert_eq!(a.eph_point, b.eph_point);
        assert_eq!(a.n_nonce, b.n_nonce);
        assert_eq!(a.n_wrapped, b.n_wrapped);
        assert_eq!(a.c_nonce, b.c_nonce);
        assert_eq!(a.c_wrapped, b.c_wrapped);
        assert_eq!(a.recovery.is_some(), b.recovery.is_some());
        if let (Some(x), Some(y)) = (&a.recovery, &b.recovery) {
            assert_eq!(x.salt, y.salt);
            assert_eq!(x.n_wrapped, y.n_wrapped);
            assert_eq!(x.c_wrapped, y.c_wrapped);
        }
    }

    fn rt_sample(recovery: bool) -> RtHeader {
        rt_wrap_sample(
            // 256 байт — настоящая длина шифротекста RSA-2048: именно
            // она и не влезала в однобайтовое поле длины у PIV.
            RtWrap::Rsa { n: vec![0x11u8; 256], c: vec![0x22u8; 256] },
            recovery,
        )
    }

    fn rt_sample_gost(recovery: bool) -> RtHeader {
        rt_wrap_sample(
            RtWrap::Gost {
                // 128 байт — открытая часть ГОСТ-пары на 512 бит.
                eph_pub: vec![0x33u8; 128],
                ukm: [7u8; 8],
                n_nonce: [1u8; 12],
                n: vec![0x44u8; 48],
                c_nonce: [2u8; 12],
                c: vec![0x55u8; 48],
            },
            recovery,
        )
    }

    fn rt_wrap_sample(wrap: RtWrap, recovery: bool) -> RtHeader {
        RtHeader {
            chunks: 0,
            wrap,
            recovery: if recovery {
                Some(Recovery {
                    salt: vec![9u8; 16],
                    n_nonce: [5u8; 12],
                    n_wrapped: vec![6u8; 48],
                    c_nonce: [7u8; 12],
                    c_wrapped: vec![8u8; 48],
                })
            } else {
                None
            },
        }
    }

    /// P-384 обязана пережить круг и НЕ должна ломать чтение v2/v3.
    #[test]
    fn header_v4_p384_roundtrip() {
        use crate::wrap::Curve;
        for rec in [false, true] {
            let h = sample_on(Curve::P384, rec);
            let raw = encode_header(2, &h);
            assert_eq!(raw[4], 4, "P-384 обязана писаться версией 4");
            let back = decode_header(&raw).expect("разбор v4");
            assert_eq!(back.curve, Curve::P384);
            assert_eq!(back.chunks, 2);
            assert_eq!(back.eph_point, h.eph_point);
            assert_eq!(back.eph_point.len(), 97);
            assert_eq!(back.recovery.is_some(), rec);
        }
    }

    /// Ключ на P-256 обязан писаться СТАРОЙ версией: иначе он перестанет
    /// открываться прежней сборкой, а у человека это «Vault пропал».
    #[test]
    fn header_p256_stays_v2_v3() {
        for (rec, want) in [(false, 2u8), (true, 3)] {
            let raw = encode_header(1, &sample(rec));
            assert_eq!(raw[4], want);
            let back = decode_header(&raw).expect("разбор");
            assert_eq!(back.curve, crate::wrap::Curve::P256);
            assert_eq!(back.eph_point.len(), 65);
        }
    }

    /// Кривую нельзя подменить длиной точки: заголовок, где одно не
    /// сходится с другим, обязан отвергаться, а не «почти читаться».
    #[test]
    fn header_v4_rejects_mismatched_point() {
        let mut raw = encode_header(1, &sample_on(crate::wrap::Curve::P384, false));
        raw[6] = 1; // сказали «P-256» при точке в 97 байт
        assert!(decode_header(&raw).is_err());
    }

    #[test]
    fn rt_header_roundtrip() {
        for rec in [false, true] {
            let h = rt_sample(rec);
            let raw = encode_rt_header(3, &h);
            assert_eq!(&raw[..4], b"XFR1");
            let back = decode_rt_header(&raw).expect("разбор");
            assert_eq!(back.chunks, 3);
            let (RtWrap::Rsa { n, c }, RtWrap::Rsa { n: n0, c: c0 }) = (&back.wrap, &h.wrap) else {
                panic!("обёртка перепутана");
            };
            assert_eq!(n, n0);
            assert_eq!(c, c0);
            assert_eq!(back.recovery.is_some(), rec);
            if let (Some(x), Some(y)) = (&back.recovery, &h.recovery) {
                assert_eq!(x.salt, y.salt);
                assert_eq!(x.n_nonce, y.n_nonce);
                assert_eq!(x.n_wrapped, y.n_wrapped);
                assert_eq!(x.c_nonce, y.c_nonce);
                assert_eq!(x.c_wrapped, y.c_wrapped);
            }
        }
    }

    /// ГОСТ-заголовок обязан пережить круг ЦЕЛИКОМ: без UKM и открытой
    /// части эфемерной пары общий секрет не воспроизвести ничем, а
    /// значит Vault не открыть.
    #[test]
    fn rt_header_gost_roundtrip() {
        for rec in [false, true] {
            let h = rt_sample_gost(rec);
            let raw = encode_rt_header(2, &h);
            assert_eq!(&raw[..4], b"XFR2");
            let back = decode_rt_header(&raw).expect("разбор");
            assert_eq!(back.chunks, 2);
            let (
                RtWrap::Gost { eph_pub, ukm, n_nonce, n, c_nonce, c },
                RtWrap::Gost { eph_pub: e0, ukm: u0, n_nonce: nn0, n: n0, c_nonce: cn0, c: c0 },
            ) = (&back.wrap, &h.wrap)
            else {
                panic!("обёртка перепутана");
            };
            assert_eq!(eph_pub, e0);
            assert_eq!(ukm, u0);
            assert_eq!(n_nonce, nn0);
            assert_eq!(n, n0);
            assert_eq!(c_nonce, cn0);
            assert_eq!(c, c0);
            assert_eq!(back.recovery.is_some(), rec);
        }
    }

    /// Два формата токена не должны читаться друг за друга: разобрать
    /// ГОСТ-заголовок как RSA значит принять открытую часть эфемерной
    /// пары за обёртку ключа — и молча не открыть Vault.
    #[test]
    fn rt_formats_do_not_mix() {
        let rsa = encode_rt_header(1, &rt_sample(true));
        let gost = encode_rt_header(1, &rt_sample_gost(true));
        assert!(matches!(decode_rt_header(&rsa).unwrap().wrap, RtWrap::Rsa { .. }));
        assert!(matches!(decode_rt_header(&gost).unwrap().wrap, RtWrap::Gost { .. }));
    }

    /// Заголовки двух устройств НЕ должны читаться друг за друга: разбор
    /// чужого формата «почти получается» ровно до момента, когда из него
    /// достанут не тот ключ.
    #[test]
    fn rt_header_rejects_piv_header_and_back() {
        let piv = encode_header(1, &sample(true));
        assert!(decode_rt_header(&piv).is_err());
        let rt = encode_rt_header(1, &rt_sample(true));
        assert!(decode_header(&rt).is_err());
    }

    #[test]
    fn rt_header_truncated_rejected() {
        let full = encode_rt_header(2, &rt_sample(true));
        for cut in [4, 6, 10, 200, 300, full.len() - 1] {
            assert!(
                decode_rt_header(&full[..cut]).is_err(),
                "обрезанный до {cut} байт заголовок разобрался — так нельзя"
            );
        }
    }

    #[test]
    fn header_v2_roundtrip() {
        let h = sample(false);
        let bytes = encode_header(3, &h);
        assert_eq!(bytes[4], 2, "без фразы — версия 2");
        let back = decode_header(&bytes).unwrap();
        assert_eq!(back.chunks, 3);
        assert!(back.recovery.is_none());
        eq(&h, &back);
    }

    #[test]
    fn header_v3_roundtrip() {
        let h = sample(true);
        let bytes = encode_header(7, &h);
        assert_eq!(bytes[4], 3, "с фразой — версия 3");
        let back = decode_header(&bytes).unwrap();
        assert_eq!(back.chunks, 7);
        eq(&h, &back);
    }

    #[test]
    fn v2_reads_after_v3_exists() {
        // v2-заголовок (без фразы) обязан читаться и сейчас.
        let bytes = encode_header(1, &sample(false));
        let back = decode_header(&bytes).unwrap();
        assert!(back.recovery.is_none());
    }

    #[test]
    fn foreign_header_rejected() {
        assert!(decode_header(b"NOPE and some tail bytes here....").is_err());
        assert!(decode_header(&[]).is_err());
    }

    #[test]
    fn vault_seal_open_roundtrip() {
        let v = Vault {
            schema: 2,
            records: vec![Record {
                mtime: 0,
                name: "a.example".into(),
                category: "web".into(),
                addr: String::new(),
                tag: None,
                tier: "norm".into(),
                auth: vec!["pass".into()],
                secret: "s3cr3t".into(),
                sealed: None,
                username: "u".into(),
                desc: String::new(),
            note: String::new(),
                changed: 42,
                verified: 0,
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            totp: String::new(),
            passkey: String::new(),
            blob: None,
            creds: Vec::new(), primary: String::new(),
            }],
            graves: Vec::new(),
            presence_totp: None,
        };
        let dek = [7u8; 32];
        let blob = v.seal(&dek, &[3u8; 12]).unwrap();
        let back = Vault::open(&dek, &blob).unwrap();
        assert_eq!(back.records[0].secret, "s3cr3t");
        assert_eq!(back.records[0].changed, 42);

        let mut wrong = dek;
        wrong[0] ^= 1;
        assert!(Vault::open(&wrong, &blob).is_err(), "чужой ключ не открывает");
    }

    fn rec(name: &str, secret: &str, changed: u64) -> Record {
        Record {
            mtime: 0,
            name: name.into(),
            category: "web".into(),
            addr: String::new(),
            tag: None,
            tier: "norm".into(),
            auth: vec!["pass".into()],
            secret: secret.into(),
            sealed: None,
            username: "u".into(),
            desc: String::new(),
            note: String::new(),
            changed,
            verified: 0,
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            totp: String::new(),
            passkey: String::new(),
            blob: None,
            creds: Vec::new(), primary: String::new(),
        }
    }

    fn vlt(records: Vec<Record>) -> Vault {
        Vault { schema: 2, records, graves: Vec::new(), presence_totp: None }
    }

    /// Лифт v1→v2 не теряет ничего: все плоские поля попадают в creds[0],
    /// primary указывает на него, kind выводится из auth, id — 128 бит.
    #[test]
    fn lift_flat_lossless() {
        let mut r = Record {
            mtime: 0,
            name: "gate.example".into(),
            category: "net".into(),
            tag: Some("work".into()),
            tier: "crit".into(),
            auth: vec!["pass".into(), "ssh".into()],
            secret: String::new(),
            sealed: Some(Sealed { nonce: "n".into(), ct: "c".into() }),
            username: "root".into(),
            addr: "10.0.0.1".into(),
            desc: "шлюз".into(),
            note: "env".into(),
            changed: 42,
            verified: 0,
            totp: "SEED".into(),
            passkey: "PK".into(),
            blob: Some(Sealed { nonce: "bn".into(), ct: "bc".into() }),
            prev_secret: None, prev_sealed: None, prev_changed: 0,
            creds: Vec::new(), primary: String::new(),
        };
        r.lift_flat();
        assert_eq!(r.creds.len(), 1);
        let a = &r.creds[0];
        assert_eq!(r.primary, a.id);
        assert_eq!(a.id.len(), 32); // 16 байт в hex = 128 бит
        assert_eq!(a.kind, "ssh"); // из auth
        assert_eq!(a.auth, vec!["pass".to_string(), "ssh".to_string()]);
        assert_eq!(a.username, "root");
        assert_eq!(a.tier, "crit");
        assert_eq!(a.totp, "SEED");
        assert_eq!(a.passkey, "PK");
        assert_eq!(a.changed, 42);
        assert!(a.sealed.is_some());
        assert!(a.blob.is_some());
        // Идемпотентность: повторный лифт ничего не добавляет.
        r.lift_flat();
        assert_eq!(r.creds.len(), 1);
        // Карточка-поля не тронуты (компат-окно): плоское КОПИРУЕТСЯ.
        assert_eq!(r.name, "gate.example");
        assert_eq!(r.addr, "10.0.0.1");
        assert_eq!(r.username, "root");
    }

    /// Старый (плоский) вольт без creds сериализуется побайтно как раньше:
    /// пустые creds/primary не попадают в JSON.
    #[test]
    fn empty_creds_not_serialized() {
        let r = rec("a.example", "s3cr3t", 1);
        let j = serde_json::to_string(&r).unwrap();
        assert!(!j.contains("creds"), "пустой creds не должен сериализоваться: {j}");
        assert!(!j.contains("primary"), "пустой primary не должен сериализоваться");
    }

    /// Миграция v1→v2: критичное пересеаливается под AAD = id доступа
    /// (старый AAD-имя больше не открывает), обычное переносится, schema→3,
    /// и повтор после «сброса» безопасен (идемпотентность, стабильный id).
    #[test]
    fn orphan_flat_login_is_lifted_once() {
        let mut r = Record::default();
        r.name = "Cloudflare".into();
        r.tier = "norm".into();
        r.username = "me@example.com".into();
        r.secret = "pw".into();
        r.auth = vec!["pass".into(), "token".into()];
        let mut t = Access::default();
        t.id = "t1".into();
        t.kind = "token".into();
        t.secret = "tok".into();
        r.creds.push(t);
        r.primary = "t1".into();
        assert!(r.lift_orphan_flat());
        assert_eq!(r.creds.len(), 2);
        assert_eq!(r.primary, r.creds[0].id);
        assert_eq!((r.creds[0].kind.as_str(), r.creds[0].username.as_str(), r.creds[0].secret.as_str()), ("web", "me@example.com", "pw"));
        assert!(!r.creds[0].auth.contains(&"token".to_string()));
        // Второй раз — уже не сирота.
        assert!(!r.lift_orphan_flat());
        // Обычный подъём оставляет копию в плоских полях — это не сирота.
        let mut f = Record::default();
        f.name = "x".into();
        f.tier = "norm".into();
        f.username = "u".into();
        f.secret = "p".into();
        f.lift_flat();
        assert!(!f.lift_orphan_flat());
    }

    #[test]
    fn migrate_reseal_to_id() {
        let dek_c = [9u8; 32];
        let crit_name = "prod-db".to_string();
        // v1: критичный секрет и файл запечатаны под AAD = ИМЯ записи.
        let mut crit = rec(&crit_name, "", 10);
        crit.tier = "crit".into();
        crit.auth = vec!["pass".into()];
        crit.sealed = Some(Sealed::seal(&dek_c, "topsecret", &crit_name).unwrap());
        crit.blob = Some(Sealed::seal(&dek_c, "P12BYTES", &format!("{crit_name}/blob")).unwrap());
        let norm = rec("mail.example", "pw123", 5);
        let mut v = vlt(vec![norm, crit]);
        v.schema = 1;

        v.migrate_to_v2(&dek_c).unwrap();
        assert_eq!(v.schema, 3);

        // Обычная: секрет в creds[0].
        assert_eq!(v.records[0].creds[0].secret, "pw123");

        // Критичная: creds[0].sealed открывается под AAD = id, НЕ под именем.
        let a = &v.records[1].creds[0];
        assert!(
            a.sealed.as_ref().unwrap().open(&dek_c, &crit_name).is_err(),
            "старый AAD (имя) больше не должен открывать критичное"
        );
        assert_eq!(&*a.sealed.as_ref().unwrap().open(&dek_c, &a.id).unwrap(), "topsecret");
        // Файл: AAD = id + "/blob".
        assert_eq!(
            &*a.blob.as_ref().unwrap().open(&dek_c, &format!("{}/blob", a.id)).unwrap(),
            "P12BYTES"
        );

        // Повтор после сбоя (schema не успела записаться): не портит уже
        // пересеаленное, id доступа стабилен.
        let id = a.id.clone();
        v.schema = 1;
        v.migrate_to_v2(&dek_c).unwrap();
        assert_eq!(v.schema, 3);
        let a2 = &v.records[1].creds[0];
        assert_eq!(a2.id, id, "id доступа стабилен между прогонами");
        assert_eq!(&*a2.sealed.as_ref().unwrap().open(&dek_c, &a2.id).unwrap(), "topsecret");
    }

    #[test]
    fn merge_newer_wins() {
        // Старшая ревизия побеждает в обе стороны.
        let m = Vault::merge(
            &vlt(vec![rec("a", "old", 10), rec("b", "ours-new", 30)]),
            &vlt(vec![rec("a", "new", 20), rec("b", "theirs-old", 5)]),
        );
        assert!(m.conflicts.is_empty());
        let get = |n: &str| m.vault.records.iter().find(|r| r.name == n).unwrap();
        assert_eq!(get("a").secret, "new");
        assert_eq!(get("b").secret, "ours-new");
    }

    #[test]
    fn merge_takes_missing_records() {
        // Запись только в одном Vault — просто приезжает.
        let m = Vault::merge(
            &vlt(vec![rec("a", "x", 1)]),
            &vlt(vec![rec("a", "x", 1), rec("c", "new", 2)]),
        );
        assert_eq!(m.vault.records.len(), 2);
        assert_eq!(m.took_theirs, 1);
        assert!(m.conflicts.is_empty());
    }

    #[test]
    fn merge_equal_identical_is_not_conflict() {
        // Одинаковая ревизия и содержимое — зеркало, не конфликт.
        let m = Vault::merge(
            &vlt(vec![rec("a", "same", 7)]),
            &vlt(vec![rec("a", "same", 7)]),
        );
        assert!(m.conflicts.is_empty());
        assert_eq!(m.vault.records.len(), 1);
    }

    #[test]
    fn merge_equal_divergent_is_conflict_ours_kept() {
        // Одна секунда, разные значения — настоящий конфликт: в Vault
        // остаётся НАШ вариант, чужой уходит человеку.
        let m = Vault::merge(
            &vlt(vec![rec("a", "ours", 7)]),
            &vlt(vec![rec("a", "theirs", 7)]),
        );
        assert_eq!(m.conflicts.len(), 1);
        assert_eq!(m.conflicts[0].theirs.secret, "theirs");
        assert_eq!(m.vault.records[0].secret, "ours");
    }

    #[test]
    fn merge_sealed_presence_matches_no_false_conflict() {
        // Критичные: одинаковое значение перешифровывается с разным nonce —
        // байты sealed разные, но это НЕ конфликт (сравниваем наличие).
        let dek = [5u8; 32];
        let mut a = rec("crit", "", 7);
        a.tier = "crit".into();
        a.sealed = Some(Sealed::seal(&dek, "v", "crit").unwrap());
        let mut b = a.clone();
        b.sealed = Some(Sealed::seal(&dek, "v", "crit").unwrap()); // другой nonce
        assert_ne!(a.sealed.as_ref().unwrap().ct, b.sealed.as_ref().unwrap().ct);
        let m = Vault::merge(&vlt(vec![a]), &vlt(vec![b]));
        assert!(m.conflicts.is_empty());
    }

    /// Полный Access для тестов (нельзя ..Default — тип реализует Drop).
    fn access(id: &str, user: &str) -> Access {
        Access {
            id: id.into(),
            kind: "web".into(),
            auth: vec!["pass".into()],
            username: user.into(),
            addr: String::new(),
            tier: "norm".into(),
            secret: "s".into(),
            sealed: None,
            totp: String::new(),
            passkey: String::new(),
            blob: None,
            changed: 0,
            prev_secret: None,
            prev_sealed: None,
            prev_changed: 0,
            label: String::new(),
            jump: String::new(),
            change_by: 0, rotate_days: 0, used_in: Vec::new(),
            pw_backend: String::new(),
            sshkey: String::new(),
            sshkey_sealed: None,
            sshkey_fp: String::new(),
        }
    }

    #[test]
    fn merge_creds_divergent_is_conflict() {
        // Плоские поля равны и changed равен — но доступ разошёлся (u1 vs u2).
        // same_enough теперь смотрит creds → это КОНФЛИКТ, не тихая потеря.
        let mut a = rec("x", "s", 7);
        a.creds = vec![access("aa", "u1")];
        a.primary = "aa".into();
        let mut b = rec("x", "s", 7);
        b.creds = vec![access("aa", "u2")];
        b.primary = "aa".into();
        let m = Vault::merge(&vlt(vec![a]), &vlt(vec![b]));
        assert_eq!(m.conflicts.len(), 1, "разные creds при равном changed — конфликт");
    }

    #[test]
    fn merge_creds_identical_no_conflict() {
        let mut a = rec("x", "s", 7);
        a.creds = vec![access("aa", "u1")];
        a.primary = "aa".into();
        let b = a.clone();
        let m = Vault::merge(&vlt(vec![a]), &vlt(vec![b]));
        assert!(m.conflicts.is_empty(), "одинаковые creds — не конфликт");
    }

    #[test]
    fn merge_own_older_version_is_not_conflict() {
        let mut old = rec("mail", "", 100);
        let mut a0 = access("aa", "u");
        a0.secret.clear();
        old.creds = vec![a0];
        let mut new = old.clone();
        new.creds[0].secret = "pw".into();
        new.mtime = 160;
        for (ours, theirs) in [(&new, &old), (&old, &new)] {
            let m = Vault::merge(&vlt(vec![ours.clone()]), &vlt(vec![theirs.clone()]));
            assert!(m.conflicts.is_empty(), "своя прежняя версия — не конфликт");
            assert_eq!(m.vault.records[0].creds[0].secret, "pw", "побеждает версия с паролем");
        }
    }

    #[test]
    fn merge_access_password_date_counts_as_revision() {
        // Без mtime (старый формат): пароль доступа, сменённый позже, тоже
        // делает запись новее.
        let mut old = rec("x", "s", 100);
        old.creds = vec![access("aa", "u")];
        let mut new = old.clone();
        new.creds[0].secret = "new".into();
        new.creds[0].changed = 150;
        let m = Vault::merge(&vlt(vec![old]), &vlt(vec![new]));
        assert!(m.conflicts.is_empty());
        assert_eq!(m.vault.records[0].creds[0].secret, "new");
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn grave_propagates_deletion() {
        // Машина A удалила запись; у B она ещё есть (старая). Слияние
        // НЕ воскрешает: надгробие моложе записи.
        let mut a = vlt(vec![rec("keep", "x", 1)]);
        let mut b = vlt(vec![rec("keep", "x", 1), rec("gone", "y", 10)]);
        a.graves.push(Grave { name: "gone".into(), ts: now() });
        let m = Vault::merge(&a, &b);
        assert!(!m.vault.records.iter().any(|r| r.name == "gone"), "удаление доехало");
        assert_eq!(m.vault.graves.len(), 1, "надгробие едет дальше — до остальных копий");

        // И в обратную сторону: у A запись, у B надгробие.
        b.records.retain(|r| r.name != "gone");
        b.graves.push(Grave { name: "gone".into(), ts: now() });
        a.graves.clear();
        a.records.push(rec("gone", "y", 10));
        let m2 = Vault::merge(&a, &b);
        assert!(!m2.vault.records.iter().any(|r| r.name == "gone"));
    }

    #[test]
    fn recreated_record_beats_grave() {
        // Удалили, потом создали заново (changed моложе надгробия) —
        // запись живёт, надгробие уходит.
        let mut a = vlt(vec![rec("phoenix", "new", now() + 10)]);
        a.unbury("phoenix"); // локально уже снято
        let mut b = vlt(vec![]);
        b.graves.push(Grave { name: "phoenix".into(), ts: now() });
        let m = Vault::merge(&a, &b);
        assert!(m.vault.records.iter().any(|r| r.name == "phoenix"), "новая запись пережила надгробие");
        assert!(m.vault.graves.is_empty(), "надгробие похоронено само");
    }

    #[test]
    fn rename_does_not_come_back_from_sync() {
        // Наша копия: запись переименована. Чужая — ещё под старым именем.
        let theirs = Vault { schema: 2, records: vec![rec("old", "s", now() - 100)], graves: vec![], presence_totp: None };
        let mut renamed = rec("old", "s", now() - 100);
        renamed.name = "new".into();
        let mut ours = Vault { schema: 2, records: vec![renamed], graves: vec![], presence_totp: None };
        ours.mark_renamed("old", now());
        let m = Vault::merge(&ours, &theirs);
        let names: Vec<_> = m.vault.records.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, vec!["new"], "старое имя не возвращается синком");
    }

    #[test]
    fn bury_unbury_roundtrip() {
        let mut v = vlt(vec![rec("a", "x", 1)]);
        assert!(v.bury("a", now()));
        assert!(!v.bury("a", now()), "второй раз хоронить нечего");
        assert_eq!(v.graves.len(), 1);
        v.unbury("a");
        assert!(v.graves.is_empty());
    }

    #[test]
    fn expired_grave_pruned() {
        // Отслужившее надгробие (старше полугода) вычищается слиянием.
        let mut a = vlt(vec![]);
        a.graves.push(Grave { name: "old".into(), ts: now() - 200 * 86400 });
        let m = Vault::merge(&a, &vlt(vec![]));
        assert!(m.vault.graves.is_empty());
    }

    #[test]
    fn sealed_binds_to_name() {
        let dek = [5u8; 32];
        let s = Sealed::seal(&dek, "value", "host-1").unwrap();
        assert_eq!(&*s.open(&dek, "host-1").unwrap(), "value");
        assert!(s.open(&dek, "host-2").is_err(), "чужой AAD (имя) не подходит");
    }

    /// Волна 5B: закрытый ключ входа. Старый Vault (без полей ключа)
    /// читается, пустые поля не пишутся (байт в байт как раньше), а ключ
    /// и его отпечаток переживают круг сериализации.
    #[test]
    fn sshkey_obratno_sovmestim() {
        let old = r#"{"id":"0123456789abcdef0123456789abcdef","kind":"ssh","auth":["pass"],"username":"root","tier":"norm","secret":"pw","changed":1}"#;
        let a: Access = serde_json::from_str(old).unwrap();
        assert!(a.sshkey.is_empty() && a.sshkey_sealed.is_none() && a.sshkey_fp.is_empty());
        let back = serde_json::to_string(&a).unwrap();
        assert!(!back.contains("sshkey"), "пустые поля ключа не пишутся: {back}");
        let mut b = a.clone();
        b.sshkey = "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n".into();
        b.sshkey_fp = "SHA256:abc".into();
        let dek = [7u8; 32];
        let mut c = a.clone();
        c.tier = "crit".into();
        c.sshkey_sealed = Some(Sealed::seal(&dek, "pem", &format!("{}/sshkey", c.id)).unwrap());
        for x in [b, c] {
            let j = serde_json::to_string(&x).unwrap();
            let y: Access = serde_json::from_str(&j).unwrap();
            assert_eq!(y.sshkey, x.sshkey);
            assert_eq!(y.sshkey_fp, x.sshkey_fp);
            assert_eq!(y.sshkey_sealed.is_some(), x.sshkey_sealed.is_some());
        }
        // Ключ меняет «одинаковость» доступа для слияния.
        let mut d = a.clone();
        d.sshkey_fp = "SHA256:abc".into();
        assert!(!creds_same_enough(std::slice::from_ref(&a), std::slice::from_ref(&d)));
        assert!(creds_same_enough(std::slice::from_ref(&a), std::slice::from_ref(&a)));
    }
}

