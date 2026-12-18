// Проверки решений расширения: `node extension/test/run.js`.
//
// Зачем они есть. Расширение кладёт пароли в поля чужих страниц САМО, и
// цена ошибки тут не «некрасиво», а «пароль ушёл не туда». Проверять это
// руками в трёх браузерах на каждую правку никто не станет, а правила —
// чистые функции: сопоставление сайта с записью и решение «заполнять или
// нет». Их и проверяем.
//
// Проверяется НАСТОЯЩИЙ background.js — копий правил в тесте нет.
// Подменены только края: сокет моста, storage и запуск работ на странице.
// Ни браузера, ни демона, ни ключа для этого не нужно.

const fs = require("fs");
const path = require("path");

const EXT = path.join(__dirname, "..");
const src = fs.readFileSync(path.join(EXT, "background.js"), "utf8");

// ── строки на двух языках ───────────────────────────────────────────────
// Словари — те же _locales, что читает браузер. Подстановка — по правилам
// WebExtensions: $ИМЯ$ в тексте → placeholders.имя.content → $1…$9.
const LOCALES = {};
for (const lang of ["ru", "en"]) {
    LOCALES[lang] = JSON.parse(fs.readFileSync(path.join(EXT, "_locales", lang, "messages.json"), "utf8"));
}
let uiLang = "ru";
function getMessage(key, subs) {
    const e = LOCALES[uiLang][key] || LOCALES.en[key];
    if (!e) return "";
    subs = subs == null ? [] : [].concat(subs).map(String);
    return e.message.replace(/\$(\w+)\$/g, (_, n) => {
        const ph = e.placeholders && e.placeholders[n.toLowerCase()];
        return ph ? ph.content.replace(/\$(\d)/g, (_, i) => subs[i - 1] ?? "") : "";
    }).replace(/\$\$/g, "$");
}

const noop = () => {};
let local = {}, session = {}, sent = [], ran = [], page = {};

const area = (box) => ({
    get: async (k) => {
        if (k == null) return { ...box };
        const out = {};
        for (const key of (Array.isArray(k) ? k : [k])) if (key in box) out[key] = box[key];
        return out;
    },
    set: async (o) => Object.assign(box, o),
    remove: async (k) => {
        for (const key of (Array.isArray(k) ? k : [k])) delete box[key];
    },
});

/// Что расширение «видит» на странице. Один рычаг `form` вместо россыпи
/// флагов: он и описывает случай словами задачи.
///   pass  — логин и пароль на одной странице (обычный вход);
///   user  — только логин, поле опознано по признакам (первый шаг);
///   guess — только логин, поле УГАДАНО (может быть строкой поиска);
///   otp   — только поле кода 2FA (третий шаг);
///   none  — полей входа нет вовсе.
function onPageResult(args) {
    const f = page.form || "pass";
    const found = {
        user: f === "pass" || f === "user" || f === "guess",
        pass: f === "pass",
        otp: f === "otp",
        guessed: f === "guess",
    };
    return {
        ...found,
        busy: { user: !!page.userBusy, pass: !!page.passBusy, otp: false },
        sent: !!args[3] && (found.pass || found.otp || found.user),
    };
}

globalThis.browser = {
    runtime: {
        // Порта нет — фон уйдёт на запасной путь sendNativeMessage, его и
        // подслушиваем.
        connectNative: () => { throw new Error("нет моста"); },
        onMessage: { addListener: noop },
        // Свою версию расширение называет службе в каждом опросе
        // статуса — без этого фон падает на первом же запросе.
        getManifest: () => ({ version: "0.0.0-тест" }),
        sendNativeMessage: async (host, req) => {
            sent.push(req);
            if (req.action === "list") return { ok: true, records: page.records || [] };
            if (req.action === "pk_list") {
                // как в службе: только passkey_soft и по адресу == rpid
                const ks = (page.records || [])
                    .filter((r) => (r.auth || []).includes("passkey_soft"))
                    .filter((r) => !req.rpid || r.addr === req.rpid)
                    .map((r) => ({ name: r.name, user_name: r.username || "", tier: r.tier }));
                return { ok: true, keys: ks };
            }
            if (req.action === "pk_get") return { ok: true, cred_id: "AAAA", user_id: "BBBB", user_name: "u", auth_data: "CCCC", sig: "DDDD" };
            if (req.action === "pk_create") return { ok: true, cred_id: "AAAA", attestation_object: "EEEE" };
            if (req.action === "get") return { ok: true, username: "из-выдачи", value: "СЕКРЕТ" };
            if (req.action === "status") {
                return { ok: true, state: page.locked ? "locked" : "unlocked", present: true };
            }
            return { ok: true };
        },
    },
    i18n: { getMessage, getUILanguage: () => uiLang },
    alarms: { create: noop, onAlarm: { addListener: noop } },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    storage: { local: area(local), session: area(session) },
    tabs: {
        onRemoved: { addListener: noop },
        onUpdated: { addListener: noop },
        query: async () => page.tabs || [],
        reload: async (id) => ran.push({ name: "reload", args: [id] }),
        update: async (id, o) => ran.push({ name: "update", args: [id, o && o.url] }),
        create: async (o) => ran.push({ name: "create", args: [o.url] }),
    },
    cookies: { getAll: async () => [] },
    scripting: {
        executeScript: async ({ func, args = [] }) => {
            ran.push({ name: func.name, args });
            return [{ result: onPageResult(args) }];
        },
    },
};

const T = [];
const eq = (got, want, what) => T.push([got === want, `${what}: ждали «${want}», получили «${got}»`]);

// ── i18n: словари, ключи, кириллица в коде ──────────────────────────────
{
    const ru = LOCALES.ru, en = LOCALES.en;
    const phs = (e) => Object.keys(e.placeholders || {}).sort().join(",") + "|" +
        (e.message.match(/\$\w+\$/g) || []).map((x) => x.toLowerCase()).sort().join(",");
    const missEn = Object.keys(ru).filter((k) => !en[k]);
    const missRu = Object.keys(en).filter((k) => !ru[k]);
    eq(missEn.join(","), "", "i18n: у каждого русского ключа есть английский");
    eq(missRu.join(","), "", "i18n: у каждого английского ключа есть русский");
    const empty = Object.keys(ru).filter((k) => !(ru[k].message || "").trim() || !(en[k] && (en[k].message || "").trim()));
    eq(empty.join(","), "", "i18n: пустых строк нет");
    const phBad = Object.keys(ru).filter((k) => en[k] && phs(ru[k]) !== phs(en[k]));
    eq(phBad.join(","), "", "i18n: подстановки у ru и en одни и те же");
    const enCyr = Object.keys(en).filter((k) => /[\u0400-\u04FF]/.test(en[k].message));
    eq(enCyr.join(","), "", "i18n: в английском словаре нет кириллицы");

    // Какие ключи код и разметка спрашивают — все обязаны быть в словаре.
    const used = new Set();
    for (const f of ["background.js", "popup.js", "inline.js"]) {
        const code = fs.readFileSync(path.join(EXT, f), "utf8");
        for (const m of code.matchAll(/\btr\(\s*"(\w+)"/g)) used.add(m[1]);
        // tr(cond ? "a" : "b") и словарь ключей { touch: "tierCritTouch" }
        for (const m of code.matchAll(/"((?:st|tier|why|bg|on|opt|mark|saved|btn)[A-Z]\w*|updateQ|saveQ|primarySet|primaryUnset)"/g)) used.add(m[1]);
    }
    const html = fs.readFileSync(path.join(EXT, "popup.html"), "utf8");
    for (const m of html.matchAll(/data-i18n(?:-placeholder|-title)?="(\w+)"/g)) used.add(m[1]);
    const manifest = fs.readFileSync(path.join(EXT, "manifest.json"), "utf8");
    for (const m of manifest.matchAll(/__MSG_(\w+)__/g)) used.add(m[1]);
    const unknown = [...used].filter((k) => !ru[k] || !en[k]);
    eq(unknown.join(","), "", "i18n: каждый ключ из кода, разметки и манифеста есть в обоих словарях");
    const unused = Object.keys(ru).filter((k) => !used.has(k));
    eq(unused.join(","), "", "i18n: лишних ключей в словаре нет");
    const mf = JSON.parse(manifest);
    eq(mf.default_locale, "en", "i18n: язык по умолчанию — en");
    eq(/^__MSG_\w+__$/.test(mf.name) && /^__MSG_\w+__$/.test(mf.description), true,
       "i18n: имя и описание в манифесте — из словаря");

    // Кириллица в JS вне комментариев. Шаблоны регулярных выражений
    // разрешены: это не подписи, а слова русских страниц, по которым
    // узнаются поля и кнопки (SEARCH, USER, VERB…).
    function cyrillicOutsideComments(code) {
        const out = [];
        let i = 0, line = 1, prev = "";
        const stack = [];           // открытые шаблонные строки: глубина ${…}
        const push = (s) => { if (/[\u0400-\u04FF]/.test(s)) out.push(line + ": " + s.trim().slice(0, 60)); };
        const regexOk = () => !prev || /[(,=:\[!&|?{};+\-*%<>~^]$/.test(prev) || /\b(return|typeof|case|in|of)$/.test(prev);
        while (i < code.length) {
            const c = code[i], d = code[i + 1];
            if (c === "\n") { line++; i++; continue; }
            if (/\s/.test(c)) { i++; continue; }
            if (c === "/" && d === "/") { while (i < code.length && code[i] !== "\n") i++; continue; }
            if (c === "/" && d === "*") {
                const j = code.indexOf("*/", i + 2);
                line += (code.slice(i, j).match(/\n/g) || []).length;
                i = j + 2; continue;
            }
            if (c === '"' || c === "'") {
                let j = i + 1;
                while (code[j] !== c) j += code[j] === "\\" ? 2 : 1;
                push(code.slice(i, j + 1)); prev = "x"; i = j + 1; continue;
            }
            if (c === "`" || (c === "}" && stack.length && stack[stack.length - 1] === 0)) {
                if (c === "}") stack.pop();
                let j = i + 1, start = i;
                while (j < code.length && code[j] !== "`" && !(code[j] === "$" && code[j + 1] === "{")) {
                    if (code[j] === "\n") line++;
                    j += code[j] === "\\" ? 2 : 1;
                }
                push(code.slice(start, j));
                if (code[j] === "$") { stack.push(0); i = j + 2; prev = "{"; }
                else { i = j + 1; prev = "x"; }
                continue;
            }
            if (c === "/" && regexOk()) {
                let j = i + 1, cls = false;
                while (j < code.length && (cls || code[j] !== "/")) {
                    if (code[j] === "\\") j++;
                    else if (code[j] === "[") cls = true;
                    else if (code[j] === "]") cls = false;
                    j++;
                }
                j++;
                while (/[a-z]/.test(code[j] || "")) j++;
                prev = "x"; i = j; continue;   // шаблон — слова страниц, разрешён
            }
            if (stack.length) {
                if (c === "{") stack[stack.length - 1]++;
                else if (c === "}") stack[stack.length - 1]--;
            }
            let j = i;
            if (/[\w$\u0400-\u04FF]/.test(c)) { while (j < code.length && /[\w$\u0400-\u04FF]/.test(code[j])) j++; }
            else j = i + 1;
            const tok = code.slice(i, j);
            push(tok);
            prev = /^\w+$/.test(tok) && !/^(return|typeof|case|in|of)$/.test(tok) ? "x" : tok;
            i = j;
        }
        return out;
    }
    for (const f of ["background.js", "popup.js", "inline.js", "webauthn-cs.js", "webauthn-page.js"]) {
        const bad = cyrillicOutsideComments(fs.readFileSync(path.join(EXT, f), "utf8"));
        eq(bad.join(" ‖ "), "", `i18n: в ${f} нет кириллицы вне комментариев и шаблонов поиска`);
    }
    // Сам сканер обязан ловить строку — иначе проверка выше пустая.
    eq(cyrillicOutsideComments('// ок\nconst a = /поиск/; /* ок */ x("ошибка");').length, 1,
       "i18n: сканер кириллицы ловит строку и пропускает комментарии и шаблоны");
    eq(cyrillicOutsideComments('const s = `a ${b ? "да" : c} d`;').length, 1,
       "i18n: сканер видит строку внутри ${…} шаблонной строки");
    const htmlBad = html.replace(/<!--[\s\S]*?-->/g, "").match(/[\u0400-\u04FF][^<"]*/g) || [];
    eq(htmlBad.join(" ‖ "), "", "i18n: в popup.html нет кириллицы вне комментариев");
}

const CRIT = { name: "🖥️ Панель", addr: "panel.example.com", tier: "crit", username: "admin" };
const NORM = { name: "Роутер", addr: "panel.example.com", tier: "norm", username: "admin" };
const NORM2 = { name: "Роутер второй", addr: "panel.example.com", tier: "norm", username: "root" };

// Фон объявляет свои работы функциями верхнего уровня; чтобы дотянуться
// до них, тело проверок исполняется в его же области видимости.
eval(src + `
/// Одна сцена: чистый стол, обстановка из o, один заход автозаполнения.
/// Возвращает, что спросили у демона и что запустили на странице.
async function scene(o) {
    for (const k of Object.keys(local)) delete local[k];
    for (const k of Object.keys(session)) delete session[k];
    sent = []; ran = [];
    Object.assign(local, o.local || {});
    session.vaultNames = o.hosts === undefined ? ["panel.example.com"] : o.hosts;
    page = { records: o.records || [], form: o.form,
             userBusy: o.userBusy, passBusy: o.passBusy, locked: o.locked };
    // Кэш состояния фона. undefined — «фон только проснулся и не знает».
    state = o.stale ? { state: "no-host" } : { state: o.locked ? "locked" : "unlocked" };
    filled.clear();
    returning.clear();
    if (o.returning) returning.add(1);
    const url = o.url || "https://panel.example.com/login";
    await autofill(1, url);
    if (o.again) await autofill(1, url);
    const show = (r) => r.args.length && r.args.every((a) => a === null || a === false)
        ? "разведка"
        : r.args.map((a) => a === null ? "-" : String(a)).join("|");
    return {
        asked: sent.map((r) => r.action).join(","),
        did: ran.map((r) => r.name + "(" + show(r) + ")").join(" "),
        why: (session.tab1 || {}).why || "",
    };
}

(async () => {
    // ── адрес записи → хост ─────────────────────────────────────────
    eq(hostOf("https://user@panel.example.com:8006/x?y=1"), "panel.example.com", "хост из адреса с портом и путём");
    eq(hostOf("10.0.0.1"), "10.0.0.1", "хост из голого адреса");
    eq(hostOf(".Lab.example"), "lab.example", "хост без ведущей точки и в нижнем регистре");
    eq(hostOf(""), "", "адреса нет — хоста нет");

    // ── сопоставление сайта с записью ───────────────────────────────
    eq(matchKind("lab.example", "lab.example"), 2, "тот же хост — тот же вход");
    eq(matchKind("mail.google.com", "google.com"), 2, "страница на поддомене записи — тот же вход");
    eq(matchKind("lab.example", "gate.lab.example"), 1, "запись на поддомене страницы — только родня");
    eq(matchKind("bank.example", "example"), 0, "односложное имя не накрывает домен");
    eq(matchKind("nas", "nas"), 2, "односложное имя работает точным совпадением");
    eq(matchKind("evillab.example", "lab.example"), 0, "приклеенное слово — не поддомен");
    eq(matchKind("lab.example", ""), 0, "запись без адреса");
    eq(matchKind("", "lab.example"), 0, "страница без хоста");

    // ── своя сеть (для автовхода) ───────────────────────────────────
    for (const h of ["localhost", "::1", "127.0.0.1", "10.0.0.1", "192.168.1.2",
                     "172.16.0.1", "172.31.255.1", "nas", "pve.local"]) {
        eq(localHost(h), true, "своя сеть: " + h);
    }
    for (const h of ["8.8.8.8", "172.15.0.1", "172.32.0.1", "example.com", "11.0.0.1"]) {
        eq(localHost(h), false, "чужая сеть: " + h);
    }

    // ── когда автозаполнение молчит ─────────────────────────────────
    let r;
    r = await scene({ records: [NORM], local: {} });
    eq(r.asked, "", "галочка выключена — демона не трогаем");

    r = await scene({ records: [NORM], local: { autofillOn: true }, locked: true });
    eq(r.did, "", "волт заперт — на страницу не лезем");
    eq(r.why, "Vault заперт", "волт заперт — сказали, почему");
    uiLang = "en";
    r = await scene({ locked: true, local: { autofillOn: true } });
    eq(r.why, "the Vault is locked", "английский браузер — пометка автозаполнения по-английски");
    r = await scene({ records: [NORM, NORM2], local: { autofillOn: true } });
    eq(r.why, "several records (2) — press “make primary” on the right one",
       "английский браузер — подстановка числа в пометку");
    uiLang = "ru";

    // Фон проснулся с устаревшим кэшем: спрашиваем мост, а не сдаёмся.
    r = await scene({ records: [NORM], local: { autofillOn: true }, stale: true });
    eq(r.asked, "status,list,get", "кэш состояния устарел — переспросили мост");

    r = await scene({ records: [NORM], local: { autofillOn: true }, hosts: ["other.example"] });
    eq(r.asked, "", "сайта нет в кэше хостов — демона не будим");

    r = await scene({ records: [NORM], local: { autofillOn: true }, url: "about:blank" });
    eq(r.asked, "", "не страница сайта");

    r = await scene({ records: [NORM], local: { autofillOn: true }, form: "none" });
    eq(r.did, "actOnPage(разведка)", "полей входа нет — дальше разведки не идём");
    // Полей нет — но, может, их ЕЩЁ нет: форма появляется позже события
    // «загрузка завершена» (OWA дорисовывает её скриптом после редиректа).
    // Первым делом мы перепроверяем и честно говорим, что ждём; «полей
    // нет» — это вывод после исчерпания попыток, а не первая реакция.
    eq(r.why, "ждём, пока страница дорисует поля входа",
       "полей ещё нет — сказали, что ждём, а не что их нет");

    r = await scene({ records: [NORM], local: { autofillOn: true }, passBusy: true });
    eq(r.asked, "list", "пароль уже стоит: секрет не просим");
    eq(r.did, "actOnPage(разведка)", "пароль уже стоит: страницу не трогаем");

    // ── шаг «логин и пароль на одной странице» ──────────────────────
    r = await scene({ records: [CRIT], local: { autofillOn: true } });
    eq(r.asked, "list", "критичная: секрет не просим — PIN и касание без человека нельзя");
    eq(r.did, "actOnPage(разведка) actOnPage(admin|-|-|false)", "критичная: кладём только логин");

    r = await scene({ records: [CRIT], local: { autofillOn: true }, userBusy: true });
    eq(r.did, "actOnPage(разведка)", "критичная, логин уже стоит: класть нечего");

    // Явный возврат кнопкой «Вернуться»: критичную выдаём ПОЛНОСТЬЮ —
    // просим секрет с prompt (служба поднимет пин-пад и касание), пароль
    // встаёт. Пассивная загрузка (без пометки) по-прежнему только логин.
    r = await scene({ records: [CRIT], local: { autofillOn: true, autologinOn: true }, returning: true });
    eq(r.asked, "list,get", "возврат критичной: секрет просим (PIN и касание — осознанный возврат)");
    eq(r.did.includes("actOnPage(admin|СЕКРЕТ|-|true)"), true, "возврат критичной: пароль подставлен и форма отправлена");

    r = await scene({ records: [NORM], local: { autofillOn: true } });
    eq(r.asked, "list,get", "обычная: секрет спрашиваем");
    eq(r.did, "actOnPage(разведка) actOnPage(admin|СЕКРЕТ|-|false)", "обычная: кладём логин и пароль");

    r = await scene({ records: [NORM], local: { autofillOn: true }, userBusy: true });
    eq(r.did, "actOnPage(разведка) actOnPage(-|СЕКРЕТ|-|false)", "логин страница помнит сама: кладём только пароль");

    // ── многошаговый вход ───────────────────────────────────────────
    r = await scene({ records: [NORM], local: { autofillOn: true }, form: "user" });
    eq(r.asked, "list", "первый шаг: пароль не просим — его тут негде поставить");
    eq(r.did, "actOnPage(разведка) actOnPage(admin|-|-|false)", "первый шаг: кладём логин");

    r = await scene({ records: [NORM], local: { autofillOn: true, autologinOn: true }, form: "user" });
    eq(r.did.includes("actOnPage(admin|-|-|true)"), true, "первый шаг с автовходом: жмём «Далее»");
    eq(r.why, "логин отправлен — ждём пароль", "первый шаг: сказали, что дальше");

    r = await scene({ records: [NORM], local: { autofillOn: true }, form: "guess" });
    eq(r.did, "actOnPage(разведка)", "поле логина лишь УГАДАНО — сами не трогаем (это может быть поиск)");

    r = await scene({ records: [NORM], local: { autofillOn: true }, form: "otp" });
    eq(r.did, "actOnPage(разведка)", "шаг кода 2FA: пока не умеем — молча не врём");
    eq(r.why, "здесь просят код 2FA — расширение его пока не умеет", "шаг 2FA: сказали честно");

    // ── выбор записи ────────────────────────────────────────────────
    r = await scene({ records: [NORM, NORM2], local: { autofillOn: true } });
    eq(r.asked, "list", "две записи и ни одной основной — не гадаем");
    eq(r.did, "", "две записи: страницу не трогаем");
    eq(r.why, "записей несколько (2) — нажмите «сделать основной» у нужной", "две записи: сказали, почему");

    r = await scene({ records: [NORM, NORM2],
                      local: { autofillOn: true, defaults: { "panel.example.com": "Роутер второй" } } });
    eq(r.did, "actOnPage(разведка) actOnPage(root|СЕКРЕТ|-|false)", "две записи: берём основную для сайта");

    // ── мультидоступ (v2): заполнение по веб-доступу ─────────────────
    // Плоское поле v2-карточки пусто: логин и уровень берём у веб-доступа,
    // секрет просим с его access. Плоский путь (v1) при этом не меняется.
    const V2 = { name: "Мультидоступ", addr: "panel.example.com",
                 username: "", tier: "", primary: "web1",
                 creds: [{ id: "web1", kind: "web", username: "web-admin",
                           tier: "norm", auth: ["pass"] }] };
    r = await scene({ records: [V2], local: { autofillOn: true } });
    eq(r.asked, "list,get", "v2: секрет спрашиваем");
    eq(r.did, "actOnPage(разведка) actOnPage(web-admin|СЕКРЕТ|-|false)",
       "v2: логин из веб-доступа, пароль из get");
    eq((sent.find((x) => x.action === "get") || {}).access, "web1",
       "v2: get ушёл с access основного веб-доступа");

    // Критичный веб-доступ: как и плоская крит — только логин, пароль за
    // кнопкой (PIN и касание без человека на загрузке нельзя).
    const V2C = { name: "Мультидоступ-крит", addr: "panel.example.com",
                  username: "", tier: "", primary: "w",
                  creds: [{ id: "w", kind: "web", username: "root",
                            tier: "crit", auth: ["pass"] }] };
    r = await scene({ records: [V2C], local: { autofillOn: true } });
    eq(r.asked, "list", "v2 крит: секрет не просим");
    eq(r.did, "actOnPage(разведка) actOnPage(root|-|-|false)",
       "v2 крит: кладём только логин веб-доступа");

    // Возврат кнопкой «Вернуться»: критичный веб-доступ выдаём ПОЛНОСТЬЮ,
    // секрет просим с его access.
    r = await scene({ records: [V2C],
                      local: { autofillOn: true, autologinOn: true }, returning: true });
    eq(r.asked, "list,get", "v2 крит возврат: секрет просим");
    eq((sent.find((x) => x.action === "get") || {}).access, "w",
       "v2 крит возврат: get с access доступа");
    eq(r.did.includes("actOnPage(root|СЕКРЕТ|-|true)"), true,
       "v2 крит возврат: пароль подставлен и форма отправлена");

    // Несколько веб-логинов. Пароль ssh-доступа (kind==='ssh') в веб-форму
    // не льём — веб-логинов ровно два, и без выбора не гадаем.
    const V2M = { name: "Две учётки", addr: "panel.example.com",
                  username: "", tier: "", primary: "a",
                  creds: [
                      { id: "a", kind: "web", username: "admin", tier: "norm", auth: ["pass"] },
                      { id: "b", kind: "web", username: "guest", tier: "norm", auth: ["pass"] },
                      { id: "s", kind: "ssh", username: "root", tier: "crit", auth: ["pass", "ssh"] },
                  ] };
    r = await scene({ records: [V2M], local: { autofillOn: true } });
    eq(r.did, "", "v2 два веб-логина без выбора: страницу не трогаем");
    eq(r.why, "логинов несколько (2) — нажмите «сделать основной» у нужного, дальше буду подставлять его",
       "v2 два веб-логина: сказали, почему");

    // Человек назначил основной веб-доступ сайта (дефолт как пара
    // {name, access}) — берём именно его.
    r = await scene({ records: [V2M], local: { autofillOn: true,
                      defaults: { "panel.example.com": { name: "Две учётки", access: "b" } } } });
    eq(r.did, "actOnPage(разведка) actOnPage(guest|СЕКРЕТ|-|false)",
       "v2: берём назначенный основным веб-доступ");
    eq((sent.find((x) => x.action === "get") || {}).access, "b",
       "v2: get с access выбранного доступа");

    // Карточка без веб-доступа (только ssh) — честно к «Скопировать».
    const V2S = { name: "Только ssh", addr: "panel.example.com",
                  username: "", tier: "", primary: "s",
                  creds: [{ id: "s", kind: "ssh", username: "root",
                            tier: "crit", auth: ["ssh"] }] };
    r = await scene({ records: [V2S], local: { autofillOn: true } });
    eq(r.did, "", "v2 без веб-доступа: страницу не трогаем");
    eq(r.why, "у карточки нет веб-доступа — возьмите «Скопировать»",
       "v2 без веб-доступа: сказали, почему");

    // ── автовход ────────────────────────────────────────────────────
    r = await scene({ records: [NORM], local: { autofillOn: true, autologinOn: true } });
    eq(r.did.includes("actOnPage(admin|СЕКРЕТ|-|true)"), true, "автовход по https — форма уходит");
    eq(r.why, "вошли", "автовход: сказали, что вошли");

    r = await scene({ records: [NORM], local: { autofillOn: true, autologinOn: true },
                      url: "http://panel.example.com/login" });
    eq(r.did.includes("|true)"), false, "автовход по открытому http в интернет — нет");

    r = await scene({ records: [{ ...NORM, addr: "10.0.0.1" }],
                      local: { autofillOn: true, autologinOn: true },
                      hosts: ["10.0.0.1"], url: "http://10.0.0.1/login" });
    eq(r.did.includes("|true)"), true, "автовход по http в своей сети — да");

    r = await scene({ records: [NORM], local: { autofillOn: true } });
    eq(r.did.includes("|true)"), false, "автовход выключен — форму не отправляем");

    r = await scene({ records: [NORM], local: { autofillOn: true }, again: true });
    eq(r.asked, "list,get,list", "вторая загрузка той же страницы — секрет второй раз не просим");

    // ── вернуться туда, откуда выкинуло ─────────────────────────────
    sent = []; ran = [];
    for (const k of Object.keys(local)) delete local[k];
    page = { tabs: [
        { id: 7, url: "https://panel.example.com/inbox" },
        { id: 8, url: "https://чужой.example/страница" },
        { id: 9, url: "about:blank" },
    ] };
    await rememberTabs(["panel.example.com"]);
    eq(JSON.stringify(local.back), '[{"url":"https://panel.example.com/inbox","host":"panel.example.com"}]',
       "запоминаем только вкладки волта, и только адрес");

    const bl = await backList();
    eq(bl.back.length, 1, "список «вернуться» отдаётся");

    await backGo("https://panel.example.com/inbox");
    eq(ran.map((r) => r.name).join(","), "update", "возврат — та же вкладка на исходный адрес, не новая");
    eq((await backList()).back.length, 0, "вернулись — из списка убрали");

    local.backTs = 1; // сутки назад и больше
    local.back = [{ url: "https://panel.example.com/inbox", host: "panel.example.com" }];
    eq((await backList()).back.length, 0, "список старше суток — забываем");

    // Убрать одну строку, не переходя.
    for (const k of Object.keys(local)) delete local[k];
    local.back = [
        { url: "https://a.example/1", host: "a.example" },
        { url: "https://b.example/2", host: "b.example" },
    ];
    local.backTs = Date.now();
    await backDrop("https://a.example/1");
    eq((await backList()).back.length, 1, "крестик убирает одну строку");
    eq((await backList()).back[0].host, "b.example", "убрали именно ту, что просили");

    // Вернуться на все: перезагрузить/открыть каждую и очистить список.
    ran = [];
    page = { tabs: [{ id: 5, url: "https://b.example/2" }] };
    local.back = [
        { url: "https://b.example/2", host: "b.example" }, // есть вкладка → reload
        { url: "https://c.example/3", host: "c.example" }, // нет → create
    ];
    local.backTs = Date.now();
    const rall = await backGoAll();
    eq(rall.count, 2, "«вернуться на все» отчитывается о числе");
    eq(ran.map((r) => r.name).sort().join(","), "create,update",
       "есть вкладка — возврат в неё (update), нет — новая (create)");
    eq((await backList()).back.length, 0, "после «вернуться на все» список пуст");

    // Редирект на /login: вкладка того же ХОСТА, но url уже другой.
    // Возврат обязан вернуть её на исходный адрес, а не открыть новую.
    ran = [];
    page = { tabs: [{ id: 3, url: "https://mail.example/login?next=/inbox" }] };
    local.back = [{ url: "https://mail.example/inbox", host: "mail.example" }];
    local.backTs = Date.now();
    await backGo("https://mail.example/inbox");
    eq(ran.map((r) => r.name).join(","), "update",
       "тот же хост после редиректа — возврат в ту вкладку, не новая");
    eq(ran[0].args[1], "https://mail.example/inbox",
       "вкладку уводим обратно на исходный адрес");

    // Закрыть все, никуда не переходя.
    ran = [];
    local.back = [{ url: "https://d.example/4", host: "d.example" }];
    local.backTs = Date.now();
    await backClear();
    eq(ran.length, 0, "«закрыть все» не открывает вкладок");
    eq((await backList()).back.length, 0, "«закрыть все» очищает список");

    // ── WebAuthn: перехват не ломает чужое ──────────────────────────
    // Заперто — платформе, а не отказ.
    for (const k of Object.keys(local)) delete local[k];
    state = { state: "locked" };
    eq((await webauthn("pick", { rpId: "site.example" })).name, "",
       "WebAuthn заперт: pick пуст → страница на родной путь");
    eq((await webauthn("mayCreate", { rpId: "site.example" })).ok, false,
       "WebAuthn заперт: create не перехватываем");

    // Открыто, но пасскея для сайта нет — pick пуст, чужое цело.
    state = { state: "unlocked" };
    page = { records: [] };
    // pk_list в стабе вернёт ok:true с пустым keys (нет записей)
    let pk = await webauthn("pick", { rpId: "нет-такого.example" });
    eq(pk.name, "", "WebAuthn: нет пасскея для сайта → pick пуст");

    // Есть софт-пасскей для сайта — pick возвращает имя записи.
    page = { records: [{ name: "site пасскей", addr: "site.example",
                         tier: "norm", auth: ["passkey_soft"] }] };
    pk = await webauthn("pick", { rpId: "site.example" });
    eq(pk.name, "site пасскей", "WebAuthn: есть пасскей → pick вернул имя записи");

    // Регистрация по умолчанию выключена.
    eq((await webauthn("mayCreate", { rpId: "site.example" })).ok, false,
       "WebAuthn: заведение пасскеев по умолчанию выключено");
    local.passkeyCreateOn = true;
    eq((await webauthn("mayCreate", { rpId: "site.example" })).ok, true,
       "WebAuthn: включили — заведение разрешено");

    // ── попап пуст при «разблокирован · 90» ──
    // Записи — как их отдаёт служба (daemon.rs, list): адрес карточки,
    // веб-доступ БЕЗ своего адреса, рядом db/ssh на IP и токен со схемой.
    const FORGEJO = { name: "Forge", category: "srv", addr: "git.example.com",
        username: "admin", tier: "norm", primary: "w1", creds: [
            { id: "w1", kind: "web", auth: ["pass"], username: "admin", addr: "", tier: "norm" },
            { id: "d1", kind: "db", auth: ["pass"], username: "root", addr: "192.0.2.20", tier: "norm" },
            { id: "s1", kind: "ssh", auth: ["pass"], username: "deploy", addr: "192.0.2.20", tier: "norm" },
            { id: "t1", kind: "token", auth: ["token"], username: "admin", addr: "https://git.example.com", tier: "norm" },
        ] };
    const UPDBOT = { name: "Updates bot", category: "srv",
        addr: "https://git.example.com", username: "", tier: "norm", primary: "w2", creds: [
            { id: "w2", kind: "web", auth: ["pass"], username: "update-bot", addr: "", tier: "norm" },
            { id: "t2", kind: "token", auth: ["token"], username: "reader", addr: "", tier: "norm" },
        ] };

    // Сопоставление тут ни при чём: обе записи — «тот же вход», категория
    // srv не мешает, схема https:// в адресе тоже.
    page = { records: [FORGEJO, UPDBOT] };
    state = { state: "unlocked" };
    let lf = await listFor("git.example.com");
    eq(lf.records.map((x) => x.match).join(","), "2,2", "git.example.com: обе записи — для этого сайта");
    eq(siteRows(lf.records, "git.example.com").map((t) => t.name + "·" + t.username).join(" | "),
       "Forge·admin | Updates bot·update-bot",
       "строки сайта: веб-логины без своего адреса, db root@IP не всплывает");

    // Настоящая причина — мост. Firefox держал процесс моста двое суток,
    // xFloat обновился, и служба перестала узнавать подпись старого
    // процесса: status (открыт всем) отвечал, list — e_peer_denied.
    const ports = [];
    const fakePort = (deny) => () => {
        const n = ports.length;
        const p = { dead: false, onMessage: { addListener: (f) => { p.m = f; } },
            onDisconnect: { addListener: (f) => { p.d = f; } },
            disconnect: () => { p.dead = true; },
            postMessage: (req) => setTimeout(() => {
                if (p.dead) return;
                if (deny(n) && req.action !== "status") {
                    p.m({ ok: false, code: "e_peer_denied", error: "это действие выполняется только в окне xFloat" });
                } else if (req.action === "list") {
                    p.m({ ok: true, records: [FORGEJO, UPDBOT] });
                } else p.m({ ok: true });
            }, 0) };
        ports.push(p);
        return p;
    };
    const realConnect = browser.runtime.connectNative;

    browser.runtime.connectNative = fakePort((n) => n === 0); // старый мост — чужой, новый — свой
    restartedAt = 0;
    connect();
    lf = await listFor("git.example.com");
    eq(lf.ok, true, "мост устарел: после перезапуска список пришёл");
    eq(ports.length, 2, "мост устарел: подняли новый процесс моста ровно один раз");
    eq(ports[0].dead, true, "мост устарел: старый порт закрыт");
    eq(port === ports[1], true, "мост устарел: работаем через новый порт");
    eq(siteRows(lf.records, "git.example.com").length, 2, "мост устарел: попап снова видит записи сайта");

    // Свежий мост тоже чужой — дело не в процессе: перезапуск один, а
    // человеку внятная причина вместо пустого списка.
    ports.length = 0;
    browser.runtime.connectNative = fakePort(() => true);
    port = null;
    restartedAt = 0;
    connect();
    lf = await listFor("git.example.com");
    eq(ports.length, 2, "мост не признан и после перезапуска — второй раз не крутим");
    eq(lf.ok, false, "мост не признан — список честно не пришёл");
    eq(/перезапустите браузер/.test(lf.error || ""), true, "мост не признан — сказали, что делать");
    lf = await listFor("git.example.com");
    eq(ports.length, 2, "мост не признан — повторный запрос не перезапускает мост снова");

    // Отказ на действии, которого в BROWSER нет (ext_save у старой службы),
    // — не повод трогать мост.
    ports.length = 0;
    port = null;
    restartedAt = 0;
    connect();
    await ask({ action: "ext_save" });
    eq(ports.length, 1, "отказ на чужом действии мост не перезапускает");

    port = null;
    browser.runtime.connectNative = realConnect;

    // ── генератор ───────────────────────────────────────────────────
    const pws = Array.from({ length: 200 }, () => genPassword());
    eq(pws.every((p) => p.length === 20), true, "генератор: длина 20");
    eq(pws.every((p) => /[a-z]/.test(p) && /[A-Z]/.test(p) && /[0-9]/.test(p) && /[^A-Za-z0-9]/.test(p)), true,
       "генератор: в каждом пароле строчные, заглавные, цифры и символы");
    eq(pws.some((p) => /["'\x60\\\\\\s]/.test(p)), false, "генератор: без кавычек, обратной косой и пробелов");
    eq(new Set(pws).size, 200, "генератор: повторов нет");

    // ── «Сохранить в xFloat?» ───────────────────────────────────────
    const offer = async (o) => {
        for (const k of Object.keys(local)) delete local[k];
        Object.assign(local, o.local || {});
        page = { records: o.records || [], locked: o.locked };
        state = { state: o.locked ? "locked" : "unlocked" };
        pendingSave.clear(); saveDeclined.clear(); filledPrint.clear();
        if (o.filled) await rememberFilled(1, "site.example", o.filled);
        sent = [];
        const r = await offerSave(1, o.url || "https://site.example/login", o.user ?? "me", o.pw ?? "новый-пароль");
        return { offer: r.offer, asked: sent.map((x) => x.action).join(",") };
    };
    const SITE = { name: "Сайт", addr: "site.example", tier: "norm", username: "me" };

    let so = await offer({ records: [] });
    eq(so.offer && so.offer.kind, "new", "новый сайт — предлагаем сохранить");
    eq(so.offer && so.offer.name, "site.example", "новая запись — имя по хосту");
    eq(pendingSave.get(1).secret, "новый-пароль", "пароль ждёт ответа в памяти фона");
    eq(JSON.stringify(savePending(1)).includes("новый-пароль"), false, "странице — без пароля");

    sent = [];
    let sa = await saveAnswer(1, "new");
    const req = sent.find((x) => x.action === "ext_save");
    eq(sa.ok, true, "«Сохранить» ушло в службу");
    eq(req && req.mode + "|" + req.name + "|" + req.username + "|" + req.url,
       "new|site.example|me|https://site.example", "«Сохранить»: режим, имя, логин и адрес сайта");
    eq(pendingSave.has(1), false, "после ответа пароль забыт");

    so = await offer({ records: [] });
    sa = await saveAnswer(1, "no");
    eq(sa.ok && !pendingSave.has(1), true, "«Не сейчас» — пароль забыт сразу");
    eq((await offerSave(1, "https://site.example/login", "me", "новый-пароль")).offer, null,
       "«Не сейчас» — на этой вкладке больше не спрашиваем");

    so = await offer({ records: [SITE], pw: "СЕКРЕТ" });
    eq(so.offer, null, "пароль тот же, что в записи, — молчим");

    so = await offer({ records: [SITE], pw: "другой" });
    eq(so.offer && so.offer.kind + "|" + so.offer.name, "update|Сайт", "пароль другой — «Обновить пароль»");
    sent = [];
    await saveAnswer(1, "update");
    const up = sent.find((x) => x.action === "ext_save");
    eq(up && up.mode + "|" + up.name, "update|Сайт", "«Обновить пароль» — та самая запись");

    so = await offer({ records: [{ ...SITE, tier: "crit" }], pw: "другой" });
    eq(so.offer, null, "критичную запись не трогаем");
    eq(so.asked.includes("get"), false, "критичная: секрет ради сравнения не просим");

    so = await offer({ records: [SITE], user: "другой-логин" });
    eq(so.offer && so.offer.kind + "|" + so.offer.name, "new|site.example",
       "другой логин на том же сайте — новая запись");
    so = await offer({ records: [{ ...SITE, name: "site.example" }], user: "другой-логин" });
    eq(so.offer && so.offer.name, "site.example · другой-логин",
       "имя по хосту занято — имя с логином");

    so = await offer({ records: [SITE], pw: "наш", filled: "наш" });
    eq(so.offer, null, "пароль поставили мы — молчим");
    eq(so.asked, "", "пароль поставили мы — службу не тревожим");

    so = await offer({ records: [], locked: true });
    eq(so.offer, null, "Vault заперт — не предлагаем");

    so = await offer({ records: [], local: { saveOfferOn: false } });
    eq(so.offer, null, "предложение выключено в настройках");

    so = await offer({ records: [], url: "about:blank" });
    eq(so.offer, null, "не страница сайта");

    // ── значок в полях: только главный кадр, сайт — от браузера ─────
    eq(senderHost({ tab: { id: 1, url: "https://git.example.com/user/login" }, frameId: 0,
                    url: "https://git.example.com/user/login" }), "git.example.com", "значок: хост главного кадра");
    eq(senderHost({ tab: { id: 1 }, frameId: 3, url: "https://ads.example/x" }), "", "значок: вложенный кадр не обслуживаем");
    page = { records: [FORGEJO, UPDBOT] };
    state = { state: "unlocked" };
    const il = await inlineList({ tab: { id: 1 }, frameId: 0, url: "https://git.example.com/user/login" });
    eq(il.rows.map((t) => t.username).join(","), "admin,update-bot", "меню значка — те же строки, что «Для этого сайта»");
    state = { state: "locked" };
    page = { records: [], locked: true };
    const ls = await inlineList({ tab: { id: 1 }, frameId: 0, url: "https://git.example.com/user/login" });
    eq(ls.state + "|" + ls.rows.length, "locked|0", "меню значка: Vault заперт — список пуст, состояние названо");

    let bad = 0;
    for (const [ok, msg] of T) if (!ok) { bad++; console.log("ПРОВАЛ  " + msg); }
    console.log(\`расширение: \${T.length - bad}/\${T.length} проверок прошло\`);
    process.exit(bad ? 1 : 0);
})();
`);
