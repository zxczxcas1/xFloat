// Фоновая часть: единственная точка связи с мостом (native messaging).
// Секреты здесь ПРОЛЁТОМ: из моста в поле страницы, нигде не сохраняются.
//
// Одна кодовая база на три браузера:
//   Chrome  — MV3, service worker, connectNative;
//   Firefox — MV3, событийная страница, connectNative;
//   Safari  — мост живёт в приложении-обёртке, connectNative может
//             отсутствовать → откат на sendNativeMessage с опросом.

const api = globalThis.browser ?? globalThis.chrome;

/// Строка на языке браузера (_locales, по умолчанию en). Человеку фон
/// отдаёт ошибки и пометки автозаполнения — их и переводим; ответы службы
/// приходят уже на её языке и идут как есть. Ключа нет — сам ключ.
///
/// Запасной ход: i18n.getMessage в service worker Chrome появился не
/// сразу (метод синхронный и читает файлы), и на старых сборках его нет.
/// Тогда читаем messages.json сами — той же подстановкой $ИМЯ$ → $1.
const nativeI18n = (() => {
    try { return typeof api.i18n.getMessage === "function"; } catch (e) { return false; }
})();
let i18nDict = null;
if (!nativeI18n) {
    (async () => {
        let ui = "en";
        try { ui = (api.i18n && api.i18n.getUILanguage && api.i18n.getUILanguage()) || navigator.language || "en"; }
        catch (e) { /* по умолчанию en */ }
        const lang = ui.toLowerCase().startsWith("ru") ? "ru" : "en";
        try { i18nDict = await (await fetch(api.runtime.getURL(`_locales/${lang}/messages.json`))).json(); }
        catch (e) { /* останутся ключи — лучше, чем падение */ }
    })();
}
function tr(key, ...subs) {
    subs = subs.map(String);
    if (nativeI18n) {
        const v = api.i18n.getMessage(key, subs);
        if (v) return v;
    }
    const e = i18nDict && i18nDict[key];
    if (!e) return key;
    return e.message.replace(/\$(\w+)\$/g, (_, n) => {
        const ph = e.placeholders && e.placeholders[n.toLowerCase()];
        return ph ? ph.content.replace(/\$(\d)/g, (_, i) => subs[i - 1] ?? "") : "";
    });
}

// Хост из адреса записи (схема/путь/user@/порт отброшены). Имя записи —
// свободное название; сопоставление с сайтом идёт по адресу.
function hostOf(s) {
    if (!s) return "";
    s = String(s).trim().replace(/^[a-z]+:\/\//i, "");
    s = s.split("/")[0].split("?")[0];
    s = s.split("@").pop();
    s = s.split(":")[0];
    return s.replace(/^\./, "").toLowerCase();
}

/// Порт адреса: явный, иначе подразумеваемый схемой, иначе `dflt`.
///
/// Нужен, чтобы различать сервисы на ОДНОМ хосте: например, на
/// panel.example.net живут Plesk (8443, логин root) и сайт (443, логин
/// admin). По имени хоста они неотличимы, и автовход предлагал бы
/// оба логина на каждой из двух страниц.
function portOf(s, dflt) {
    if (!s) return dflt;
    const bare = String(s).trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
    const m = bare.split("/")[0].split("@").pop().match(/:(\d+)$/);
    if (m) return m[1];
    if (/^https:\/\//i.test(s)) return "443";
    if (/^http:\/\//i.test(s)) return "80";
    return dflt;
}

/// Насколько запись относится к открытой странице: 2 — тот же вход,
/// 1 — родня по адресу, 0 — мимо.
///
/// Направления РАЗНЫЕ по смыслу, и прежний код их путал (одна проверка
/// на все случаи): запись `example.net` считалась подходящей странице
/// `gate.example.net` и наоборот. Первое — обычное дело (запись на домен,
/// страница на его поддомене), второе — нет: `gate.example.net` это другой
/// вход, и подставлять туда пароль от `example.net` нельзя. Поэтому
/// «наоборот» теперь единица: показать покажем, автоматом не тронем.
///
/// Односложное имя (`kz`, `com`) не растягиваем вовсе — иначе одна
/// запись накрыла бы половину интернета. Списка публичных суффиксов
/// («co.uk») мы не носим: он весит больше всего расширения, а записи с
/// таким адресом у человека не бывает.
function matchKind(host, name) {
    if (!host || !name) return 0;
    if (host === name) return 2;
    if (!name.includes(".")) return 0;
    if (host.endsWith("." + name)) return 2;
    if (name.endsWith("." + host)) return 1;
    return 0;
}

function exactFirst(list, host) {
    const exact = list.filter((x) => hostOf(x.addr || x.name) === host);
    return exact.length ? exact : list;
}

/// Своя сеть: адрес, до которого чужому не дотянуться. Нужно автовходу —
/// см. `safeToSubmit`.
function localHost(h) {
    return h === "localhost" || h === "::1" || h.endsWith(".local") ||
        !h.includes(".") ||
        /^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) ||
        /^172\.(1[6-9]|2\d|3[01])\./.test(h);
}

const HOST = "com.codenox.secrets_yubikey";

// ── связь с мостом ──────────────────────────────────────────────────────

let port = null;
// Ответы приходят в порядке запросов; события помечены полем event и
// в эту очередь не попадают.
let pending = [];
let state = { state: "no-host", present: false };

function connect() {
    let p;
    try {
        p = api.runtime.connectNative(HOST);
    } catch (e) {
        // Safari: постоянного порта нет — остаёмся на sendNativeMessage
        // и будим себя будильником. Автовыход там срабатывает с опозданием
        // до полуминуты — честный потолок этого канала.
        setState({ state: "no-host" });
        api.alarms.create("poll", { periodInMinutes: 0.5 });
        return;
    }
    p.onMessage.addListener(onPortMessage);
    p.onDisconnect.addListener(() => {
        // Порт, который мы сами сменили (`restartBridge`), — уже не наш:
        // его отбой не должен обнулить новый.
        if (port !== p) return;
        port = null;
        for (const r of pending.splice(0)) r({ ok: false, error: tr("bgBridgeGone") });
        setState({ state: "no-host" });
        // Манифест могли только что установить — пробуем снова.
        setTimeout(connect, 3000);
    });
    port = p;
}

function onPortMessage(m) {
    if (m.event === "ping") return; // держит service worker живым
    if (m.event === "state") { setState(m); return; }
    const resolve = pending.shift();
    if (resolve) resolve(m);
}

// Своя версия — в КАЖДЫЙ опрос статуса. Узнать её приложению больше
// неоткуда: расширение обновляет браузер сам, молча и по своему
// расписанию, так что разойтись с окном оно может на несколько версий.
// Служба запишет строку, только когда та сменится.
async function ask(req) {
    const r = await askOnce(req);
    if (!staleBridge(req, r)) return r;
    // Мост устарел — поднимаем новый и спрашиваем ещё раз, один раз.
    restartBridge();
    return askOnce(req);
}

/// Что служба обязана пускать от моста (gate.rs, список BROWSER). Отказ
/// «не тот клиент» на одном из них значит не «нельзя», а «служба не узнаёт
/// сам мост».
const BRIDGE_ACTIONS = ["list", "get", "copy", "totp", "pk_list", "pk_get", "pk_create", "unlock", "wake"];
let restartedAt = 0;
const RESTART_GAP_MS = 30000;

function staleBridge(req, r) {
    return !!(port && r && r.code === "e_peer_denied" && req &&
        BRIDGE_ACTIONS.includes(req.action) && Date.now() - restartedAt > RESTART_GAP_MS);
}

function restartBridge() {
    restartedAt = Date.now();
    const old = port;
    port = null;
    for (const r of pending.splice(0)) r({ ok: false, error: tr("bgBridgeRestart") });
    // Закрытый порт закрывает мосту stdin — процесс выходит сам (nmhost.rs).
    try { old.disconnect(); } catch (e) { /* уже закрыт */ }
    connect();
}

function askOnce(req) {
    if (req && req.action === "status") {
        req = { ...req, ext: api.runtime.getManifest().version };
    }
    if (port) {
        return new Promise((resolve) => {
            pending.push(resolve);
            try { port.postMessage(req); }
            catch (e) { pending.pop(); resolve({ ok: false, error: String(e) }); }
        });
    }
    // Запасной путь (Safari): процесс моста на каждый запрос.
    return api.runtime.sendNativeMessage(HOST, req)
        .catch((e) => ({ ok: false, error: tr("bgBridgeNoAnswerWhy", e) }));
}

// ── состояние и автовыход ───────────────────────────────────────────────

/// `refreshList` — обновить ли кэш хостов записей. Выключается там, где
/// вызывающий и так сейчас возьмёт полный список: спрашивать у службы
/// одно и то же дважды подряд незачем.
async function setState(next, refreshList = true) {
    const was = state;
    state = next;
    // Значок: пусто — открыто, точка — заблокировано, крест — нет связи.
    const badge = next.state === "unlocked" ? "" : next.state === "locked" ? "•" : "×";
    try {
        await api.action.setBadgeText({ text: badge });
        await api.action.setBadgeBackgroundColor({ color: next.state === "locked" ? "#b58900" : "#6c757d" });
    } catch (e) { /* значок — украшение, не функция */ }

    // Внешность кладём в сессионное хранилище: попап открывается раньше,
    // чем успевает ответить сокет, и без кэша он моргал бы чужой темой,
    // а потом перекрашивался на глазах.
    if (next.look) {
        try { await api.storage.session.set({ look: next.look }); } catch (e) { /* не критично */ }
    }
    if (next.state === "unlocked" && refreshList) {
        await noteHosts(await ask({ action: "list" }));
    }
    // Замок защёлкнулся (ключ вынут или lock) — выходим из сервисов.
    if (was.state === "unlocked" && next.state !== "unlocked") autologout();
}

/// Волт открыт? Кэш состояния может отстать: фоновая страница Firefox
/// засыпает, а Chrome усыпляет service worker — при пробуждении в нашей
/// переменной лежит «связи нет», хотя волт открыт. Переспрашиваем мост.
/// `status` — единственная команда, которую служба НЕ считает работой
/// человека, поэтому счётчик простоя от такого вопроса не сбивается.
async function unlockedNow() {
    if (state.state === "unlocked") return true;
    const st = await ask({ action: "status" });
    if (st && st.state) {
        await setState(st, false);
        return st.state === "unlocked";
    }
    return false;
}

/// Хосты записей — метаданные; секретов здесь нет. Берём из адреса
/// (addr), иначе из имени: и автовыход, и быстрая проверка «есть ли у
/// нас что-то для этого сайта» смотрят на САЙТ, а сайт — это адрес, а не
/// свободное название записи.
async function noteHosts(r) {
    if (!r || !r.ok) return;
    try {
        await api.storage.session.set({
            vaultNames: r.records.map((x) => hostOf(x.addr || x.name)).filter(Boolean),
        });
    } catch (e) { /* кэш — ускорение, не функция */ }
}

// Автовыход: браузер забывает сессии сайтов, которые живут в волте.
// Серверную сессию мы убить не можем (сервер выдал куку и про ключ не
// знает — записано в «не обещаем»), но кука без носителя мертва.
async function autologout() {
    const { autologoutOn = true } = await api.storage.local.get("autologoutOn");
    if (!autologoutOn) return;
    const { vaultNames = [] } = await api.storage.session.get("vaultNames");
    if (!vaultNames.length) return;
    const related = (cookieDomain) => {
        const cd = cookieDomain.replace(/^\./, "");
        return vaultNames.some((d) => cd === d || cd.endsWith("." + d) || d.endsWith("." + cd));
    };
    await rememberTabs(vaultNames);
    let removed = 0;
    for (const c of await api.cookies.getAll({})) {
        if (!related(c.domain)) continue;
        const url = (c.secure ? "https://" : "http://") + c.domain.replace(/^\./, "") + c.path;
        try {
            await api.cookies.remove({ url, name: c.name, storeId: c.storeId });
            removed++;
        } catch (e) { /* чужие хранилища кук (контейнеры) могут отказать */ }
    }
    console.log("xFloat auto sign-out: cookies removed:", removed);
}

/// Куда мы вернёмся, когда ключ вернётся.
///
/// Отдельной машинерии «перелогинить» не нужно: вкладку достаточно
/// ПЕРЕЗАГРУЗИТЬ, а войти в неё умеет уже написанное автозаполнение.
/// Здесь только память о том, откуда человека выкинуло, — адреса, не
/// секреты. Заголовки вкладок не берём нарочно: в них попадают темы
/// писем и имена людей, а нам довольно адреса.
async function rememberTabs(vaultNames) {
    let tabs = [];
    try { tabs = await api.tabs.query({}); } catch (e) { return; }
    const back = [];
    for (const t of tabs) {
        if (!t.url) continue;
        let u;
        try { u = new URL(t.url); } catch (e) { continue; }
        if (u.protocol !== "https:" && u.protocol !== "http:") continue;
        const h = u.hostname.toLowerCase();
        if (!vaultNames.some((d) => matchKind(h, d) === 2)) continue;
        if (back.some((b) => b.url === t.url)) continue;
        back.push({ url: t.url, host: h });
    }
    try { await api.storage.local.set({ back, backTs: Date.now() }); } catch (e) { /* не критично */ }
}

/// Список «вернуться». Живёт сутки: через сутки это уже не «меня отсюда
/// выкинуло», а прошлая жизнь, и предлагать её незачем.
async function backList() {
    const { back = [], backTs = 0 } = await api.storage.local.get(["back", "backTs"]);
    if (!back.length) return { ok: true, back: [] };
    if (Date.now() - backTs > 24 * 3600 * 1000) {
        await api.storage.local.remove(["back", "backTs"]);
        return { ok: true, back: [] };
    }
    return { ok: true, back };
}

const returning = new Set();

async function goBackTo(url, tabs) {
    let host = "";
    try { host = new URL(url).hostname.toLowerCase(); } catch (e) { /* как есть */ }
    const same = tabs.find((x) => {
        if (x.url === url) return true;
        try { return new URL(x.url).hostname.toLowerCase() === host; } catch (e) { return false; }
    });
    if (same) {
        // Уводим на исходный адрес и перезагружаем: автозаполнение войдёт.
        returning.add(same.id);
        try { await api.tabs.update(same.id, { url, active: true }); }
        catch (e) { await api.tabs.reload(same.id); }
    } else {
        try {
            const nt = await api.tabs.create({ url });
            if (nt && typeof nt.id === "number") returning.add(nt.id);
        } catch (e) { await api.tabs.create({ url }); }
    }
}

async function backGo(url) {
    let tabs = [];
    try { tabs = await api.tabs.query({}); } catch (e) { /* без прав откроем новой */ }
    try {
        await goBackTo(url, tabs);
    } catch (e) {
        return { ok: false, error: tr("bgTabFailed", e) };
    }
    const { back = [] } = await api.storage.local.get("back");
    await api.storage.local.set({ back: back.filter((b) => b.url !== url) });
    return { ok: true };
}

/// Вернуться на ВСЕ разом: одна кнопка вместо клика по каждой строке.
/// Открываем по очереди, а не Promise.all: десять вкладок пачкой браузер
/// душит, да и активной должна стать последняя, а не гонка.
async function backGoAll() {
    const { back = [] } = await api.storage.local.get("back");
    let tabs = [];
    try { tabs = await api.tabs.query({}); } catch (e) { /* откроем новыми */ }
    for (const b of back) {
        try {
            await goBackTo(b.url, tabs);
        } catch (e) { /* одна не открылась — не роняем остальные */ }
    }
    await api.storage.local.remove(["back", "backTs"]);
    return { ok: true, count: back.length };
}

/// Убрать одну строку, никуда не переходя: список — подсказка, а не долг.
async function backDrop(url) {
    const { back = [] } = await api.storage.local.get("back");
    await api.storage.local.set({ back: back.filter((b) => b.url !== url) });
    return { ok: true };
}

/// Закрыть весь список: человек уже вернулся сам или ему не нужно.
async function backClear() {
    await api.storage.local.remove(["back", "backTs"]);
    return { ok: true };
}

// ── список записей ──────────────────────────────────────────────────────

/// Список с пометкой «насколько это про открытый сайт» и с выбранной для
/// сайта основной записью. Сопоставление живёт ЗДЕСЬ одно на всех: попап
/// показывает то же, что автозаполнение подставляет, и разойтись им
/// негде.
async function listFor(host) {
    const r = await ask({ action: "list" });
    if (!r || !r.ok) {
        // Отказ «не тот клиент» после перезапуска моста — служба не узнаёт
        // и свежий мост. Словами человека, а не кодом: раньше попап этот
        // отказ глотал и рисовал пустой список при «Vault разблокирован».
        if (r && r.code === "e_peer_denied") {
            return { ok: false, code: r.code, error: tr("bgBridgeDenied") };
        }
        return r || { ok: false, error: tr("bridgeNoAnswer") };
    }
    noteHosts(r);
    const { defaults = {} } = await api.storage.local.get("defaults");
    return {
        ok: true,
        def: defaults[host] || "",
        records: r.records.map((x) => ({ ...x, match: matchKind(host, hostOf(x.addr || x.name)) })),
    };
}

async function setDefault(host, name, access) {
    if (!host) return { ok: false, error: tr("bgNoSite") };
    const { defaults = {} } = await api.storage.local.get("defaults");
    // С access (v2) храним пару {name, access} — основной ВЕБ-ДОСТУП сайта;
    // без него — прежней строкой-именем (v1), чтобы старый дефолт не ломать.
    if (name) defaults[host] = access ? { name, access } : name;
    else delete defaults[host];
    await api.storage.local.set({ defaults });
    return { ok: true };
}

/// Строки «Для этого сайта» — то же, что попап собирает из `listFor`:
/// точные записи (иначе растянутые с родительского домена), у v2-карточки
/// каждый веб-доступ своей строкой, у карточки без веб-доступа — её
/// основной доступ. Меню значка в поле берёт строки отсюда, чтобы и оно
/// не завело второе правило сопоставления.
function siteRows(records, host) {
    const strong = exactFirst(records.filter((x) => x.match === 2), host)
        .sort((a, b) => a.name.localeCompare(b.name, "ru"));
    return strong.flatMap((r) => {
        if (!r.creds || !r.creds.length) {
            return [{ name: r.name, access: undefined, username: r.username || "", tier: r.tier }];
        }
        const web = webCreds(r, host);
        const rows = web.length ? web : [r.creds.find((c) => c.id === r.primary) || r.creds[0]];
        return rows.map((c) => ({ name: r.name, access: c.id, username: c.username || "", tier: c.tier }));
    });
}

// ── работа на странице ──────────────────────────────────────────────────

// Выполняется НА СТРАНИЦЕ. Значения приходят аргументами и нигде,
// кроме полей формы, не оседают.
//
// Одна работа на всё: разведка, заполнение и отправка. `null` вместо
// значения значит «не трогать, только посмотри». Двумя работами поля
// искались бы дважды и могли разойтись — а от их совпадения зависит,
// тратить ли касание.
//
// Поля опознаются ПО ПРИЗНАКАМ, которые страница о себе сообщает
// (autocomplete, тип, имя, подпись), а не по месту в разметке. Прежняя
// эвристика «последнее текстовое перед паролем» на многошаговом входе
// (логин на одной странице, пароль на следующей) брала ПЕРВОЕ текстовое
// поле страницы — а это запросто строка поиска.
function actOnPage(username, secret, code, submit) {
    const visible = (el) =>
        el.getClientRects().length > 0 && !el.disabled && !el.readOnly;
    const set = (el, v) => {
        // Сеттер прототипа: React и подобные не видят прямое el.value.
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, v);
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
    };
    // Всё, что страница говорит о поле: свои атрибуты, подпись рядом.
    // Сайты пишут признак где угодно — смотрим везде сразу.
    const about = (el) => [
        el.getAttribute("autocomplete"), el.name, el.id, el.placeholder,
        el.getAttribute("aria-label"), el.className,
        (el.labels && el.labels[0] && el.labels[0].textContent) || "",
    ].join(" ").toLowerCase();

    const pass = [...document.querySelectorAll('input[type="password"]')].filter(visible)[0];
    const scope = (pass && pass.form) || document;
    const SEARCH = /search|поиск|query|find/;
    const isSearch = (el) => el.type === "search" ||
        (el.getAttribute("role") || "") === "searchbox" || SEARCH.test(about(el));
    const texts = [...scope.querySelectorAll(
        'input[type="text"], input[type="email"], input[type="tel"], input:not([type])')]
        .filter(visible).filter((el) => !isSearch(el));

    const OTP = /one-time-code|otp|totp|2fa|twofactor|two-factor|authcode|verif|код/;
    const USER = /username|email|login|user|phone|tel|логин|почт|пользовател|телефон|домен/;
    const otp = texts.find((el) => OTP.test(about(el)));
    // Логин: сперва по признакам, иначе прежним способом — последнее
    // текстовое ПЕРЕД полем пароля. Второй ход оставлен для старых форм,
    // где признаков нет вовсе; он помечается `guessed`, и автоматически
    // такому полю мы не доверяем.
    // Из опознанных по признакам — ближайшее ПЕРЕД паролем: на странице
    // бывает несколько «user»-полей (регистрация рядом, фильтр в шапке),
    // а логин формы входа стоит прямо над её паролем.
    const named = texts.filter((el) => el !== otp && USER.test(about(el)));
    const before = (el) => !!pass &&
        !!(pass.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_PRECEDING);
    let user = [...named].reverse().find(before) || named[0];
    let guessed = false;
    if (!user && pass) {
        user = [...texts].reverse().find((el) => el !== otp &&
            (pass.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_PRECEDING));
        guessed = !!user;
    }

    // «Занято» — по каждому полю отдельно: страницы часто помнят логин и
    // оставляют пустым только пароль. Общий признак «в форме что-то
    // есть» выключал бы автозаполнение как раз там, где оно нужнее всего.
    const busy = {
        user: !!(user && user.value),
        pass: !!(pass && pass.value),
        otp: !!(otp && otp.value),
    };
    if (user && username != null) set(user, username);
    if (pass && secret != null) set(pass, secret);
    if (otp && code != null) set(otp, code);

    let sent = false;
    const target = pass || otp || user;
    if (submit && target) {
        const VERB = /войти|вход|далее|продолж|next|sign\s*in|log\s*in|continue|submit/i;
        const form = target.form;
        // Сначала кнопка: у половины страниц вход висит обработчиком на
        // ней, и form.submit() такой обработчик обходит стороной — форма
        // уходит пустым POST.
        const btn = form && [...form.querySelectorAll('button, input[type="submit"]')]
            .filter((b) => b.type !== "button" && b.type !== "reset" && visible(b))[0];
        // Форма без настоящей кнопки (вход нарисован на div со своим
        // обработчиком — так делает, например, OWA) или входа без формы
        // вовсе: ищем то, что называет себя входом словами.
        // Кнопка — это короткая надпись, а не контейнер: окно входа
        // Proxmox начинается словами «Proxmox VE Login», и прежний поиск
        // «первое, чей текст начинается со слова входа» жал на всё окно
        // (автовход молча не срабатывал). Контейнер полей — не кнопка;
        // из коротких надписей сперва настоящие кнопки, потом ссылки.
        // Кнопка входа стоит ПОСЛЕ полей; надпись над ними («Sign in to
        // Outlook») — заголовок, не кнопка.
        const rank = (b) =>
            ((target.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) ? 0 : 10) +
            (b.matches('button, [role="button"], input[type="submit"]') ? 0
                : (b.tagName === "A" || b.hasAttribute("onclick")) ? 1 : 2);
        const worded = [...(form || document)
            .querySelectorAll('button, [role="button"], [onclick], a, div, span')]
            .filter(visible)
            .filter((b) => !b.contains(target))
            .filter((b) => {
                const w = (b.value || b.textContent || "").trim();
                return w.length <= 30 && VERB.test(w);
            })
            .sort((a, b) => rank(a) - rank(b))[0];
        if (btn) { btn.click(); sent = true; }
        else if (worded) { worded.click(); sent = true; }
        else if (form && form.requestSubmit) { form.requestSubmit(); sent = true; }
        else if (form) { form.submit(); sent = true; }
    }
    return { user: !!user, pass: !!pass, otp: !!otp, guessed, busy, sent };
}

/// Запустить работу на странице. Только в главном кадре: форма входа во
/// вложенном кадре нам не видна, и это честнее, чем стрелять по всем
/// кадрам сразу (в чужой рекламный iframe секрет уехать не должен).
async function onPage(tabId, args) {
    try {
        const [res] = await api.scripting.executeScript({
            target: { tabId }, func: actOnPage, args,
        });
        return res && res.result;
    } catch (e) {
        return null;
    }
}

const LOOK = [null, null, null, false]; // разведка: ничего не трогать

async function fill(tabId, name, access, host) {
    // Поля ищем ДО выдачи. Раньше порядок был обратный, и на странице без
    // формы входа критичная запись сжигала PIN и касание впустую — отказ
    // «на странице нет полей входа» человек получал уже ПОСЛЕ пальца.
    const probe = await onPage(tabId, LOOK);
    if (!probe) return { ok: false, error: tr("bgPageBlocked") };
    if (!probe.user && !probe.pass) {
        return { ok: false, error: tr("bgNoFieldsCopy") };
    }
    // prompt: PIN для критичной записи спросит ДЕМОН нативным диалогом —
    // в браузер PIN не заходит вообще, попап его даже не видит. `access`
    // (v2) уводит выдачу к выбранному веб-доступу; попап его и считает.
    // Без access у v2-карточки служба сама берёт основной доступ, а логин
    // возвращает вместе с секретом — им поле и заполняем.
    const r = await ask({ action: "get", name, prompt: true, access });
    if (!r.ok) return r;
    const f = await onPage(tabId, [r.username ?? "", r.value, null, false]);
    await rememberFilled(tabId, host, r.value);
    r.value = null; // секрет дальше не нужен
    if (!f || (!f.user && !f.pass)) return { ok: false, error: tr("bgFieldsGone") };
    return { ok: true, filled: f };
}

// ── автозаполнение при загрузке ─────────────────────────────────────────

// Что уже заполняли: ключ «вкладка|хост|шаг». Держит от повтора на
// редиректе и — главное — от второго автовхода: на неверном пароле цикл
// «вошли — отказ — снова вошли» это перебор, за который учётную запись
// запирают. Шаг в ключе нужен многошаговому входу: после логина на той
// же вкладке и том же хосте идёт ещё пароль.
const filled = new Map();

const REFILL_AFTER_MS = 10000;
const MAX_FILL_TRIES = 3;

function mayFill(key) {
    const e = filled.get(key);
    if (!e) return true;
    if (e.tries >= MAX_FILL_TRIES) return false;
    return Date.now() - e.at >= REFILL_AFTER_MS;
}

function markFilled(key) {
    const e = filled.get(key);
    filled.set(key, { at: Date.now(), tries: (e ? e.tries : 0) + 1 });
}

const retried = new Map();
const RETRY_MS = 1200;
const MAX_RETRIES = 3;

api.tabs.onRemoved.addListener((tabId) => {
    for (const k of [...filled.keys()]) {
        if (k.startsWith(tabId + "|")) filled.delete(k);
    }
    for (const k of [...retried.keys()]) {
        if (k.startsWith(tabId + "|")) retried.delete(k);
    }
    returning.delete(tabId);
    dropSave(tabId);
    for (const k of [...filledPrint.keys()]) {
        if (k.startsWith(tabId + "|")) filledPrint.delete(k);
    }
});

api.tabs.onUpdated.addListener((tabId, info, tab) => {
    if (info.status !== "complete" || !tab || !tab.url) return;
    autofill(tabId, tab.url);
});

/// Автовход отправляет пароль без человека. По открытому http это значит
/// отдать его сети — на чужой стороне так нельзя. В своей сети (10.x,
/// 192.168.x, 172.16–31.x, localhost, *.local, имя без точки) слушать
/// некому, и домашняя админка без https — обычное дело.
function safeToSubmit(u) {
    return u.protocol === "https:" || localHost(u.hostname);
}

/// Что автозаполнение сделало на этой вкладке — попапу, чтобы человеку
/// не приходилось гадать. Молчаливый отказ сам по себе баг: галочка
/// стоит, ничего не происходит, и понять, кто виноват, нельзя.
async function note(tabId, host, why) {
    try {
        await api.storage.session.set({ ["tab" + tabId]: { host, why } });
    } catch (e) { /* объяснение — удобство, не функция */ }
}

/// Веб-доступы мультидоступной (v2) карточки — те, чей секрет кладут в
/// форму входа на сайте. `kind==='web'` — прямо он; иначе доступ с паролем
/// (`auth` включает 'pass'), лишь бы не чистый ssh: пароль от ssh в
/// веб-форму не льём. Пусто — карточка плоская (v1, creds нет) либо у неё
/// вовсе нет веб-доступа (только ssh/rdp/smb).
///
/// `host` — сайт открытой страницы. Доступ со СВОИМ адресом на другом
/// хосте — про другой вход: у карточки Git-сервера рядом с веб-логином живёт
/// db root@192.0.2.20, и на git.example.net он всплывал строкой
/// «root», а пароль от базы мог уехать в форму сайта. Без своего адреса
/// доступ берёт адрес карточки (vault.rs, Access.addr) — он и сопоставлен.
function webCreds(rec, host) {
    if (!rec.creds || !rec.creds.length) return [];
    return rec.creds.filter((c) =>
        (c.kind === "web" || ((c.auth || []).includes("pass") && c.kind !== "ssh")) &&
        !(host && c.addr && matchKind(host, hostOf(c.addr)) === 0));
}

async function autofill(tabId, url) {
    const { autofillOn = false } = await api.storage.local.get("autofillOn");
    if (!autofillOn) return;

    let u;
    try { u = new URL(url); } catch (e) { return; }
    if (u.protocol !== "https:" && u.protocol !== "http:") return;
    const host = u.hostname.toLowerCase();

    if (!(await unlockedNow())) return note(tabId, host, tr("whyLocked"));

    // Быстрый отказ по кэшу хостов: на сайте, которого в волте нет, мы
    // демона не тревожим вовсе — иначе простое чтение почты считалось бы
    // работой с секретами и сбрасывало счётчик простоя.
    const { vaultNames = [] } = await api.storage.session.get("vaultNames");
    if (vaultNames.length && !vaultNames.some((n) => matchKind(host, n) === 2)) return;

    const r = await listFor(host);
    if (!r.ok) return;
    const strong = exactFirst(r.records.filter((x) => x.match === 2), host);
    if (!strong.length) return;
    // Дефолт сайта: строка-имя (v1) или пара {name, access} — так человек
    // выбирает основной ВЕБ-ДОСТУП, когда у v2-карточки логинов несколько.
    const def = r.def;
    const defName = def && typeof def === "object" ? def.name : (def || "");
    // Записей несколько — подставляем только ту, что человек сам назначил
    // основной для этого сайта. Угадывать за него нельзя: вход в панель
    // под чужой учёткой это отказ в доступе, а иногда и блокировка.
    const rec = strong.length === 1 ? strong[0] : strong.find((x) => x.name === defName);
    if (!rec) {
        return note(tabId, host, tr("whyManyRecords", strong.length));
    }

    // Мультидоступная (v2) карточка: в веб-форму кладём ВЕБ-доступ, а не
    // пустое плоское поле карточки. У v1-записи creds нет — cred остаётся
    // null, и ниже всё идёт ровно как раньше.
    let cred = null;
    if (rec.creds && rec.creds.length) {
        const web = webCreds(rec, host);
        if (!web.length) {
            return note(tabId, host, tr("whyNoWeb"));
        }
        if (web.length === 1) {
            cred = web[0];
        } else {
            // Сначала отсеиваем по ПОРТУ страницы. На одном хосте живут
            // разные сервисы со своими логинами (Plesk на 8443, сайт на
            // 443), и по имени хоста они неразличимы — без этого человек
            // выбирал бы логин заново на каждой второй странице.
            const pagePort = u.port || (u.protocol === "https:" ? "443" : "80");
            const byPort = web.filter((c) => portOf(c.addr, "") === pagePort);
            // Порт назвал ровно одного — это и есть ответ, спрашивать не о
            // чем: у остальных порт ДРУГОЙ, то есть они про другой сервис.
            const pool = byPort.length ? byPort : web;
            if (pool.length === 1) {
                cred = pool[0];
            } else {
            // Логинов всё ещё несколько: берём тот, что человек назначил
            // основным для сайта (пер-хостовый дефолт, расширенный до
            // доступа). Нет выбора — не гадаем, как и с несколькими
            // записями: чужой логин это отказ в доступе или блокировка.
            const defAccess = def && typeof def === "object" && def.name === rec.name
                ? def.access : "";
            cred = pool.find((c) => c.id === defAccess);
            if (!cred) {
                return note(tabId, host, tr("whyManyLogins", pool.length));
            }
            }
        }
    }

    const probe = await onPage(tabId, LOOK);
    if (!probe) return note(tabId, host, tr("bgPageBlocked"));

    const { autologinOn = false } = await api.storage.local.get("autologinOn");
    const canSubmit = autologinOn && safeToSubmit(u);
    // Логин и уровень — у ВЫБРАННОГО доступа (v2), иначе плоские (v1). Секрет
    // тоже просим по доступу: `access` уводит get службы к нужному логину;
    // undefined (v1) на границе JSON отпадает, служба читает плоско.
    const login = cred ? (cred.username || "") : (rec.username || "");
    const tier = cred ? cred.tier : rec.tier;
    const access = cred ? cred.id : undefined;

    // ── шаг «пароль»: логин и пароль на одной странице ───────────────
    if (probe.pass) {
        // Поля нашлись — перепроверять больше нечего.
        retried.delete(tabId + "|" + host);
        if (probe.busy.pass) return note(tabId, host, tr("whyPassBusy"));
        const key = tabId + "|" + host + "|pass";
        if (!mayFill(key)) return;
        // Критичная запись просит PIN и касание на КАЖДУЮ выдачу.
        // Спрашивать их самим, без человека, на каждой загрузке страницы
        // нельзя: так приучают жать «ок» вслепую, и касание перестаёт
        // что-либо значить. Логин — метаданные, не секрет: его кладём,
        // пароль остаётся за кнопкой в попапе.
        if (tier === "crit") {
            // Человек нажал «Вернуться» — это его осознанный запрос, и
            // PIN с касанием он ждёт. Выдаём критичную ПОЛНОСТЬЮ: служба
            // поднимет наш пин-пад и попросит касание, пароль встанет и
            // (если разрешён автовход) форма отправится.
            if (returning.has(tabId)) {
                returning.delete(tabId);
                const g = await ask({ action: "get", name: rec.name, prompt: true, access });
                if (g.ok) {
                    markFilled(key);
                    await rememberFilled(tabId, host, g.value);
                    await onPage(tabId, [login || g.username || "", g.value, null, canSubmit]);
                    g.value = null;
                    return note(tabId, host, tr("whyCritReturn"));
                }
                // Отказ/отмена — падаем на обычный путь (только логин).
            }
            markFilled(key);
            if (login && !probe.busy.user) await onPage(tabId, [login, null, null, false]);
            return note(tabId, host, tr("whyCritLogin"));
        }
        // prompt не ставим нарочно: молчаливый путь не поднимает диалогов.
        const g = await ask({ action: "get", name: rec.name, access });
        if (!g.ok) return note(tabId, host, g.error || tr("whyNoSecret"));
        markFilled(key);
        // Отпечаток — ДО отправки: автовход жмёт «Войти», и плашка
        // «сохранить?» спросит о только что поставленном нами же пароле.
        await rememberFilled(tabId, host, g.value);
        const f = await onPage(tabId,
            [probe.busy.user ? null : login, g.value, null, canSubmit]);
        g.value = null;
        if (!f) return note(tabId, host, tr("bgPageBlocked"));
        return note(tabId, host, tr(f.sent ? "whySignedIn" : "whyFilledBoth"));
    }

    // ── шаг «код 2FA» ────────────────────────────────────────────────
    if (probe.otp && !probe.user) {
        return note(tabId, host, tr("whyOtp"));
    }

    // ── шаг «логин»: первый экран двухшагового входа ─────────────────
    // Поле должно быть опознано ПО ПРИЗНАКАМ. Угаданному не доверяем:
    // без поля пароля рядом «первое текстовое поле» — это запросто
    // строка поиска, и логин уехал бы туда.
    if (probe.user && !probe.guessed) {
        retried.delete(tabId + "|" + host);
        if (probe.busy.user) return note(tabId, host, tr("whyUserBusy"));
        if (!login) return note(tabId, host, tr("whyNoLogin"));
        const key = tabId + "|" + host + "|user";
        if (!mayFill(key)) return;
        markFilled(key);
        const f = await onPage(tabId, [login, null, null, canSubmit]);
        if (!f) return note(tabId, host, tr("bgPageBlocked"));
        return note(tabId, host, tr(f.sent ? "whyLoginSent" : "whyLoginFilled"));
    }

    const rk = tabId + "|" + host;
    const n = retried.get(rk) || 0;
    if (n < MAX_RETRIES) {
        retried.set(rk, n + 1);
        setTimeout(() => autofill(tabId, url), RETRY_MS);
        // Молчать нельзя: попап — единственное место, где видно, что
        // происходит, и тишина там читается как «сломалось».
        return note(tabId, host, tr("whyWaiting"));
    }
    retried.delete(rk);
    return note(tabId, host, tr("whyNoFields"));
}

// ── генератор паролей ───────────────────────────────────────────────────

/// Алфавит генератора. Символы — без кавычек, обратной косой и пробела:
/// капризные формы режут их молча или ломаются на экранировании, и
/// человек узнаёт об этом только при следующем входе.
const GEN_LOWER = "abcdefghijkmnopqrstuvwxyz";
const GEN_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const GEN_DIGIT = "23456789";
const GEN_SYMBOL = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
const GEN_LEN = 20;

/// Пароль из `crypto.getRandomValues`, равномерно по алфавиту.
///
/// Равномерность — отбрасыванием: байт выше последнего полного круга
/// алфавита выбрасываем, иначе `% n` чаще давал бы первые буквы. Каждого
/// класса (строчные, заглавные, цифры, символы) хотя бы по одному: формы
/// с правилом «нужна цифра» иначе изредка отвергали бы пароль, и человек
/// не понял бы, почему. Похожие знаки (l/1, O/0, I) убраны — пароль
/// иногда приходится перепечатать глазами с экрана.
function genPassword(len = GEN_LEN) {
    const all = GEN_LOWER + GEN_UPPER + GEN_DIGIT + GEN_SYMBOL;
    const cap = 256 - (256 % all.length);
    const classes = [GEN_LOWER, GEN_UPPER, GEN_DIGIT, GEN_SYMBOL];
    for (;;) {
        const out = [];
        while (out.length < len) {
            const buf = crypto.getRandomValues(new Uint8Array(len * 2));
            for (const b of buf) {
                if (b < cap && out.length < len) out.push(all[b % all.length]);
            }
            buf.fill(0);
        }
        const pw = out.join("");
        out.fill("");
        if (classes.every((c) => [...pw].some((ch) => c.includes(ch)))) return pw;
    }
}

/// Работа НА СТРАНИЦЕ (попап, «Придумать пароль»): положить пароль в поля
/// НОВОГО пароля и в «повтор», если он есть. В поле входа придуманный
/// пароль не кладём: там он бессмыслен и затёр бы введённое человеком.
///
/// Новый пароль — `autocomplete="new-password"`; без него — форма с двумя
/// и более полями пароля (регистрация или смена: «новый» + «повтор»,
/// иногда ещё «текущий» первым). Признаки те же, что у значка в поле
/// (inline.js): функция уходит на страницу целиком и общих помощников
/// иметь не может.
function putNewPassword(pw) {
    const visible = (el) => el.getClientRects().length > 0 && !el.disabled && !el.readOnly;
    const set = (el, v) => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, v);
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
    };
    const passes = [...document.querySelectorAll('input[type="password"]')].filter(visible);
    const ac = (el) => (el.getAttribute("autocomplete") || "").toLowerCase();
    let targets = passes.filter((p) => ac(p).includes("new-password"));
    if (!targets.length) {
        for (const p of passes) {
            const same = passes.filter((q) => q.form === p.form);
            if (same.length < 2) continue;
            // Три поля — «текущий, новый, повтор»: текущий не трогаем.
            targets = same.length >= 3 && !ac(same[0]).includes("new")
                ? same.slice(1) : same;
            break;
        }
    }
    let username = "";
    if (targets.length) {
        const scope = targets[0].form || document;
        const user = [...scope.querySelectorAll(
            'input[type="email"], input[type="text"], input:not([type])')]
            .filter(visible)
            .filter((el) => targets[0].compareDocumentPosition(el) & Node.DOCUMENT_POSITION_PRECEDING)
            .pop();
        username = (user && user.value) || "";
    }
    for (const t of targets) set(t, pw);
    return { filled: targets.length, username };
}


const pendingSave = new Map(); // tabId → {host, url, username, secret, kind, name, access, timer}
const SAVE_TTL_MS = 3 * 60 * 1000;
/// «Не сейчас» на этой вкладке и сайте — молчим до закрытия вкладки:
/// придуманный пароль спросили сразу, отказ — повторной отправкой формы
/// с тем же паролем переспрашивать незачем.
const saveDeclined = new Set(); // "tabId|host"

function dropSave(tabId) {
    const p = pendingSave.get(tabId);
    if (!p) return;
    clearTimeout(p.timer);
    p.secret = null;
    pendingSave.delete(tabId);
}

/// Отпечатки паролей, которые поставили МЫ (автозаполнение, «Вставить»,
/// меню значка): «вкладка|хост» → sha256(соль ‖ пароль). Сам пароль не
/// храним. Нужен, чтобы после входа нашим же паролем не спрашивать
/// «сохранить?» и не тянуть секрет из службы ради сравнения. Соль живёт,
/// пока жив фон: отпечаток вне этой памяти ничего не значит.
const filledPrint = new Map();
const PRINT_SALT = crypto.getRandomValues(new Uint8Array(16));

async function printOf(s) {
    const body = new TextEncoder().encode(String(s));
    const buf = new Uint8Array(PRINT_SALT.length + body.length);
    buf.set(PRINT_SALT);
    buf.set(body, PRINT_SALT.length);
    const h = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
    buf.fill(0);
    body.fill(0);
    return [...h].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function rememberFilled(tabId, host, secret) {
    if (!host || !secret) return;
    try { filledPrint.set(tabId + "|" + host, await printOf(secret)); }
    catch (e) { /* без отпечатка сравним через службу */ }
}

/// Решить, предлагать ли сохранить, и запомнить предложение.
///
/// * записи для сайта нет (или нет записи с этим логином) → «Сохранить»;
/// * есть обычная с этим логином и пароль другой → «Обновить пароль»;
/// * пароль тот же, или запись критичная, или выбор неоднозначен → молчим.
///
/// Критичные не трогаем вовсе: их пароль меняют в окне xFloat, с PIN и
/// касанием, а не плашкой на чужой странице. Сравнение с обычной записью —
/// молчаливым `get` (без PIN), тем же, каким автозаполнение берёт её
/// пароль при загрузке; если пароль ставили мы — по отпечатку, без службы.
async function offerSave(tabId, url, username, secret) {
    username = String(username || "").trim();
    if (!secret || typeof secret !== "string" || secret.length > 4096) return { ok: true, offer: null };
    const { saveOfferOn = true } = await api.storage.local.get("saveOfferOn");
    if (!saveOfferOn) return { ok: true, offer: null };
    let u;
    try { u = new URL(url); } catch (e) { return { ok: true, offer: null }; }
    if (u.protocol !== "https:" && u.protocol !== "http:") return { ok: true, offer: null };
    const host = u.hostname.toLowerCase();
    if (saveDeclined.has(tabId + "|" + host)) return { ok: true, offer: null };

    const fp = filledPrint.get(tabId + "|" + host);
    if (fp && fp === await printOf(secret)) return { ok: true, offer: null };
    if (!(await unlockedNow())) return { ok: true, offer: null };

    const r = await listFor(host);
    if (!r.ok) return { ok: true, offer: null };
    const rows = siteRows(r.records, host);
    const lc = username.toLowerCase();
    // Имя новой записи — хост сайта; занято — хост с логином; занято и
    // это — пусто (сохранять тогда в окне xFloat, имя выберет человек).
    const taken = new Set(r.records.map((x) => x.name));
    const freeName = [host, username ? `${host} · ${username}` : ""]
        .find((n) => n && !taken.has(n)) || "";
    // Без логина (второй шаг входа, смена пароля) речь о единственной
    // строке сайта; с логином — о строках с ним.
    const mine = lc ? rows.filter((t) => t.username.toLowerCase() === lc) : rows;

    let offer = null;
    if (!mine.length) {
        // Нет строки с этим логином. Без логина и при нескольких строках
        // сайта это не «новый вход», а «не знаем, чей» — молчим.
        if (!lc && rows.length) return { ok: true, offer: null };
        if (!freeName) return { ok: true, offer: null };
        offer = { kind: "new", host, username, name: freeName };
    } else {
        if (mine.some((t) => t.tier === "crit")) return { ok: true, offer: null };
        if (mine.length > 1) return { ok: true, offer: null };
        const t = mine[0];
        const g = await ask({ action: "get", name: t.name, access: t.access });
        if (!g || !g.ok) return { ok: true, offer: null };
        const same = g.value === secret;
        g.value = null;
        if (same) return { ok: true, offer: null };
        offer = { kind: "update", host, username: username || t.username,
                  name: t.name, access: t.access,
                  // «Сохранить» рядом с «Обновить»: другой вход на тот же
                  // сайт. Имя — как у новой записи.
                  newName: freeName };
    }

    dropSave(tabId);
    const timer = setTimeout(() => dropSave(tabId), SAVE_TTL_MS);
    pendingSave.set(tabId, { ...offer, url: u.origin, secret, timer });
    return { ok: true, offer: { kind: offer.kind, host, username: offer.username, name: offer.name } };
}

/// Что показать на (новой) странице этой вкладки: метаданные, без пароля.
function savePending(tabId) {
    const p = pendingSave.get(tabId);
    if (!p) return { ok: true, offer: null };
    return { ok: true, offer: { kind: p.kind, host: p.host, username: p.username, name: p.name } };
}

async function saveAnswer(tabId, answer) {
    const p = pendingSave.get(tabId);
    if (!p) return { ok: false, error: tr("bgSaveStale") };
    if (answer !== "new" && answer !== "update") {
        saveDeclined.add(tabId + "|" + p.host);
        dropSave(tabId);
        return { ok: true };
    }
    const req = answer === "update" && p.kind === "update"
        ? { action: "ext_save", mode: "update", host: p.host, url: p.url,
            name: p.name, access: p.access, username: p.username, secret: p.secret }
        : { action: "ext_save", mode: "new", host: p.host, url: p.url,
            name: p.kind === "update" ? p.newName : p.name, username: p.username, secret: p.secret };
    dropSave(tabId);
    if (!req.name) return { ok: false, error: tr("bgSaveNameTaken") };
    const r = await ask(req);
    req.secret = null;
    if (r && r.ok) {
        // Прежний отпечаток (если пароль на этой вкладке ставили мы) больше
        // не верен: в записи теперь новый.
        filledPrint.delete(tabId + "|" + p.host);
        return { ok: true, saved: answer };
    }
    // Служба без `ext_save` отвечает отказом «не тот клиент» — для человека
    // это «служба ещё не умеет», а не «мост сломан».
    if (r && (r.code === "e_peer_denied" || /неизвестн|unknown/i.test(r.error || ""))) {
        return { ok: false, error: tr("bgSaveUnsupported") };
    }
    return { ok: false, error: (r && r.error) || tr("bgSaveFailed") };
}

// ── значок в полях (inline.js) ──────────────────────────────────────────

/// Хост страницы, с которой пришло сообщение. Только главный кадр: и
/// заполнение (`onPage`) работает только в нём.
function senderHost(sender) {
    if (!sender || !sender.tab || sender.frameId !== 0) return "";
    try {
        const u = new URL(sender.url || sender.tab.url);
        if (u.protocol !== "https:" && u.protocol !== "http:") return "";
        return u.hostname.toLowerCase();
    } catch (e) { return ""; }
}

/// Состояние для значка — БЕЗ запроса списка у службы. Значок рисуется на
/// каждой странице с полем пароля, а `list` служба считает работой с
/// секретами (сбрасывает счётчик простоя), как и автозаполнение. Хватает
/// кэша хостов: `known` — есть ли запись для сайта; null — кэша ещё нет.
async function inlineState(sender) {
    const host = senderHost(sender);
    const { inlineOn = true } = await api.storage.local.get("inlineOn");
    let look = null;
    try { look = (await api.storage.session.get("look")).look || null; } catch (e) { /* без темы */ }
    if (!host || !inlineOn) return { ok: true, on: false };
    const st = (await unlockedNow()) ? "unlocked" : state.state;
    const { vaultNames = [] } = await api.storage.session.get("vaultNames");
    const known = vaultNames.length ? vaultNames.some((n) => matchKind(host, n) === 2) : null;
    return { ok: true, on: true, state: st, known, look };
}

/// Строки меню. Здесь список у службы спрашиваем: меню открыл человек.
async function inlineList(sender) {
    const host = senderHost(sender);
    if (!host) return { ok: false, error: tr("bgNotSite") };
    if (!(await unlockedNow())) return { ok: true, state: state.state, rows: [] };
    const r = await listFor(host);
    if (!r.ok) return r;
    return { ok: true, state: "unlocked", rows: siteRows(r.records, host) };
}

// ── запросы от попапа ───────────────────────────────────────────────────

/// WebAuthn: страница просит завести/предъявить пасскей, а держит его наш
/// вольт. Ходит сюда через мост (webauthn-cs.js). Ключевое правило —
/// НЕ ЛОМАТЬ чужое: `pick` возвращает пусто, если у вольта пасскея для
/// сайта нет, и страница отдаёт вызов родному WebAuthn (аппаратный ключ).
async function webauthn(kind, p) {
    // Поднять окно приложения — до gate разблокировки: страница просит
    // именно когда волт заперт, чтобы человек увидел пин-пад.
    if (kind === "wake") return ask({ action: "wake" });
    if (!(await unlockedNow())) {
        if (kind === "mayCreate") {
            const { passkeyCreateOn = false } =
                await api.storage.local.get("passkeyCreateOn");
            return { ok: false, locked: passkeyCreateOn === true };
        }
        if (kind === "pick") return { name: "" };
        return { error: tr("vaultLocked") };
    }
    switch (kind) {
        // Есть ли у вольта пасскей для этого сайта? Возвращаем имя записи
        // (по нему потом подпишем). Совпадение — по адресу записи с rpId.
        case "pick": {
            const r = await ask({ action: "pk_list", rpid: p.rpId || "" });
            const keys = (r && r.ok && r.keys) || [];
            if (!keys.length) return { name: "" };
            // Сайт прислал allowCredentials — по спеке подписывать можно
            // ТОЛЬКО ключ из списка. Раньше брался первый по rpid, и при
            // двух пасскеях на сайт (admin и user) подпись
            // «не тем» сервер честно отвергал «Unknown credential ID».
            const allow = Array.isArray(p.allow) ? p.allow : [];
            if (allow.length) {
                const hit = keys.find((k) => k.cred_id && allow.includes(k.cred_id));
                return { name: hit ? hit.name : "" };
            }
            // Discoverable (списка нет): один — берём; несколько — первый
            // по rpid (выбор аккаунта — следующий шаг, не сегодняшний).
            return { name: keys[0].name };
        }
        // Подпись входа: служба достаёт ключ (критичный — PIN и касание)
        // и подписывает authData‖clientDataHash.
        case "get": {
            const r = await ask({ action: "pk_get", name: p.name, client_hash: p.hash, prompt: true });
            if (!r || !r.ok) return { error: (r && r.error) || tr("bgWaSignFailed") };
            return r;
        }
        case "mayCreate": {
            const { passkeyCreateOn = false } = await api.storage.local.get("passkeyCreateOn");
            return { ok: passkeyCreateOn === true };
        }
        case "create": {
            const r = await ask({ action: "pk_create", rpid: p.rpid,
                user_name: p.user_name, user_id: p.user_id });
            if (!r || !r.ok) return { error: (r && r.error) || tr("bgWaCreateFailed") };
            return r;
        }
        default: return { error: tr("bgWaUnknown") };
    }
}

/// «Открыть все» из меню значка: попап с поиском по всему Vault. Браузер
/// может не пустить — Firefox открывает попап только из жеста в самом
/// расширении; тогда меню подскажет нажать значок на панели.
async function openPopup() {
    try {
        await api.action.openPopup();
        return { ok: true };
    } catch (e) {
        return { ok: false, error: tr("clickToolbarIcon") };
    }
}

/// «Придумать пароль» из попапа. Поля нового пароля есть — кладём туда и
/// сразу предлагаем сохранить (плашку покажет inline.js на странице).
/// Нет — отдаём пароль попапу: показать и дать скопировать.
async function genFill(tabId) {
    let pw = genPassword();
    let res = null;
    try {
        const [r] = await api.scripting.executeScript({ target: { tabId }, func: putNewPassword, args: [pw] });
        res = r && r.result;
    } catch (e) { /* страница не пускает — покажем пароль в попапе */ }
    if (!res || !res.filled) return { ok: true, filled: 0, password: pw };
    let url = "";
    try { url = (await api.tabs.get(tabId)).url || ""; } catch (e) { /* без адреса не предложим */ }
    const o = await offerSave(tabId, url, res.username, pw);
    pw = null;
    if (o.offer) {
        try { await api.tabs.sendMessage(tabId, { cmd: "xfloatSave" }, { frameId: 0 }); }
        catch (e) { /* значка на странице нет — предложение подождёт отправки формы */ }
    }
    return { ok: true, filled: res.filled };
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    (async () => {
        switch (msg.cmd) {
            case "state": return { ok: true, state, fresh: await ask({ action: "status" }) };
            case "list": return listFor(msg.host || "");
            case "unlock": return ask({ action: "unlock", prompt: true });
            case "lock": return ask({ action: "lock" });
            case "fill": return fill(msg.tabId, msg.name, msg.access, msg.host);
            // Придумать пароль и положить в поля нового пароля открытой
            // вкладки. Полей нет — пароль возвращаем попапу показать.
            case "genFill": return genFill(msg.tabId);
            // ── от значка в полях (inline.js) ──
            // Вкладку и сайт берём у браузера (sender), а не из сообщения.
            case "inlineState": return inlineState(sender);
            case "inlineList": return inlineList(sender);
            case "inlineFill": {
                const host = senderHost(sender);
                if (!host) return { ok: false, error: tr("bgNotSite") };
                return fill(sender.tab.id, msg.name, msg.access, host);
            }
            case "inlineOpenAll": return openPopup();
            case "gen": return { ok: true, password: genPassword() };
            case "captured": {
                if (!senderHost(sender)) return { ok: true, offer: null };
                return offerSave(sender.tab.id, sender.url || sender.tab.url, msg.username, msg.password);
            }
            case "savePending": return sender.tab ? savePending(sender.tab.id) : { ok: true, offer: null };
            case "saveAnswer": return sender.tab ? saveAnswer(sender.tab.id, msg.answer) : { ok: false };
            // Копирование и код 2FA считает ДЕМОН: секрет в браузер не
            // заходит вовсе, а буфер он же и чистит через 25 секунд. `access`
            // (v2) выбирает доступ; для copy служба его чтит, для totp — пока
            // нет (код всегда у основного доступа), см. попап.
            case "copy": return ask({ action: "copy", name: msg.name, prompt: true, access: msg.access });
            case "totp": return ask({ action: "totp", name: msg.name, prompt: true, access: msg.access });
            case "setDefault": return setDefault(msg.host, msg.name, msg.access);
            case "why": return { ok: true, why: (await api.storage.session.get("tab" + msg.tabId))["tab" + msg.tabId] };
            case "back": return backList();
            case "backGo": return backGo(msg.url);
            case "backGoAll": return backGoAll();
            case "backDrop": return backDrop(msg.url);
            case "backClear": return backClear();
            case "wa": return webauthn(msg.kind, msg.payload);
            default: return { ok: false, error: tr("bgUnknownCmd") };
        }
    })().then(sendResponse);
    return true; // ответ будет асинхронно
});

api.alarms.onAlarm.addListener(async (a) => {
    if (a.name !== "poll" || port) return;
    const st = await ask({ action: "status" });
    if (st && st.state) setState(st);
});

connect();
