// Попап — форточка приложения: статус, записи текущего сайта, «Вставить».
// PIN здесь не вводится вовсе: его спрашивает демон нативным диалогом.
// Всё остальное — полный волт, настройки, добавление — дело приложения.
//
// Сопоставление сайта с записью попап НЕ считает: это делает фон и
// присылает готовую пометку `match`. Иначе правило жило бы в двух местах
// и однажды разошлось бы — показывали бы одно, подставляли другое.

const api = globalThis.browser ?? globalThis.chrome;
const $ = (id) => document.getElementById(id);
const bg = (msg) => api.runtime.sendMessage(msg);

/// Строка на языке браузера: _locales/<язык>/messages.json, по умолчанию
/// en. Ключа нет — показываем сам ключ: пустая кнопка хуже кривой.
const tr = (key, ...subs) => api.i18n.getMessage(key, subs.map(String)) || key;

/// Подписи разметки: data-i18n — текст, data-i18n-placeholder и
/// data-i18n-title — атрибуты. В popup.html лежит английский запасной
/// текст, чтобы страница читалась и без расширения (стенд).
function localize(root) {
    for (const el of root.querySelectorAll("[data-i18n]")) el.textContent = tr(el.dataset.i18n);
    for (const el of root.querySelectorAll("[data-i18n-placeholder]")) el.placeholder = tr(el.dataset.i18nPlaceholder);
    for (const el of root.querySelectorAll("[data-i18n-title]")) el.title = tr(el.dataset.i18nTitle);
}
const uiLang = (api.i18n.getUILanguage && api.i18n.getUILanguage()) || "en";
document.documentElement.lang = uiLang.toLowerCase().startsWith("ru") ? "ru" : "en";
localize(document);
// Шаблон строки живёт в <template>: querySelectorAll документа в него
// не заглядывает, переводим отдельно — один раз, до первого клона.
localize($("row-tpl").content);

let tab = null;
let host = "";
// Чем железка доказывает присутствие человека: touch | channel | none.
// Прежняя подсказка обещала касание всегда — на токене кнопки нет вовсе,
// и обещание было ложным ровно там, где цена лжи выше всего.
let proof = "touch";

// Весь волт и выбранная для сайта основная запись — держим здесь, чтобы
// поиск перерисовывал список, не тревожа демона на каждую букву.
let all = [];
let defName = "";
// Сырой дефолт сайта: строка-имя (v1) или пара {name, access} (v2, когда
// у карточки несколько веб-логинов). Держим оба вида, чтобы правильно
// подсветить «основную» именно у нужного доступа.
let defRaw = "";

// Сколько записей показываем без уточнения. Волт на сотню с лишним имён
// в попап не влезает, а прокрутка прячет то, что ниже, — поэтому длинный
// хвост честно заменён строкой «уточните поиск».
const LIMIT = 8;

// Акценты приложения — те же шесть кортежей, что в theme.dart:
// (основной, яркий, приглушённый). Нулевой не перечислен нарочно: это
// «родной акцент темы», он уже задан в CSS, и дублировать его здесь
// значило бы завести второе место правды на пустом месте.
const ACCENTS = {
    1: ["#81CBA5", "#A9E2C3", "#3D7059"],
    2: ["#7CBBE8", "#B4DAF7", "#356383"],
    3: ["#A6CE6B", "#C8E698", "#5A7433"],
    4: ["#E9CB92", "#F8E4BC", "#A08758"],
    5: ["#9D8CF0", "#C3B7FA", "#544990"],
};

/// Подложка акцента: тот же цвет с прозрачностью, что и в приложении
/// (.13 на светлой теме, .14 на тёмной).
function wash(hex, light) {
    const n = parseInt(hex.slice(1), 16);
    const [r, g, b] = [(n >> 16) & 255, (n >> 8) & 255, n & 255];
    return `rgba(${r}, ${g}, ${b}, ${light ? 0.13 : 0.14})`;
}

/// Одеть попап так же, как одето приложение.
///
/// Служба отдаёт три местные настройки (тема, акцент, масштаб) — они не
/// ездят синком и принадлежат этой машине, а расширение на ней же и
/// живёт. Пока служба молчит, ничего не трогаем: попап остаётся на
/// системной теме, как и был.
function dress(look) {
    if (!look) return;
    const root = document.documentElement;
    const theme = look.theme === "paper" ? "paper" : "brass";
    root.setAttribute("data-theme", theme);
    root.style.setProperty("--scale", String(look.scale || 1));

    const a = ACCENTS[look.accent];
    if (a) {
        const [acc, hot, dim] = a;
        root.style.setProperty("--acc", acc);
        root.style.setProperty("--acc-hot", hot);
        root.style.setProperty("--acc-dim", dim);
        root.style.setProperty("--acc-wash", wash(acc, theme === "paper"));
    } else {
        // Нулевой акцент — родной для темы: снимаем свои переопределения
        // и отдаём цвет обратно таблице стилей.
        for (const v of ["--acc", "--acc-hot", "--acc-dim", "--acc-wash"]) {
            root.style.removeProperty(v);
        }
    }
}

function show(state, fresh) {
    const s = fresh && fresh.state ? fresh : state;
    const daemonDown = fresh && fresh.daemon === "down";
    dress(fresh && fresh.look);
    if (fresh && fresh.presence) proof = fresh.presence.proof || "touch";
    let text, cls;
    if (state.state === "no-host" && !fresh) {
        [text, cls] = [tr("stNoHost"), "err"];
    } else if (daemonDown) {
        [text, cls] = [tr("stDaemonDown"), "err"];
    } else if (s.state === "unlocked") {
        [text, cls] = [tr("stUnlocked", s.records), "ok"];
    } else if (s.present === false) {
        [text, cls] = [tr("stNoKey"), ""];
    } else {
        [text, cls] = [tr("stLocked"), "warn"];
    }
    $("status").textContent = text;
    $("dot").className = "dot " + cls;

    const unlocked = s.state === "unlocked" && !daemonDown;
    $("unlock-box").hidden = !(s.state === "locked" && s.present && !daemonDown);
    $("nokey-box").hidden = !(s.present === false && !daemonDown && state.state !== "no-host");
    $("vault-box").hidden = !unlocked;
    $("lock").hidden = !unlocked;
    if (unlocked) loadList();
}

// ── список ──────────────────────────────────────────────────────────────

const byName = (a, b) => a.name.localeCompare(b.name, uiLang);

/// Хост из адреса записи — тот же разбор, что в фоне. Держим копию, а не
/// импорт: попап и фон живут в разных контекстах расширения.
function hostOf(s) {
    if (!s) return "";
    s = String(s).trim().replace(/^[a-z]+:\/\//i, "");
    s = s.split("/")[0].split("?")[0];
    s = s.split("@").pop();
    s = s.split(":")[0];
    return s.replace(/^\./, "").toLowerCase();
}

/// Веб-доступы мультидоступной (v2) карточки — те, чей секрет кладут в
/// веб-форму. Как в фоне: kind==='web' либо доступ с паролем, но не ssh.
/// Пусто — карточка плоская (v1) или без веб-доступа.
///
/// Доступ со своим адресом на ДРУГОМ хосте (db на IP рядом с веб-логином)
/// для открытого сайта не веб-доступ — как в фоне. Родню по адресу
/// (поддомены) не отсекаем: решение «тот ли вход» — за `match` фона.
/// `here` — запись про открытый сайт; у прочих сайт другой, и сверять
/// их доступы с ним не с чем.
function webCreds(r, here) {
    if (!r.creds || !r.creds.length) return [];
    const other = (c) => {
        if (!here || !host || !c.addr) return false;
        const h = hostOf(c.addr);
        return !(h === host || host.endsWith("." + h) || h.endsWith("." + host));
    };
    return r.creds.filter((c) =>
        (c.kind === "web" || ((c.auth || []).includes("pass") && c.kind !== "ssh")) && !other(c));
}

/// Во что превращаем запись в списке. v1 — сама запись одной строкой. v2 —
/// её основной веб-доступ; для ТЕКУЩЕГО сайта (expand) — каждый веб-доступ
/// своей строкой, чтобы человек выбрал нужный логин. `access` уводит
/// fill/copy к этому доступу; `primary` нужно 2FA (см. row).
function targetsOf(r, expand) {
    if (!r.creds || !r.creds.length) {
        return [{ name: r.name, access: undefined, username: r.username,
                  tier: r.tier, totp: r.totp, auth: r.auth, primary: undefined }];
    }
    const web = webCreds(r, expand);
    const rows = expand && web.length > 1 ? web
        : web.length ? [web.find((c) => c.id === r.primary) || web[0]] : [];
    if (!rows.length) {
        // Веб-доступа нет (только ssh): показываем основной доступ ради
        // «Скопировать»; «Вставить» на веб-странице упрётся в «нет полей».
        const p = r.creds.find((c) => c.id === r.primary) || r.creds[0];
        return [{ name: r.name, access: p.id, username: p.username,
                  tier: p.tier, totp: p.totp, auth: p.auth, primary: r.primary }];
    }
    return rows.map((c) => ({ name: r.name, access: c.id, username: c.username,
        tier: c.tier, totp: c.totp, auth: c.auth, primary: r.primary }));
}

/// Назначен ли этот доступ основным для сайта. v1 — дефолт это имя-строка;
/// v2 — пара {name, access} у выбранного веб-доступа.
function isDefault(t) {
    if (t.access == null) return typeof defRaw !== "object" && defName === t.name;
    return defRaw && typeof defRaw === "object" &&
        defRaw.name === t.name && defRaw.access === t.access;
}

function row(t, into, pinnable) {
    const tpl = $("row-tpl").content.cloneNode(true);
    const item = tpl.querySelector("li");
    tpl.querySelector(".name").textContent = t.name;
    tpl.querySelector(".user").textContent = t.username || "";
    const tier = tpl.querySelector(".tier");
    const note = tpl.querySelector(".row-note");
    if (t.tier === "crit") {
        tier.classList.add("crit");
        tier.textContent = tr("tierCritShort");
        // Разбор по способу доказательства. Способов стало четыре, а
        // словарь остался на трёх: с кодом присутствия здесь выходило
        // «критичная: undefined». Незнакомый способ теперь не роняет
        // подсказку, а говорит хотя бы про PIN.
        tier.title = tr({
            touch: "tierCritTouch",
            channel: "tierCritChannel",
            totp: "tierCritTotp",
            none: "tierCritNone",
        }[proof] || "tierCritPin");
    } else {
        tier.title = tr("tierNormal");
    }

    const err = tpl.querySelector(".row-err");
    const ok = tpl.querySelector(".row-ok");
    const quiet = () => { err.hidden = true; ok.hidden = true; };
    // Пока демон поднимает диалог PIN, попап может закрыться — фон
    // доведёт дело до конца без него. Строка объясняет, чего ждём.
    const waiting = (on) => { note.hidden = !(on && t.tier === "crit"); };
    const fail = (m) => { ok.hidden = true; err.textContent = m; err.hidden = false; };
    const done = (m) => { err.hidden = true; ok.textContent = m; ok.hidden = false; };

    /// Один и тот же порядок на все кнопки: убрать прошлый ответ, сказать
    /// про ожидание, спросить фон, показать ответ.
    const act = (btn, msg, after) => btn.addEventListener("click", async () => {
        quiet();
        waiting(true);
        btn.disabled = true;
        const res = await bg(msg());
        btn.disabled = false;
        waiting(false);
        if (res && res.ok) after(res);
        else fail((res && res.error) || tr("failed"));
    });

    // Вставить/скопировать — по ВЫБРАННОМУ доступу: `access` уводит выдачу
    // к нужному веб-логину (у v1 он undefined, служба читает плоско).
    act(tpl.querySelector(".fill"),
        () => ({ cmd: "fill", tabId: tab.id, name: t.name, access: t.access, host }),
        () => window.close());

    // Запасной ход, когда поля на странице не нашлись: секрет считает
    // демон и кладёт в буфер сам — в браузер он не заходит.
    act(tpl.querySelector(".copy"),
        () => ({ cmd: "copy", name: t.name, access: t.access }),
        () => done(tr("copiedClears")));

    // Код 2FA показываем, когда есть семя (признак `totp` у доступа) или у
    // старой записи семенем служит сам секрет (метка `totp` в auth).
    // ВАЖНО: служба считает код от ОСНОВНОГО доступа карточки — по access
    // 2FA пока не расщепляет. Поэтому у НЕосновного веб-доступа v2 кнопку
    // не показываем: код был бы от чужого доступа, а это хуже отсутствия.
    const totp = tpl.querySelector(".totp");
    const totpTrusted = t.access == null || t.access === t.primary;
    if ((t.totp === true || (t.auth || []).includes("totp")) && totpTrusted) {
        totp.hidden = false;
        act(totp, () => ({ cmd: "totp", name: t.name, access: t.access }),
            (res) => done(tr("totpDone", res.code, res.left)));
    }

    // «Основная для сайта» имеет смысл только там, где есть из чего
    // выбирать: несколько записей на сайт или несколько веб-логинов у
    // карточки. С access пишем пару {name, access}, без — прежним именем.
    const pin = tpl.querySelector(".pin");
    if (pinnable) {
        const mine = isDefault(t);
        pin.hidden = false;
        pin.textContent = tr(mine ? "primaryUnset" : "primarySet");
        pin.classList.toggle("on", mine);
        pin.addEventListener("click", async () => {
            await bg({ cmd: "setDefault", host,
                       name: mine ? "" : t.name, access: mine ? undefined : t.access });
            loadList();
        });
    }

    into.appendChild(item);
}

async function loadList() {
    const r = await bg({ cmd: "list", host });
    if (!r || !r.ok) {
        const hereList = $("here-list");
        hereList.textContent = "";
        const li = document.createElement("li");
        li.className = "empty err";
        li.textContent = tr("listFailed", (r && r.error) || tr("bridgeNoAnswer"));
        hereList.appendChild(li);
        $("near-box").hidden = true;
        $("all-details").hidden = true;
        return;
    }
    all = r.records;
    defRaw = r.def || "";
    defName = defRaw && typeof defRaw === "object" ? defRaw.name : (defRaw || "");

    // Точное совпадение адреса бьёт растянутое с родительского домена —
    // как в фоне (`exactFirst`). Иначе на accounts.google.com к своей
    // записи добавлялась родительская google.com, и человек выбирал из
    // двух одинаковых на каждом поддомене.
    const strong = all.filter((x) => x.match === 2);
    const exact = strong.filter((x) => hostOf(x.addr || x.name) === host);
    const here = (exact.length ? exact : strong).sort(byName);
    const near = all.filter((x) => x.match === 1).sort(byName);

    const hereList = $("here-list");
    hereList.textContent = "";
    if (here.length === 0) {
        const li = document.createElement("li");
        li.className = "empty";
        li.textContent = host ? tr("noRecordsFor", host) : tr("notASitePage");
        hereList.appendChild(li);
    } else {
        // v2-карточку текущего сайта разворачиваем по веб-доступам: каждый
        // логин — своя строка, чтобы человек выбрал нужный. «Основную для
        // сайта» показываем, когда выбор есть (строк больше одной).
        const targets = here.flatMap((x) => targetsOf(x, true));
        const pinnable = targets.length > 1;
        targets.forEach((t) => row(t, hereList, pinnable));
    }

    const nearList = $("near-list");
    nearList.textContent = "";
    near.forEach((x) => row(targetsOf(x, false)[0], nearList, false));
    $("near-box").hidden = near.length === 0;

    $("all-details").hidden = all.length === here.length + near.length;
    renderAll();
    paintSites();
    loadWhy();
    loadBack();
}

/// Что автозаполнение сделало на этой вкладке. Раньше при выключенном
/// доступе к сайтам оно молчало, и понять, кто виноват, было нельзя.
async function loadWhy() {
    const el = $("why");
    el.hidden = true;
    if (!$("autofill").checked || !tab) return;
    const r = await bg({ cmd: "why", tabId: tab.id });
    const w = r && r.ok && r.why;
    if (!w || w.host !== host) return;
    el.textContent = tr("whyLine", w.why);
    el.hidden = false;
}

/// Куда нас выкинуло автовыходом. Возврат — просто перезагрузка вкладки:
/// войти в неё умеет автозаполнение, второй машинерии не нужно.
async function loadBack() {
    const r = await bg({ cmd: "back" });
    const list = (r && r.ok && r.back) || [];
    const box = $("back-list");
    box.textContent = "";
    $("back-box").hidden = list.length === 0;
    for (const b of list) {
        const li = document.createElement("li");
        const row = document.createElement("div");
        row.className = "row";
        const who = document.createElement("span");
        who.className = "who";
        const name = document.createElement("span");
        name.className = "name";
        name.textContent = b.host;
        who.appendChild(name);
        const btn = document.createElement("button");
        btn.className = "primary fill";
        btn.textContent = tr("backGo");
        btn.addEventListener("click", async () => {
            btn.disabled = true;
            await bg({ cmd: "backGo", url: b.url });
            window.close();
        });
        // Крестик — убрать строку, никуда не переходя: список подсказка,
        // а не долг. Перерисовываем сразу, окно не закрываем.
        const x = document.createElement("button");
        x.className = "xdrop";
        x.textContent = "\u00d7";
        x.title = tr("backDrop");
        x.addEventListener("click", async () => {
            await bg({ cmd: "backDrop", url: b.url });
            loadBack();
        });
        row.append(who, btn, x);
        li.appendChild(row);
        box.appendChild(li);
    }

    // «Вернуться на все» и «Закрыть все» — над списком; вешаем один раз.
    const all = $("back-all");
    if (all && !all.dataset.wired) {
        all.dataset.wired = "1";
        all.addEventListener("click", async () => {
            all.disabled = true;
            await bg({ cmd: "backGoAll" });
            window.close();
        });
    }
    const clr = $("back-clear");
    if (clr && !clr.dataset.wired) {
        clr.dataset.wired = "1";
        clr.addEventListener("click", async () => {
            await bg({ cmd: "backClear" });
            loadBack();
        });
    }
}

/// Хвост волта: всё, что не про этот сайт. Отсортировано по имени и
/// отфильтровано поиском — прежде здесь лежала сотня записей в порядке
/// волта, и найти в ней что-либо глазами было нельзя.
function renderAll() {
    const q = $("q").value.trim().toLowerCase();
    // У v2-карточки плоский username пуст — ищем ещё и по логинам доступов,
    // иначе такую запись по её веб-логину не найти.
    const hit = (x) => !q || [x.name, x.username, x.addr, x.desc, x.tag, x.category]
        .some((v) => v && String(v).toLowerCase().includes(q)) ||
        (x.creds || []).some((c) => c.username && c.username.toLowerCase().includes(q));
    const rest = all.filter((x) => !x.match).filter(hit).sort(byName);

    const list = $("all-list");
    list.textContent = "";
    rest.slice(0, LIMIT).forEach((x) => row(targetsOf(x, false)[0], list, false));

    $("all-empty").hidden = rest.length !== 0;
    const more = $("all-more");
    more.hidden = rest.length <= LIMIT;
    more.textContent = tr("allMore", LIMIT, rest.length);
}

$("q").addEventListener("input", renderAll);
// Открыли «Все записи» — курсор сразу в поиск: ради него список и
// открывают.
$("all-details").addEventListener("toggle", () => {
    if ($("all-details").open) $("q").focus();
});

// ── настройки ───────────────────────────────────────────────────────────

// ── доступ к сайтам ─────────────────────────────────────────────────────
//
// Firefox MV3 отдаёт доступ к сайтам по спросу, и без него фон не видит
// адрес вкладки — автозаполнение молча не работает. Спросить можно
// ТОЛЬКО в том же такте, что и нажатие человека: любое ожидание перед
// запросом браузер уже не считает жестом.
//
// На этом и обожглись: сперва стояла проверка «а вдруг уже дали», её
// ожидание съедало жест, Firefox отказывал, отказ уходил в catch, а
// catch отвечал «всё хорошо». Галочка включалась, доступа не было, и
// узнать об этом было неоткуда. Поэтому теперь: запрос — первым
// действием, а правду о том, что вышло, спрашиваем отдельно у
// `permissions.contains`, и она же показывается в попапе.

/// Спросить доступ. Первым действием, без единого await перед вызовом.
function askSites() {
    try {
        return api.permissions.request({ origins: ["<all_urls>"] });
    } catch (e) {
        // Chrome такие права выдаёт при установке и на запрос ругается.
        return Promise.resolve(true);
    }
}

/// Есть ли доступ НА САМОМ ДЕЛЕ. Единственный источник правды: ответ
/// самого браузера, а не то, что вернул запрос (в Firefox попап на время
/// вопроса закрывается, и ответа мы можем не дождаться вовсе).
async function haveSites() {
    try {
        return await api.permissions.contains({ origins: ["<all_urls>"] });
    } catch (e) {
        return true; // Chrome: contains работает, сюда попадём только на Safari
    }
}

async function paintSites() {
    const need = $("autofill").checked && !(await haveSites());
    $("sites-box").hidden = !need;
}

$("sites-grant").addEventListener("click", async () => {
    await askSites();
    paintSites();
});

/// Что включено — прямо в свёрнутой строке: иначе про настройку, которая
/// сама лезет в поля страниц, пришлось бы вспоминать.
function paint() {
    const on = [
        $("autofill").checked && "onAutofill",
        $("autofill").checked && $("autologin").checked && "onAutologin",
        $("autologout").checked && "onAutologout",
        $("passkeyCreate").checked && "onPasskeys",
        $("inlineOn").checked && "onInline",
        $("saveOfferOn").checked && "onSaveOffer",
    ].filter(Boolean).map((k) => tr(k));
    $("opts-on").textContent = " · " + (on.length ? on.join(" · ") : tr("optsAllOff"));
    $("autologin-row").hidden = !$("autofill").checked;
    $("autologin-hint").hidden = !$("autofill").checked;
}

$("autofill").addEventListener("change", async (e) => {
    // Запрос — первым действием, пока жест человека ещё в силе.
    if (e.target.checked) askSites();
    await api.storage.local.set({ autofillOn: e.target.checked });
    paint();
    paintSites();
});

$("autologin").addEventListener("change", async (e) => {
    await api.storage.local.set({ autologinOn: e.target.checked });
    paint();
});

$("autologout").addEventListener("change", async (e) => {
    await api.storage.local.set({ autologoutOn: e.target.checked });
    paint();
});

$("passkeyCreate").addEventListener("change", async (e) => {
    await api.storage.local.set({ passkeyCreateOn: e.target.checked });
    paint();
});

$("inlineOn").addEventListener("change", async (e) => {
    await api.storage.local.set({ inlineOn: e.target.checked });
    paint();
});

$("saveOfferOn").addEventListener("change", async (e) => {
    await api.storage.local.set({ saveOfferOn: e.target.checked });
    paint();
});

// ── генератор ───────────────────────────────────────────────────────────

/// «Придумать пароль»: фон придумывает и кладёт в поля нового пароля на
/// странице (и в «повтор»), а плашка на странице сразу предложит
/// сохранить. Полей нового пароля нет — показываем пароль здесь: выделить
/// глазами или скопировать кнопкой.
$("gen").addEventListener("click", async () => {
    $("gen").disabled = true;
    const r = await bg({ cmd: "genFill", tabId: tab && tab.id });
    $("gen").disabled = false;
    if (r && r.ok && r.filled) { window.close(); return; }
    if (!r || !r.password) return;
    $("gen-pw").value = r.password;
    r.password = null;
    $("gen-box").hidden = false;
    $("gen-note").textContent = tr("genNoField");
});

$("gen-copy").addEventListener("click", async () => {
    try {
        await navigator.clipboard.writeText($("gen-pw").value);
        // Буфер браузера сам не очищается: служба чистит только то, что
        // скопировала сама. Говорим прямо, а не обещаем.
        $("gen-note").textContent = tr("genCopied");
    } catch (e) {
        $("gen-pw").select();
        $("gen-note").textContent = tr("genCopyFailed");
    }
});

$("unlock").addEventListener("click", async () => {
    // Диалог заберёт фокус и попап закроется — это нормально: фон доведёт
    // разблокировку, значок сменится, повторное открытие покажет волт.
    $("unlock").disabled = true;
    const r = await bg({ cmd: "unlock" });
    $("unlock").disabled = false;
    if (r && !r.ok && r.error) {
        $("status").textContent = r.error;
        $("dot").className = "dot err";
        return;
    }
    refresh();
});

$("lock").addEventListener("click", async () => { await bg({ cmd: "lock" }); refresh(); });

async function refresh() {
    const r = await bg({ cmd: "state" });
    if (r && r.ok) show(r.state, r.fresh);
}

(async () => {
    // Сперва одеваемся по кэшу — он приходит мгновенно, — и только потом
    // идём за свежим состоянием. Иначе попап успевает мигнуть чужой темой.
    try {
        const { look } = await api.storage.session.get("look");
        dress(look);
    } catch (e) { /* кэша нет — оденемся, когда ответит служба */ }
    [tab] = await api.tabs.query({ active: true, currentWindow: true });
    try {
        host = tab && tab.url ? new URL(tab.url).hostname.toLowerCase() : "";
    } catch (e) { host = ""; }

    const opts = await api.storage.local.get(["autologoutOn", "autofillOn", "autologinOn", "passkeyCreateOn", "inlineOn", "saveOfferOn"]);
    $("autologout").checked = opts.autologoutOn ?? true;
    $("autofill").checked = opts.autofillOn ?? false;
    $("autologin").checked = opts.autologinOn ?? false;
    $("passkeyCreate").checked = opts.passkeyCreateOn ?? false;
    $("inlineOn").checked = opts.inlineOn ?? true;
    $("saveOfferOn").checked = opts.saveOfferOn ?? true;
    paint();
    paintSites();
    refresh();
})();
