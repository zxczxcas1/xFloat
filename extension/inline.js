// Значок xFloat в полях входа, меню записей под полем и плашка
// «Сохранить в xFloat?» — как inline-меню у Bitwarden.
//
// Пароль здесь не живёт. Заполнение идёт ТЕМ ЖЕ путём, что «Вставить» в
// попапе: фон берёт секрет у службы и кладёт его в поля своей работой на
// странице (background.js, `fill` → `actOnPage`); этот скрипт секрета не
// видит вовсе. Исключения два, и оба — на одно мгновение: придуманный
// пароль (кладём в поле и отдаём фону) и пароль из отправленной формы
// (читаем из поля и отдаём фону). Ни в переменных, ни в DOM он не остаётся.
//
// Только главный кадр (манифест: all_frames false). Заполнение работает
// только в нём, и значок во вложенном кадре обещал бы то, чего нет; в
// чужой рекламный iframe секрет уехать не должен.
//
// Всё своё — в закрытом shadow DOM: стили страницы до значка не достают,
// а скрипты страницы не видят, что в меню (имена записей и логины).
(() => {
    "use strict";
    if (window.top !== window || window.__xfloatInline) return;
    window.__xfloatInline = true;

    const api = typeof browser !== "undefined" ? browser : chrome;
    const bg = (msg) => Promise.resolve()
        .then(() => api.runtime.sendMessage(msg))
        .catch(() => null);
    /// Строка на языке браузера. i18n доступен content script и в
    /// Firefox, и в Chrome; ключа нет — сам ключ, а не пустота.
    const tr = (key, ...subs) => api.i18n.getMessage(key, subs.map(String)) || key;

    // ── опознание полей (те же признаки, что в actOnPage) ─────────────

    // Кириллица в шаблонах ниже — не подписи интерфейса, а слова самих
    // страниц: по ним узнаём поля и кнопки на русскоязычных сайтах.
    const TEXTY = 'input[type="text"], input[type="email"], input[type="tel"], input:not([type])';
    const SEARCH = /search|поиск|query|find/;
    const OTP = /one-time-code|otp|totp|2fa|twofactor|two-factor|authcode|verif|код/;
    const USER = /username|email|login|user|phone|tel|логин|почт|пользовател|телефон|домен/;
    // Форма регистрации или смены пароля — там уместен генератор.
    const FRESH = /regist|sign[\s_-]?up|create|join|new[\s_-]?pass|регистр|создать|новый пароль|смена пароля/;

    const shown = (el) => el.isConnected && el.getClientRects().length > 0 &&
        !el.disabled && !el.readOnly;
    const about = (el) => [
        el.getAttribute("autocomplete"), el.name, el.id, el.placeholder,
        el.getAttribute("aria-label"), el.className,
        (el.labels && el.labels[0] && el.labels[0].textContent) || "",
    ].join(" ").toLowerCase();
    const ac = (el) => (el.getAttribute("autocomplete") || "").toLowerCase();
    // before(a, b) — b стоит в документе раньше a.
    const before = (a, b) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_PRECEDING);

    /// Поле логина рядом с паролем: ближайшее ПЕРЕД ним опознанное по
    /// признакам; без признаков — ближайшее текстовое, но только внутри той
    /// же формы. Без формы угадывать не берёмся: первым попадётся поиск.
    function userFor(pass) {
        const scope = pass.form || document;
        const texts = [...scope.querySelectorAll(TEXTY)].filter(shown)
            .filter((el) => el.type !== "search" && !SEARCH.test(about(el)) && !OTP.test(about(el)))
            .filter((el) => before(pass, el));
        const named = texts.filter((el) => USER.test(about(el)));
        if (named.length) return named[named.length - 1];
        return pass.form ? texts[texts.length - 1] || null : null;
    }

    /// Поле НОВОГО пароля: явно помеченное, либо форма с двумя и более
    /// полями пароля, либо форма, что сама называет себя регистрацией.
    function isFresh(pass) {
        if (ac(pass).includes("new-password")) return true;
        if (ac(pass).includes("current-password")) return false;
        const scope = pass.form || document;
        const n = [...scope.querySelectorAll('input[type="password"]')].filter(shown).length;
        if (pass.form && n >= 2) return true;
        const f = pass.form;
        const words = about(pass) + " " + (f ? [f.id, f.className, f.getAttribute("action") || ""].join(" ").toLowerCase() : "");
        return FRESH.test(words);
    }

    /// Поля, которым положен значок: каждое поле пароля и логин при нём.
    /// Страница без пароля — первый шаг двухшагового входа: берём только
    /// поле, ЯВНО помеченное как логин (autocomplete username/email), —
    /// любое текстовое поле там запросто строка поиска.
    function scan() {
        const out = new Map();
        const passes = [...document.querySelectorAll('input[type="password"]')].filter(shown);
        for (const p of passes) {
            out.set(p, { kind: "pass", fresh: isFresh(p) });
            const u = userFor(p);
            if (u && !out.has(u)) out.set(u, { kind: "user", fresh: false });
        }
        if (!passes.length) {
            for (const el of document.querySelectorAll(TEXTY)) {
                if (shown(el) && /\b(username|email)\b/.test(ac(el))) out.set(el, { kind: "user", fresh: false });
            }
        }
        return out;
    }

    // ── оформление ────────────────────────────────────────────────────

    // Палитра приложения (popup.css): brass — тёмная, paper — светлая.
    // Страница не видит наших переменных, а мы — её: всё внутри shadow.
    const THEMES = {
        brass: "--bg:#1A1714;--bg2:#232019;--line:#4A4239;--ink:#F7F2E8;--ink2:#CBC2B2;--ink3:#9C9384;--acc:#DCB669;--on-acc:#141110;--err:#D26F61;",
        paper: "--bg:#F7F5EF;--bg2:#FFFFFF;--line:#BFB6A4;--ink:#171410;--ink2:#4A4239;--ink3:#756C5E;--acc:#7A5A12;--on-acc:#FFFDF7;--err:#812C22;",
    };
    let theme = THEMES.brass;
    let accent = "";

    const CSS = `
        :host { all: initial; }
        * { box-sizing: border-box; font-family: -apple-system, "Segoe UI", "Helvetica Neue", Arial, sans-serif; }
        .mark { width: 100%; height: 100%; display: grid; place-items: center; cursor: pointer;
                border-radius: 4px; background: transparent; border: 0; padding: 0; }
        .mark svg { width: 100%; height: 100%; display: block; }
        .mark:hover, .mark:focus-visible { background: color-mix(in srgb, var(--acc) 18%, transparent); outline: none; }
        .mark.dim { opacity: .45; filter: grayscale(1); }
        .box { background: var(--bg); color: var(--ink); border: 1px solid var(--line);
               border-radius: 8px; box-shadow: 0 6px 24px rgba(0,0,0,.28); font-size: 13px;
               line-height: 1.3; padding: 4px; overflow: hidden; }
        .row { display: flex; flex-direction: column; align-items: flex-start; width: 100%;
               text-align: left; background: transparent; color: var(--ink); border: 0;
               border-radius: 6px; padding: 7px 9px; cursor: pointer; font-size: 13px; }
        .row:hover, .row:focus-visible { background: var(--bg2); outline: none; }
        .row .user { color: var(--ink3); font-size: 12px; margin-top: 1px; }
        .row .name { display: flex; gap: 6px; align-items: center; max-width: 100%;
                     overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .crit { font-size: 10px; color: var(--err); border: 1px solid currentColor;
                border-radius: 3px; padding: 0 3px; }
        .gen .name { color: var(--acc); }
        .note { color: var(--ink3); padding: 7px 9px; font-size: 12px; }
        .note.err { color: var(--err); }
        .link { background: none; border: 0; color: var(--acc); cursor: pointer; padding: 0;
                font-size: 12px; text-decoration: underline; }
        .sep { height: 1px; background: var(--line); margin: 3px 4px; opacity: .6; }
        .bar { padding: 10px 12px; width: 300px; }
        .bar .t { font-weight: 600; margin-bottom: 2px; }
        .bar .s { color: var(--ink3); font-size: 12px; margin-bottom: 9px; overflow: hidden;
                  text-overflow: ellipsis; white-space: nowrap; }
        .btns { display: flex; gap: 6px; flex-wrap: wrap; }
        .btn { border-radius: 6px; padding: 5px 10px; font-size: 12px; cursor: pointer;
               border: 1px solid var(--line); background: transparent; color: var(--ink); }
        .btn.main { background: var(--acc); color: var(--on-acc); border-color: var(--acc); }
        .btn:disabled { opacity: .5; cursor: default; }
        .x { position: absolute; top: 6px; right: 8px; background: none; border: 0;
             color: var(--ink3); cursor: pointer; font-size: 15px; }
    `;

    // Знак xFloat: ключ в скруглённом квадрате. Рисуем сами, а не берём
    // icons/*.png: картинку пришлось бы открыть страницам
    // (web_accessible_resources), и любой сайт узнал бы, что у человека
    // стоит xFloat.
    const ICON = `<svg viewBox="0 0 16 16" aria-hidden="true">
        <rect x="0.5" y="0.5" width="15" height="15" rx="3.5" fill="var(--acc)"/>
        <circle cx="5.6" cy="8" r="2.4" fill="none" stroke="var(--on-acc)" stroke-width="1.6"/>
        <path d="M8 8h5M11.2 8v2.2M13 8v1.6" stroke="var(--on-acc)" stroke-width="1.6" stroke-linecap="round"/>
    </svg>`;

    /// Свой узел с закрытым shadow root. Стили узла — встроенные с
    /// !important: правило страницы вроде `* { display: none }` иначе
    /// спрятало бы или сдвинуло его.
    function host(tag, z) {
        const h = document.createElement(tag);
        h.setAttribute("style", `all: initial !important; position: fixed !important; z-index: ${z} !important; display: block !important;`);
        const root = h.attachShadow({ mode: "closed" });
        const st = document.createElement("style");
        root.appendChild(st);
        const paint = () => { st.textContent = `:host{${theme}${accent}}` + CSS; };
        paint();
        (document.documentElement || document.body).appendChild(h);
        return { h, root, paint };
    }
    const place = (h, x, y, w, hgt) => {
        h.style.setProperty("left", x + "px", "important");
        h.style.setProperty("top", y + "px", "important");
        if (w != null) h.style.setProperty("width", w + "px", "important");
        if (hgt != null) h.style.setProperty("height", hgt + "px", "important");
    };
    const el = (tag, cls, text) => {
        const e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text != null) e.textContent = text;
        return e;
    };
    /// Только настоящие нажатия человека. Скрипт страницы до элементов
    /// закрытого shadow не дотянется, но лишняя проверка ничего не стоит.
    const onTap = (node, fn) => node.addEventListener("click", (e) => {
        if (!e.isTrusted) return;
        e.preventDefault();
        e.stopPropagation();
        fn(e);
    });

    // ── состояние ────────────────────────────────────────────────────

    let st = { on: false };              // ответ inlineState
    const marks = new Map();             // поле → {h, root, btn, info}
    let menu = null;                     // {h, root, field}
    const ourNodes = new Set();

    async function refreshState() {
        const r = await bg({ cmd: "inlineState" });
        st = r && r.ok ? r : { on: false };
        if (st.look) {
            theme = THEMES[st.look.theme === "paper" ? "paper" : "brass"];
            const A = { 1: "#81CBA5", 2: "#7CBBE8", 3: "#A6CE6B", 4: "#E9CB92", 5: "#9D8CF0" };
            accent = A[st.look.accent] && st.look.theme !== "paper" ? `--acc:${A[st.look.accent]};` : "";
        }
        for (const m of marks.values()) { m.paint(); dimMark(m); }
    }

    function dimMark(m) {
        const none = st.state === "no-host" ||
            (st.state === "unlocked" && (m.rows ? m.rows.length === 0 : st.known === false));
        m.btn.classList.toggle("dim", none);
        m.btn.title = tr(st.state === "locked" ? "markLocked" : none ? "markNone" : "markPick");
    }

    // ── значки ───────────────────────────────────────────────────────

    function addMark(field, info) {
        const m = host("xfloat-mark", 2147483646);
        ourNodes.add(m.h);
        const btn = el("button", "mark");
        btn.type = "button";
        btn.tabIndex = -1; // Tab по форме не должен застревать на нас
        btn.innerHTML = ICON;
        // mousedown не отдаёт фокус значку: курсор остаётся в поле.
        btn.addEventListener("mousedown", (e) => e.preventDefault());
        onTap(btn, () => (menu && menu.field === field ? closeMenu() : openMenu(field)));
        m.root.appendChild(btn);
        const rec = { ...m, btn, info, rows: null };
        marks.set(field, rec);
        dimMark(rec);
        posMark(field, rec);
    }

    function posMark(field, m) {
        const r = field.getBoundingClientRect();
        const off = r.width < 60 || r.height < 14 || r.bottom < 0 || r.top > innerHeight;
        m.h.style.setProperty("visibility", off ? "hidden" : "visible", "important");
        if (off) return;
        const size = Math.max(12, Math.min(18, r.height - 8));
        place(m.h, r.right - size - 7, r.top + (r.height - size) / 2, size, size);
    }

    function dropMark(field) {
        const m = marks.get(field);
        if (!m) return;
        m.h.remove();
        ourNodes.delete(m.h);
        marks.delete(field);
        if (menu && menu.field === field) closeMenu();
    }

    function reposition() {
        for (const [f, m] of marks) {
            if (!f.isConnected) { dropMark(f); continue; }
            posMark(f, m);
        }
        if (menu) posMenu();
    }

    // Состояние спрашиваем, только когда на странице нашлись поля: фон на
    // запертом Vault переспрашивает службу, и делать это на каждой
    // странице без формы входа незачем.
    let asked = false;
    async function rescan() {
        let found = scan();
        if (!asked) {
            if (!found.size) return;
            asked = true;
            await refreshState();
            found = scan(); // пока ждали фон, страница могла перерисоваться
        }
        if (!st.on) { for (const f of [...marks.keys()]) dropMark(f); return; }
        for (const f of [...marks.keys()]) if (!found.has(f)) dropMark(f);
        for (const [f, info] of found) if (!marks.has(f)) addMark(f, info);
        reposition();
    }

    // ── меню ─────────────────────────────────────────────────────────

    function closeMenu() {
        if (!menu) return;
        menu.h.remove();
        ourNodes.delete(menu.h);
        menu = null;
    }

    function posMenu() {
        const r = menu.field.getBoundingClientRect();
        const w = Math.max(240, Math.min(360, r.width));
        const x = Math.min(Math.max(4, r.left), innerWidth - w - 4);
        place(menu.h, x, r.bottom + 4, w, null);
    }

    // Сколько строк без прокрутки: меню — подсказка у поля, а не второй
    // попап. Длинный хвост — в попап, там есть поиск.
    const MENU_ROWS = 6;

    async function openMenu(field) {
        closeMenu();
        const m = host("xfloat-menu", 2147483647);
        ourNodes.add(m.h);
        menu = { ...m, field };
        posMenu();
        const box = el("div", "box");
        box.setAttribute("role", "menu");
        m.root.appendChild(box);
        box.appendChild(el("div", "note", "xFloat…"));

        await refreshState();
        const info = marks.get(field) ? marks.get(field).info : { kind: "user", fresh: false };
        const r = st.state === "unlocked" ? await bg({ cmd: "inlineList" }) : null;
        if (!menu || menu.field !== field) return; // закрыли, пока ждали
        box.textContent = "";

        // Генератор — первым на поле нового пароля: для регистрации он и
        // нужен, и Vault для него не обязан быть открытым.
        if (info.kind === "pass" && info.fresh) {
            const g = el("button", "row gen");
            g.type = "button";
            g.appendChild(el("span", "name", tr("genPassword")));
            g.appendChild(el("span", "user", tr("genSpec")));
            onTap(g, () => generate(field));
            box.appendChild(g);
            box.appendChild(el("div", "sep"));
        }

        if (st.state === "locked") {
            box.appendChild(el("div", "note", tr("vaultLocked")));
            const b = el("button", "row");
            b.type = "button";
            b.appendChild(el("span", "name", tr("unlockVault")));
            b.appendChild(el("span", "user", tr("unlockInWindow")));
            onTap(b, async () => {
                b.disabled = true;
                await bg({ cmd: "unlock" });
                if (menu && menu.field === field) openMenu(field);
            });
            box.appendChild(b);
            return;
        }
        if (st.state !== "unlocked") {
            box.appendChild(el("div", "note err", tr("noService")));
            return;
        }
        if (!r || !r.ok) {
            box.appendChild(el("div", "note err", (r && r.error) || tr("listNotArrived")));
            return;
        }
        const mk = marks.get(field);
        if (mk) { mk.rows = r.rows; dimMark(mk); }
        if (!r.rows.length) {
            const n = el("div", "note", tr("noRecordsSite") + " · ");
            const a = el("button", "link", tr("showAll"));
            a.type = "button";
            onTap(a, async () => {
                const o = await bg({ cmd: "inlineOpenAll" });
                if (o && o.ok) closeMenu();
                else n.textContent = (o && o.error) || tr("clickToolbarIcon");
            });
            n.appendChild(a);
            box.appendChild(n);
            return;
        }
        for (const t of r.rows.slice(0, MENU_ROWS)) {
            const b = el("button", "row");
            b.type = "button";
            b.setAttribute("role", "menuitem");
            const nm = el("span", "name", t.name);
            if (t.tier === "crit") {
                const c = el("span", "crit", tr("tierCritShort"));
                c.title = tr("critTitleShort");
                nm.appendChild(c);
            }
            b.appendChild(nm);
            b.appendChild(el("span", "user", t.username || tr("noLogin")));
            onTap(b, async () => {
                for (const x of box.querySelectorAll("button")) x.disabled = true;
                const res = await bg({ cmd: "inlineFill", name: t.name, access: t.access });
                if (res && res.ok) { closeMenu(); return; }
                for (const x of box.querySelectorAll("button")) x.disabled = false;
                let e = box.querySelector(".note.err");
                if (!e) { e = el("div", "note err"); box.appendChild(e); }
                e.textContent = (res && res.error) || tr("failed");
            });
            box.appendChild(b);
        }
        if (r.rows.length > MENU_ROWS) {
            box.appendChild(el("div", "note", tr("moreInPopup", r.rows.length - MENU_ROWS)));
        }
        const firstRow = box.querySelector(".row");
        if (firstRow) firstRow.focus({ preventScroll: true });
    }

    // ── генератор ────────────────────────────────────────────────────

    const setValue = (f, v) => {
        // Сеттер прототипа: React и подобные не видят прямое f.value.
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(f, v);
        f.dispatchEvent(new Event("input", { bubbles: true }));
        f.dispatchEvent(new Event("change", { bubbles: true }));
    };

    /// Придумать пароль, положить в поле и в «повтор» (пустые поля пароля
    /// той же формы ПОСЛЕ этого), отдать фону и сразу спросить «сохранить?».
    /// Пароль придумывает фон (`genPassword`, crypto.getRandomValues) —
    /// одна реализация на попап и меню.
    async function generate(field) {
        closeMenu();
        const g = await bg({ cmd: "gen" });
        if (!g || !g.ok || !g.password) return;
        const scope = field.form || document;
        const twins = [...scope.querySelectorAll('input[type="password"]')].filter(shown)
            .filter((p) => p !== field && before(p, field) && !p.value); // поле стоит ПЕРЕД p
        for (const f of [field, ...twins]) setValue(f, g.password);
        const u = userFor(field);
        const res = await bg({ cmd: "captured", username: u ? u.value : "", password: g.password });
        g.password = null;
        if (res && res.offer) showSave(res.offer);
    }

    // ── «Сохранить в xFloat?» ────────────────────────────────────────

    let bar = null;

    function closeBar() {
        if (!bar) return;
        bar.h.remove();
        ourNodes.delete(bar.h);
        bar = null;
    }

    function showSave(offer) {
        closeBar();
        const m = host("xfloat-save", 2147483647);
        ourNodes.add(m.h);
        bar = m;
        place(m.h, Math.max(8, innerWidth - 300 - 16), 16, 300, null);
        const box = el("div", "box bar");
        box.setAttribute("role", "dialog");
        const upd = offer.kind === "update";
        box.appendChild(el("div", "t", tr(upd ? "updateQ" : "saveQ")));
        box.appendChild(el("div", "s", upd
            ? `${offer.name} · ${offer.username || tr("noLogin")}`
            : `${offer.host}${offer.username ? " · " + offer.username : ""}`));
        const btns = el("div", "btns");
        const msg = el("div", "s");
        msg.hidden = true;
        const answer = (a) => async () => {
            for (const b of btns.querySelectorAll("button")) b.disabled = true;
            const r = await bg({ cmd: "saveAnswer", answer: a });
            if (a === "no") { closeBar(); return; }
            btns.remove();
            msg.hidden = false;
            msg.style.marginBottom = "0";
            msg.textContent = r && r.ok
                ? tr(a === "update" ? "savedUpdate" : "savedNew")
                : (r && r.error) || tr("notSaved");
            setTimeout(closeBar, r && r.ok ? 3500 : 9000);
        };
        const add = (text, a, main) => {
            const b = el("button", main ? "btn main" : "btn", text);
            b.type = "button";
            onTap(b, answer(a));
            btns.appendChild(b);
        };
        if (upd) {
            add(tr("btnUpdate"), "update", true);
            add(tr("btnSave"), "new", false);
        } else {
            add(tr("btnSave"), "new", true);
        }
        add(tr("btnNotNow"), "no", false);
        const x = el("button", "x", "×");
        x.type = "button";
        x.title = tr("btnNotNow");
        onTap(x, answer("no"));
        box.append(x, btns, msg);
        m.root.appendChild(box);
    }

    async function checkPending() {
        const r = await bg({ cmd: "savePending" });
        if (r && r.offer) showSave(r.offer);
    }

    // ── перехват отправки формы ──────────────────────────────────────

    const VERB = /войти|вход|далее|продолж|регистр|создать|сохран|сменить|next|sign\s*(in|up)|log\s*in|continue|submit|register|create|save|change/i;
    let lastCapture = 0;

    /// Отправка формы с паролем: отдать фону логин и НОВЫЙ пароль. Форма
    /// смены пароля несёт три поля («текущий, новый, повтор») — берём новый;
    /// два одинаковых — регистрация («пароль, повтор»).
    function capture(from) {
        const now = Date.now();
        if (now - lastCapture < 1500) return; // кнопка + submit + Enter — одно событие
        const scope = (from && (from.form || (from.closest && from.closest("form")))) || document;
        const passes = [...scope.querySelectorAll('input[type="password"]')]
            .filter((p) => p.isConnected && p.value);
        if (!passes.length) return;
        lastCapture = now;
        const fresh = passes.filter((p) => ac(p).includes("new-password"));
        const pick = fresh.length ? fresh[0]
            : passes.length >= 3 ? passes[1]
            : passes.length === 2 ? (passes[0].value === passes[1].value ? passes[0] : passes[1])
            : passes[0];
        const u = userFor(passes[0]);
        bg({ cmd: "captured", username: u ? u.value : "", password: pick.value })
            .then((r) => { if (r && r.offer) showSave(r.offer); });
    }

    document.addEventListener("submit", (e) => {
        const f = e.target;
        const p = f && f.querySelector && f.querySelector('input[type="password"]');
        if (p) capture(p);
    }, true);

    // Половина страниц вход формой не отправляет: обработчик на кнопке,
    // fetch и смена экрана. Ловим и нажатие кнопки входа, и Enter в поле.
    document.addEventListener("click", (e) => {
        if (!e.isTrusted) return;
        const b = e.target && e.target.closest &&
            e.target.closest('button, input[type="submit"], [role="button"]');
        if (!b || ourNodes.has(b)) return;
        const submitLike = (b.tagName === "BUTTON" && b.type === "submit" && b.form) ||
            (b.tagName === "INPUT" && b.type === "submit") ||
            VERB.test((b.value || b.textContent || "").trim().slice(0, 40));
        if (submitLike) capture(b);
    }, true);

    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && menu) { closeMenu(); return; }
        if (e.key !== "Enter" || !e.isTrusted) return;
        const t = e.target;
        if (t && t.tagName === "INPUT" && (t.type === "password" || t.form)) capture(t);
    }, true);

    // Клик мимо меню и значка — закрыть меню.
    document.addEventListener("mousedown", (e) => {
        if (!menu) return;
        const path = e.composedPath ? e.composedPath() : [];
        if (path.includes(menu.h)) return;
        const mk = marks.get(menu.field);
        if (mk && path.includes(mk.h)) return;
        closeMenu();
    }, true);

    // ── поля, которые появятся позже ─────────────────────────────────

    let timer = 0;
    const later = () => {
        if (timer) return;
        timer = setTimeout(() => { timer = 0; rescan(); }, 250);
    };
    new MutationObserver((list) => {
        // Свои узлы (значки, меню, плашка) пересканирования не просят —
        // иначе вставка значка будила бы сама себя.
        const foreign = list.some((r) => !ourNodes.has(r.target) &&
            ![...r.addedNodes, ...r.removedNodes].every((n) => ourNodes.has(n)));
        if (foreign) later();
    }).observe(document.documentElement, {
        childList: true, subtree: true,
        attributes: true, attributeFilter: ["type", "style", "class", "hidden", "disabled"],
    });

    let raf = 0;
    const soon = () => {
        if (raf) return;
        raf = requestAnimationFrame(() => { raf = 0; reposition(); });
    };
    addEventListener("scroll", soon, { capture: true, passive: true });
    addEventListener("resize", soon, { passive: true });
    // Поле двигается и без прокрутки (анимация окна входа, раскрытие
    // блока выше) — изредка сверяемся, пока значки есть.
    setInterval(() => { if (marks.size && !document.hidden) reposition(); }, 700);

    api.runtime.onMessage.addListener((m) => {
        if (m && m.cmd === "xfloatSave") checkPending();
    });

    rescan();
    checkPending();
})();
