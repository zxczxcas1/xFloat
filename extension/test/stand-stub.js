// Подмена краёв расширения, чтобы посмотреть попап глазами в обычной
// вкладке: сообщений фону нет, storage — в памяти.
const CATS = ["Серверы", "Сеть", "VPN", "Умный дом", "Сервисы", "Веб", "Почта", "Учёт"];
const TAGS = ["acme", "дом", "личное", "studio", "office", "работа", "shop"];
const EMO = ["🖥️", "🌐", "🔐", "📮", "🏠", "📊", "🛰️", "💾"];

const records = [];
// Три записи про открытый сайт: одна станет основной.
records.push({ name: "🖥️ Панель — Main", addr: "panel.lab.example", tier: "crit", username: "admin",
               auth: ["pass"], category: "Серверы", tag: "acme" });
records.push({ name: "🖥️ Панель — резерв", addr: "https://panel.lab.example:8006", tier: "norm", username: "root",
               auth: ["pass", "totp"], category: "Серверы", tag: "acme" });
// Родня по адресу: запись на поддомене открытой страницы.
records.push({ name: "🌐 Шлюз", addr: "gate.panel.lab.example", tier: "crit", username: "gw",
               auth: ["pass"], category: "Сеть", tag: "acme" });
for (let i = 0; i < 112; i++) {
    records.push({
        name: `${EMO[i % EMO.length]} Служба ${String(i + 1).padStart(3, "0")} — ${CATS[i % CATS.length]}`,
        addr: `srv${i}.site${i % 7}.example`,
        tier: i % 3 ? "crit" : "norm",
        username: i % 2 ? "admin" : `user${i}`,
        auth: i % 5 === 0 ? ["pass", "totp"] : ["pass"],
        category: CATS[i % CATS.length],
        tag: TAGS[i % TAGS.length],
        desc: "доступ к сервису",
    });
}

const mem = { local: { autologoutOn: true, autofillOn: true, autologinOn: false, defaults: {} }, session: {} };
const area = (box) => ({
    get: async (k) => {
        if (k == null) return { ...box };
        const keys = Array.isArray(k) ? k : [k];
        const out = {};
        for (const key of keys) if (key in box) out[key] = box[key];
        return out;
    },
    set: async (o) => Object.assign(box, o),
});

function hostOf(s) {
    if (!s) return "";
    s = String(s).trim().replace(/^[a-z]+:\/\//i, "");
    s = s.split("/")[0].split("?")[0];
    s = s.split("@").pop();
    s = s.split(":")[0];
    return s.replace(/^\./, "").toLowerCase();
}
function matchKind(host, name) {
    if (!host || !name) return 0;
    if (host === name) return 2;
    if (!name.includes(".")) return 0;
    if (host.endsWith("." + name)) return 2;
    if (name.endsWith("." + host)) return 1;
    return 0;
}

// Строки — из настоящих _locales. Язык: ?lang=en, по умолчанию ru.
// Синхронный XHR нарочно: popup.js переводит разметку сразу при загрузке.
const LANG = new URLSearchParams(location.search).get("lang") === "en" ? "en" : "ru";
const DICT = (() => {
    const x = new XMLHttpRequest();
    x.open("GET", `_locales/${LANG}/messages.json`, false);
    x.send();
    return JSON.parse(x.responseText);
})();

globalThis.browser = {
    i18n: {
        getUILanguage: () => LANG,
        getMessage: (key, subs) => {
            const e = DICT[key];
            if (!e) return "";
            subs = [].concat(subs || []).map(String);
            return e.message.replace(/\$(\w+)\$/g, (_, n) => {
                const ph = e.placeholders && e.placeholders[n.toLowerCase()];
                return ph ? ph.content.replace(/\$(\d)/g, (_, i) => subs[i - 1] ?? "") : "";
            });
        },
    },
    runtime: {
        sendMessage: async (msg) => {
            if (msg.cmd === "state") {
                return { ok: true, state: { state: "unlocked" },
                         fresh: { ok: true, state: "unlocked", present: true, records: records.length,
                                  presence: { proof: "touch" },
                                  look: { theme: new URLSearchParams(location.search).get("t") || "brass",
                                          accent: 0, scale: 1 } } };
            }
            if (msg.cmd === "list") {
                return { ok: true, def: mem.local.defaults[msg.host] || "",
                         records: records.map((x) => ({ ...x, match: matchKind(msg.host, hostOf(x.addr || x.name)) })) };
            }
            if (msg.cmd === "setDefault") {
                if (msg.name) mem.local.defaults[msg.host] = msg.name;
                else delete mem.local.defaults[msg.host];
                return { ok: true };
            }
            if (msg.cmd === "why") {
                return { ok: true, why: { host: "panel.lab.example",
                         why: "подставлен логин; пароль критичной — по кнопке «Вставить»" } };
            }
            if (msg.cmd === "back") {
                return { ok: true, back: [
                    { url: "https://panel.lab.example/dash", host: "panel.lab.example" },
                    { url: "https://crm.shop.example:1443/", host: "crm.shop.example" },
                ] };
            }
            if (msg.cmd === "backGo") return { ok: true };
            if (msg.cmd === "copy") return { ok: true, copied: true, clears_in: 25 };
            if (msg.cmd === "totp") return { ok: true, code: "418 205".replace(" ", ""), left: 23 };
            if (msg.cmd === "fill") return { ok: false, error: "на странице нет полей входа — возьмите «Скопировать»" };
            return { ok: true };
        },
    },
    storage: { local: area(mem.local), session: area(mem.session) },
    tabs: { query: async () => [{ id: 1, url: "https://panel.lab.example/login" }] },
    // Доступ к сайтам: ?perm=no показывает попап без него.
    permissions: {
        contains: async () => new URLSearchParams(location.search).get("perm") !== "no",
        request: async () => true,
    },
};
