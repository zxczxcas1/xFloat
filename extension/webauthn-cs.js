// Мост WebAuthn: изолированный content-script между страницей и фоном.
//
// Скрипт со страницы (webauthn-page.js, мир MAIN) расширенческих API не
// видит, поэтому шлёт запросы окном (postMessage), а мы носим их в фон и
// возвращаем ответ. Только наши сообщения, только из этого окна — чужое
// не трогаем.
(() => {
    "use strict";
    const api = typeof browser !== "undefined" ? browser : chrome;
    window.addEventListener("message", async (e) => {
        if (e.source !== window) return;
        const m = e.data;
        if (!m || m.__xfloat !== "req") return;
        let reply;
        try {
            const r = await api.runtime.sendMessage({ cmd: "wa", kind: m.kind, payload: m.payload });
            reply = { __xfloat: "reply", id: m.id, result: r };
        } catch (err) {
            reply = { __xfloat: "reply", id: m.id, error: String(err && err.message || err) };
        }
        window.postMessage(reply, "*");
    });
})();
