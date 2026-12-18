(() => {
    "use strict";
    if (!window.PublicKeyCredential || !navigator.credentials) return;
    // Уже поставили (два кадра, повторная инъекция) — не двоим.
    if (window.__xfloatWA) return;
    window.__xfloatWA = true;

    const origCreate = navigator.credentials.create.bind(navigator.credentials);
    const origGet = navigator.credentials.get.bind(navigator.credentials);

    // ── мост со стороны страницы ────────────────────────────────────────
    let seq = 0;
    const waiting = new Map();
    window.addEventListener("message", (e) => {
        if (e.source !== window) return;
        const m = e.data;
        if (!m || m.__xfloat !== "reply") return;
        const w = waiting.get(m.id);
        if (!w) return;
        waiting.delete(m.id);
        m.error ? w.reject(new Error(m.error)) : w.resolve(m.result);
    });
    function callBridge(kind, payload) {
        return new Promise((resolve, reject) => {
            const id = ++seq;
            waiting.set(id, { resolve, reject });
            window.postMessage({ __xfloat: "req", id, kind, payload }, "*");
            // Мост молчит дольше минуты — отпускаем на родной путь.
            setTimeout(() => {
                if (waiting.has(id)) { waiting.delete(id); reject(new Error("xfloat-timeout")); }
            }, 60000);
        });
    }

    // ── кодировки ────────────────────────────────────────────────────────
    const enc = new TextEncoder();
    function b64urlToBuf(s) {
        s = String(s).replace(/-/g, "+").replace(/_/g, "/");
        while (s.length % 4) s += "=";
        const bin = atob(s);
        const u = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
        return u.buffer;
    }
    function bufToB64url(b) {
        const u = new Uint8Array(b);
        let s = "";
        for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
        return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }
    const asBuf = (x) =>
        x instanceof ArrayBuffer ? x : ArrayBuffer.isView(x) ? x.buffer : b64urlToBuf(x);

    function clientData(type, challenge) {
        const j = JSON.stringify({
            type,
            challenge: bufToB64url(asBuf(challenge)),
            origin: window.location.origin,
            crossOrigin: false,
        });
        return enc.encode(j).buffer;
    }
    async function sha256(buf) {
        return await crypto.subtle.digest("SHA-256", buf);
    }

    function credential(rawIdBuf, response, responseJSON) {
        const id = bufToB64url(rawIdBuf);
        const cred = {
            id,
            rawId: rawIdBuf,
            type: "public-key",
            authenticatorAttachment: "platform",
            response,
            getClientExtensionResults: () => ({}),
        };
        cred.toJSON = () => ({
            id,
            rawId: id,
            type: "public-key",
            authenticatorAttachment: "platform",
            clientExtensionResults: {},
            response: responseJSON,
        });
        return cred;
    }

    // ── get: вход существующим пасскеем ───────────────────────────────────
    navigator.credentials.get = async function (options) {
        const pk = options && options.publicKey;
        if (!pk) return origGet(options);
        try {
            const rpId = pk.rpId || window.location.hostname;
            const allow = (pk.allowCredentials || []).map((c) => bufToB64url(asBuf(c.id)));
            // Есть ли у вольта пасскей для этого сайта (и из списка сайта)?
            const pick = await callBridge("pick", { rpId, allow });
            if (!pick || !pick.name) return origGet(options); // нет — родной путь
            const cd = clientData("webauthn.get", pk.challenge);
            const hash = await sha256(cd);
            const r = await callBridge("get", { name: pick.name, hash: bufToB64url(hash) });
            const resp = {
                clientDataJSON: cd,
                authenticatorData: b64urlToBuf(r.auth_data),
                signature: b64urlToBuf(r.sig),
                userHandle: r.user_id ? b64urlToBuf(r.user_id) : null,
            };
            // AuthenticationResponseJSON (W3C L3): все буферы base64url.
            const respJSON = {
                clientDataJSON: bufToB64url(cd),
                authenticatorData: bufToB64url(resp.authenticatorData),
                signature: bufToB64url(resp.signature),
                userHandle: resp.userHandle ? bufToB64url(resp.userHandle) : null,
            };
            return credential(b64urlToBuf(r.cred_id), resp, respJSON);
        } catch (e) {
            // Наш путь не сложился — отдаём сайту родной WebAuthn, а не
            // ошибку: пасскей мог лежать на самом ключе.
            if (String(e.message) === "xfloat-skip") return origGet(options);
            return origGet(options);
        }
    };

    navigator.credentials.create = async function (options) {
        const pk = options && options.publicKey;
        if (!pk) return origCreate(options);
        try {
            const rpId = (pk.rp && pk.rp.id) || window.location.hostname;
            let decision = await callBridge("mayCreate", { rpId });
            if (decision && decision.locked) {
                await callBridge("wake", {});
                for (let i = 0; i < 90 && decision && decision.locked; i++) {
                    await new Promise((r) => setTimeout(r, 1000));
                    decision = await callBridge("mayCreate", { rpId });
                }
            }
            if (!decision || !decision.ok) return origCreate(options); // выключено — платформе
            const user = pk.user || {};
            const r = await callBridge("create", {
                rpid: rpId,
                user_name: user.name || "",
                user_id: user.id ? bufToB64url(asBuf(user.id)) : "",
                rp_name: (pk.rp && pk.rp.name) || rpId,
            });
            const cd = clientData("webauthn.create", pk.challenge);
            // authData и SPKI открытого ключа приходят от службы отдельно:
            // getAuthenticatorData обязан отдавать ИМЕННО authData (раньше
            // тут по ошибке лежал весь attestationObject), getPublicKey —
            // SPKI DER; их читают и сайты, и toJSON по W3C L3.
            const resp = {
                clientDataJSON: cd,
                attestationObject: b64urlToBuf(r.attestation_object),
                getTransports: () => ["internal"],
                getAuthenticatorData: () => b64urlToBuf(r.auth_data),
                getPublicKey: () => b64urlToBuf(r.public_key),
                getPublicKeyAlgorithm: () => r.public_key_alg || -7,
            };
            // RegistrationResponseJSON (W3C L3).
            const respJSON = {
                clientDataJSON: bufToB64url(cd),
                attestationObject: bufToB64url(resp.attestationObject),
                authenticatorData: bufToB64url(b64urlToBuf(r.auth_data)),
                transports: ["internal"],
                publicKey: bufToB64url(b64urlToBuf(r.public_key)),
                publicKeyAlgorithm: r.public_key_alg || -7,
            };
            return credential(b64urlToBuf(r.cred_id), resp, respJSON);
        } catch (e) {
            return origCreate(options);
        }
    };
})();
