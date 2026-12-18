// Браузер для MCP (xfloat_web): безоконный Chrome по протоколу DevTools,
// без единой npm-зависимости — только fetch и WebSocket, встроенные в Node.
//
// Зачем так, а не Playwright: пакет из npm — это чужой код рядом с
// секретами и сотня мегабайт; здесь — один файл, который читается за
// пять минут. Chrome берём системный.
//
// Протокол: на stdin — ОДИН JSON с командой, на stdout — ОДИН JSON с
// ответом. Логин и пароль приходят на stdin (не в аргументах и не в
// окружении — их видно в ps). Главное правило: пароль вводится ТОЛЬКО на
// странице с адресом записи (allow_host). Модель может попросить открыть
// что угодно, но подставить пароль на чужой сайт xFloat не даст.
'use strict';
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

async function getJson(url, opts) {
  const r = await fetch(url, opts);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}

/** Поднять (или найти уже поднятый) безоконный Chrome этой сессии MCP. */
async function browser(cmd) {
  const portFile = path.join(cmd.profile, 'DevToolsActivePort');
  const alive = async () => {
    try {
      const port = fs.readFileSync(portFile, 'utf8').split('\n')[0].trim();
      await getJson(`http://127.0.0.1:${port}/json/version`);
      return port;
    } catch (_) {
      return null;
    }
  };
  let port = await alive();
  if (port) return port;
  try { fs.unlinkSync(portFile); } catch (_) {}
  fs.mkdirSync(cmd.profile, { recursive: true, mode: 0o700 });
  const child = spawn(cmd.chrome, [
    '--headless=new',
    '--remote-debugging-port=0',
    '--remote-allow-origins=*',
    `--user-data-dir=${cmd.profile}`,
    '--no-first-run', '--no-default-browser-check', '--disable-extensions',
    '--disable-sync', '--password-store=basic', '--window-size=1280,900',
    'about:blank',
  ], { detached: true, stdio: 'ignore' });
  child.unref();
  for (let i = 0; i < 100; i++) {
    await sleep(150);
    port = await alive();
    if (port) return port;
  }
  throw new Error('Chrome не поднялся за 15 с');
}

/** Соединение с вкладкой: send(method, params) → result. */
async function connect(port) {
  let pages = (await getJson(`http://127.0.0.1:${port}/json/list`)).filter((t) => t.type === 'page');
  if (!pages.length) {
    pages = [await getJson(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })];
  }
  const ws = new WebSocket(pages[0].webSocketDebuggerUrl);
  await new Promise((ok, bad) => {
    ws.onopen = ok;
    ws.onerror = () => bad(new Error('нет связи с вкладкой Chrome'));
  });
  let seq = 0;
  const wait = new Map();
  const events = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && wait.has(msg.id)) {
      const { ok, bad } = wait.get(msg.id);
      wait.delete(msg.id);
      msg.error ? bad(new Error(msg.error.message)) : ok(msg.result);
    } else if (msg.method) {
      events.push(msg);
    }
  };
  const send = (method, params = {}) =>
    new Promise((ok, bad) => {
      const id = ++seq;
      wait.set(id, { ok, bad });
      ws.send(JSON.stringify({ id, method, params }));
    });
  return { send, events, close: () => ws.close() };
}

async function evaluate(t, expr) {
  const r = await t.send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) {
    throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  }
  return r.result.value;
}

/** Дождаться, пока страница успокоится: загрузка + пауза без перерисовок. */
async function settle(t, ms = 20000) {
  const end = Date.now() + ms;
  await sleep(300);
  while (Date.now() < end) {
    try {
      if ((await evaluate(t, 'document.readyState')) === 'complete') break;
    } catch (_) {/* страница в переходе */}
    await sleep(200);
  }
  await sleep(700);
}

async function host(t) {
  try {
    return await evaluate(t, 'location.hostname');
  } catch (_) {
    return '';
  }
}

function hostAllowed(h, allow) {
  if (!allow || !h) return false;
  h = h.toLowerCase();
  allow = allow.toLowerCase();
  return h === allow || h.endsWith('.' + allow);
}

// ── Секрет — только на «чистую» страницу записи (находка №3 ревью) ──
//
// Раньше модель могла: eval → сменить action формы на свой хост, потом
// fill {{password}} submit; или fill пароля в обычное поле и eval с btoa.
// Правила:
// * адрес страницы сверяем по данным DevTools (Page.getFrameTree), а не
//   по location из страницы: скрипт страницы подменить их не может;
// * совпасть должны хост (или его поддомен), схема (https, если в записи
//   не http://) и порт, если он указан в записи;
// * на документ, где выполнялся eval модели, секрет не вводится; и
//   наоборот — где введён пароль, eval закрыт. Документ опознаём по
//   loaderId (меняется при каждой загрузке, страница его не трогает);
// * вкладка одна: всплывающее окно со старым скриптом достало бы пароль
//   через opener;
// * {{password}} — только в поле type=password.
// * код 2FA ({{totp}} и вход) — по тем же правилам, что пароль: его
//   считает служба, модель его не видит, вводится только на адрес записи.
const taintFile = (cmd) => path.join(cmd.profile, 'xf-taint.json');
function taintLoad(cmd) {
  try { return JSON.parse(fs.readFileSync(taintFile(cmd), 'utf8')); } catch (_) { return { evaled: [], typed: [] }; }
}
function taintSave(cmd, s) {
  s.evaled = (s.evaled || []).slice(-200);
  s.typed = (s.typed || []).slice(-200);
  fs.writeFileSync(taintFile(cmd), JSON.stringify(s), { mode: 0o600 });
}
async function docOf(t) {
  const r = await t.send('Page.getFrameTree');
  return { id: r.frameTree.frame.loaderId, url: r.frameTree.frame.url || '' };
}
function urlAllowed(u, cmd) {
  let x;
  try { x = new URL(u); } catch (_) { return false; }
  if (!hostAllowed(x.hostname, cmd.allow_host)) return false;
  if (x.protocol !== (cmd.allow_scheme || 'https') + ':') return false;
  if (cmd.allow_port) {
    const port = x.port || (x.protocol === 'http:' ? '80' : '443');
    if (port !== String(cmd.allow_port)) return false;
  }
  return true;
}
async function secretGate(t, cmd) {
  const d = await docOf(t);
  if (!urlAllowed(d.url, cmd)) {
    const want = `${cmd.allow_scheme || 'https'}://${cmd.allow_host}${cmd.allow_port ? ':' + cmd.allow_port : ''}`;
    throw new Error(`страница «${d.url || '—'}», а запись — для «${want}». Секрет на чужой адрес не вводится`);
  }
  const s = taintLoad(cmd);
  if ((s.evaled || []).includes(d.id)) {
    throw new Error('на этой странице выполнялся eval — секрет на неё не вводится; открой её заново (url) и повтори');
  }
  const pages = (await getJson(`http://127.0.0.1:${t.port}/json/list`)).filter((x) => x.type === 'page');
  if (pages.length > 1) {
    throw new Error('в сессии открыто несколько вкладок — секрет не вводится; закрой сессию (close) и повтори вход');
  }
  s.typed = [...(s.typed || []), d.id];
  taintSave(cmd, s);
}

// Снимок страницы для модели: текст + пронумерованные элементы, чтобы
// следующим шагом можно было сказать «нажми 7» или «впиши в 3».
const SNAPSHOT = `(() => {
  const vis = (e) => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const label = (e) => {
    if (e.labels && e.labels[0]) return e.labels[0].innerText.trim();
    return (e.getAttribute('aria-label') || e.getAttribute('placeholder') || e.getAttribute('title') ||
            e.getAttribute('name') || '').trim();
  };
  document.querySelectorAll('[data-xf]').forEach((e) => e.removeAttribute('data-xf'));
  const els = [];
  const q = 'a[href],button,input:not([type=hidden]),select,textarea,[role=button],[role=link],[role=tab],[role=menuitem],[onclick]';
  for (const e of document.querySelectorAll(q)) {
    if (!vis(e) || els.length >= 120) continue;
    const i = els.length + 1;
    e.setAttribute('data-xf', String(i));
    const tag = e.tagName.toLowerCase();
    const type = e.getAttribute('type') || '';
    let text = (e.innerText || e.value || '').trim().replace(/\\s+/g, ' ').slice(0, 80);
    if (tag === 'input' && (type === 'password')) text = '';
    els.push({ i, tag: tag + (type ? ':' + type : ''), text, label: label(e).slice(0, 60),
               href: tag === 'a' ? (e.getAttribute('href') || '').slice(0, 120) : undefined });
  }
  const text = (document.body ? document.body.innerText : '').replace(/\\n{3,}/g, '\\n\\n').slice(0, 14000);
  return { url: location.href, title: document.title, text, elements: els };
})()`;

/** Найти элемент: номер из снимка, CSS-селектор или видимый текст/подпись. */
function finder(target) {
  return `((target) => {
    if (/^\\d+$/.test(target)) return document.querySelector('[data-xf="' + target + '"]');
    try { const e = document.querySelector(target); if (e) return e; } catch (_) {}
    const low = target.toLowerCase();
    const all = [...document.querySelectorAll('a,button,input,select,textarea,label,[role=button],[role=link],[role=tab],[role=menuitem]')];
    const txt = (e) => ((e.innerText || e.value || '') + ' ' + (e.getAttribute('aria-label') || '') + ' ' +
      (e.getAttribute('placeholder') || '') + ' ' + (e.getAttribute('name') || '')).toLowerCase();
    let e = all.find((x) => txt(x).trim() === low) || all.find((x) => txt(x).includes(low));
    if (e && e.tagName === 'LABEL' && e.control) e = e.control;
    return e || null;
  })(${JSON.stringify(target)})`;
}

/** Ввести текст в элемент как человек: фокус, очистка, вставка. */
async function typeInto(t, sel, value) {
  const ok = await evaluate(t, `(() => { const e = ${sel}; if (!e) return false;
    e.scrollIntoView({block: 'center'}); e.focus();
    if ('select' in e) e.select();
    return true; })()`);
  if (!ok) return false;
  await evaluate(t, `(() => { const e = document.activeElement; if (!e) return;
    const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const set = Object.getOwnPropertyDescriptor(proto, 'value').set; set.call(e, '');
    e.dispatchEvent(new Event('input', {bubbles: true})); })()`);
  await t.send('Input.insertText', { text: value });
  await evaluate(t, `document.activeElement && document.activeElement.dispatchEvent(new Event('change', {bubbles: true}))`);
  return true;
}

async function pressEnter(t) {
  for (const type of ['keyDown', 'keyUp']) {
    await t.send('Input.dispatchKeyEvent', { type, key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: type === 'keyDown' ? '\r' : undefined });
  }
}

const PASS_FIELD = `[...document.querySelectorAll('input[type=password]')].find((e) => e.getBoundingClientRect().width > 0) || null`;
const USER_FIELD = `(() => {
  const vis = (e) => e.getBoundingClientRect().width > 0;
  const all = [...document.querySelectorAll('input')].filter(vis);
  const pw = all.findIndex((e) => e.type === 'password');
  const cand = all.filter((e) => ['text', 'email', 'tel', ''].includes(e.type) || !e.type);
  const named = cand.find((e) => /user|login|email|mail|name|account|ident/i.test(
    (e.name || '') + (e.id || '') + (e.autocomplete || '') + (e.placeholder || '')));
  if (named) return named;
  if (pw > 0) { for (let i = pw - 1; i >= 0; i--) if (cand.includes(all[i])) return all[i]; }
  return cand[0] || null;
})()`;

// Поле кода 2FA: autocomplete=one-time-code, иначе по имени/подписи.
const OTP_FIELD = `(() => {
  const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; };
  const kinds = ['', 'text', 'number', 'tel', 'password'];
  const all = [...document.querySelectorAll('input')].filter((e) => vis(e) && !e.disabled && !e.readOnly &&
    kinds.includes((e.getAttribute('type') || '').toLowerCase()));
  const by = all.find((e) => (e.autocomplete || '').toLowerCase() === 'one-time-code');
  if (by) return by;
  const words = (e) => [e.name, e.id, e.placeholder, e.getAttribute('aria-label'),
    e.labels && e.labels[0] ? e.labels[0].innerText : ''].join(' ');
  return all.find((e) => /otp|totp|2fa|mfa|tfa|one.?time|passcode|two.?factor|auth.?code|security.?code|verification|код/i
    .test(words(e))) || null;
})()`;

// Код 2FA: текущий, а если он истекает, пока грузилась страница после
// пароля, — следующий. Оба пришли от службы, модель их не видит.
function totpNow(cmd) {
  const age = (Date.now() - (cmd.totp_at || Date.now())) / 1000;
  return cmd.totp_next && age >= (cmd.totp_left || 30) - 2 ? cmd.totp_next : cmd.totp;
}

async function submitForm(t) {
  const clicked = await evaluate(t, `(() => {
    const f = (document.activeElement && document.activeElement.form) || document.querySelector('form');
    const b = (f || document).querySelector('button[type=submit],input[type=submit],button:not([type])');
    if (b) { b.click(); return true; } return false; })()`);
  if (!clicked) await pressEnter(t);
}

async function login(t, cmd) {
  const h = await host(t);
  if (!hostAllowed(h, cmd.allow_host) || !urlAllowed((await docOf(t)).url, cmd)) {
    throw new Error(`страница на «${h || '—'}», а запись — для «${cmd.allow_host}». Пароль на чужой адрес не вводится`);
  }
  let steps = [];
  for (let round = 0; round < 3; round++) {
    const hasPass = await evaluate(t, `!!(${PASS_FIELD})`);
    const hasUser = await evaluate(t, `!!(${USER_FIELD})`);
    if (!hasPass && !hasUser) break;
    if (hasUser && cmd.user) {
      await typeInto(t, USER_FIELD, cmd.user);
      steps.push('логин');
    }
    if (hasPass) {
      if (!hostAllowed(await host(t), cmd.allow_host)) throw new Error('адрес сменился посреди входа — пароль не введён');
      await secretGate(t, cmd);
      await typeInto(t, PASS_FIELD, cmd.pass);
      steps.push('пароль');
      // Форма «пароль + код» на одной странице.
      if (cmd.totp && await evaluate(t, `(() => { const o = ${OTP_FIELD}; return !!o && o !== (${PASS_FIELD}); })()`)) {
        await secretGate(t, cmd);
        await typeInto(t, OTP_FIELD, totpNow(cmd));
        steps.push('код 2FA');
      }
    }
    // Отправить: кнопка формы, иначе Enter.
    await submitForm(t);
    await settle(t);
    if (hasPass) break; // пароль ввели — дальше двухшаговых форм нет
  }
  // Код 2FA отдельной страницей после пароля. Те же правила, что у
  // пароля: адрес записи, документ без eval модели, одна вкладка.
  let code = steps.includes('код 2FA');
  if (steps.includes('пароль') && !code && await evaluate(t, `!!(${OTP_FIELD})`)) {
    if (!cmd.totp) {
      steps.push('похоже, страница просит код 2FA, а в записи его нет');
    } else {
      await secretGate(t, cmd);
      await typeInto(t, OTP_FIELD, totpNow(cmd));
      steps.push('код 2FA');
      code = true;
      await submitForm(t);
      await settle(t);
    }
  }
  // Честная проверка: видимое поле пароля осталось — вход НЕ прошёл
  // (неверный пароль, капча, 2FA на той же странице). Прежде писали
  // «вошёл» по факту нажатия кнопки, а страница оставалась формой входа.
  if (code && await evaluate(t, `!!(${OTP_FIELD})`)) {
    steps.push('поле кода 2FA осталось на месте — код, похоже, не принят');
  } else if (steps.includes('пароль') && !code && await evaluate(t, `!!(${PASS_FIELD})`)) {
    steps.push('форма входа осталась на месте — вход, похоже, не прошёл (пароль, капча или 2FA)');
  }
  return steps;
}

async function main() {
  const cmd = await readStdin();
  if (cmd.action === 'close') {
    try {
      const port = fs.readFileSync(path.join(cmd.profile, 'DevToolsActivePort'), 'utf8').split('\n')[0].trim();
      const v = await getJson(`http://127.0.0.1:${port}/json/version`);
      const ws = new WebSocket(v.webSocketDebuggerUrl);
      await new Promise((ok) => { ws.onopen = ok; ws.onerror = ok; });
      ws.send(JSON.stringify({ id: 1, method: 'Browser.close' }));
      await sleep(300);
    } catch (_) {}
    fs.rmSync(cmd.profile, { recursive: true, force: true });
    return { ok: true, closed: true };
  }
  const port = await browser(cmd);
  const t = await connect(port);
  t.port = port;
  await t.send('Page.enable');
  await t.send('Runtime.enable');
  await t.send('Security.setIgnoreCertificateErrors', { ignore: !!cmd.insecure });
  const out = { ok: true, did: [] };
  try {
    if (cmd.url) {
      const r = await t.send('Page.navigate', { url: cmd.url });
      if (r.errorText) {
        const tls = /CERT|SSL/i.test(r.errorText);
        throw new Error(`${cmd.url}: ${r.errorText}` +
          (tls ? ' — сертификат не доверенный; если это свой сервер в своей сети, повтори с insecure_tls=true' : ''));
      }
      await settle(t);
      out.did.push('открыл ' + cmd.url);
    }
    switch (cmd.action) {
      case 'open':
      case 'text':
        break;
      case 'login':
        out.did.push('вход: ' + ((await login(t, cmd)).join(' + ') || 'полей входа не нашлось'));
        break;
      case 'click': {
        const ok = await evaluate(t, `(() => { const e = ${finder(cmd.target)}; if (!e) return false;
          e.scrollIntoView({block: 'center'}); e.click(); return true; })()`);
        if (!ok) throw new Error(`не нашёл, что нажать: «${cmd.target}»`);
        await settle(t);
        out.did.push('нажал ' + cmd.target);
        break;
      }
      case 'fill': {
        let v = cmd.value ?? '';
        if (v === '{{password}}' || v === '{{username}}' || v === '{{totp}}') {
          if (!hostAllowed(await host(t), cmd.allow_host)) {
            throw new Error(`секрет записи вводится только на «${cmd.allow_host}»`);
          }
          if (v === '{{password}}') {
            const isPw = await evaluate(t, `(() => { const e = ${finder(cmd.target)};
              return !!e && e.tagName === 'INPUT' && (e.getAttribute('type') || '').toLowerCase() === 'password'; })()`);
            if (!isPw) throw new Error('{{password}} вводится только в поле пароля (input type=password)');
            await secretGate(t, cmd);
          }
          if (v === '{{totp}}') {
            if (!cmd.totp) throw new Error('кода 2FA у записи нет');
            const isCode = await evaluate(t, `(() => { const e = ${finder(cmd.target)};
              return !!e && e.tagName === 'INPUT' &&
                ['', 'text', 'number', 'tel', 'password'].includes((e.getAttribute('type') || '').toLowerCase()); })()`);
            if (!isCode) throw new Error('{{totp}} вводится только в поле ввода (input text/number/tel/password)');
            await secretGate(t, cmd);
          }
          v = v === '{{password}}' ? cmd.pass : v === '{{totp}}' ? totpNow(cmd) : cmd.user;
        }
        if (!(await typeInto(t, finder(cmd.target), v))) throw new Error(`не нашёл поле: «${cmd.target}»`);
        out.did.push('заполнил ' + cmd.target);
        if (cmd.submit) {
          await pressEnter(t);
          await settle(t);
          out.did.push('отправил');
        }
        break;
      }
      case 'eval': {
        const d = await docOf(t);
        const s = taintLoad(cmd);
        if ((s.typed || []).includes(d.id)) {
          throw new Error('на этой странице вводился пароль — eval на ней закрыт; открой страницу заново (url)');
        }
        s.evaled = [...(s.evaled || []), d.id];
        taintSave(cmd, s);
        out.result = await evaluate(t, cmd.js);
        break;
      }
      case 'back':
        await evaluate(t, 'history.back()');
        await settle(t);
        break;
      case 'screenshot':
        break;
      default:
        throw new Error('неизвестное действие: ' + cmd.action);
    }
    if (cmd.shot) {
      const r = await t.send('Page.captureScreenshot', { format: 'png' });
      fs.writeFileSync(cmd.shot, Buffer.from(r.data, 'base64'));
      out.shot = cmd.shot;
    }
    Object.assign(out, await evaluate(t, SNAPSHOT));
  } finally {
    t.close();
  }
  return out;
}

main()
  .then((r) => { process.stdout.write(JSON.stringify(r)); process.exit(0); })
  .catch((e) => { process.stdout.write(JSON.stringify({ ok: false, error: String(e.message || e) })); process.exit(0); });
