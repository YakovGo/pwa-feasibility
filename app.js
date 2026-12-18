import * as v from './vault.js';

const OWNER = 'demo-user', DB = 'map-feasibility', RES = 'map-feasibility-results';
const $ = (id) => document.getElementById(id);
let raw = null; // unlocked raw key: memory only, lost on reload

// ---- results ----
let results = {};
try { results = JSON.parse(localStorage.getItem(RES)) ?? {}; } catch {}
function report(group, key, state, text) {
  (results[group] ??= {})[key] = { state, text, at: new Date().toISOString(), online: navigator.onLine };
  try { localStorage.setItem(RES, JSON.stringify(results)); } catch {}
  render();
}
function render() {
  for (const ul of document.querySelectorAll('ul[data-for]'))
    ul.replaceChildren(...Object.values(results[ul.dataset.for] ?? {}).map((r) =>
      Object.assign(document.createElement('li'), { className: r.state, textContent: r.text })));
}

// ---- storage: "server" holds only what a real server would receive ----
const db = () => new Promise((ok, no) => {
  const r = indexedDB.open(DB, 1);
  r.onupgradeneeded = () => r.result.createObjectStore('kv');
  r.onsuccess = () => ok(r.result);
  r.onerror = () => no(r.error);
});
async function kv(mode, fn) {
  const d = await db();
  try {
    return await new Promise((ok, no) => {
      const t = d.transaction('kv', mode), q = fn(t.objectStore('kv'));
      t.oncomplete = () => ok(q.result);
      t.onabort = t.onerror = () => no(t.error);
    });
  } finally { d.close(); }
}
const get = (k) => kv('readonly', (s) => s.get(k));
const put = (k, val) => kv('readwrite', (s) => s.put(val, k));
const need = async (k, msg) => { const x = await get(k); if (!x) throw new Error(msg); return x; };
const needRaw = () => { if (!raw) throw new Error('קודם להצפין בסעיף 2 או לפתוח את התוכן'); return raw; };
async function readWith(rawKey) {
  const s = await get('server');
  return v.open(await v.importDek(rawKey), OWNER, s.record);
}

// A failure is stored under the button id and removed when the same action succeeds.
function on(id, group, fn) {
  $(id).addEventListener('click', async () => {
    $(id).disabled = true;
    try {
      await fn();
      if (results[group]?.[id]) { delete results[group][id]; localStorage.setItem(RES, JSON.stringify(results)); render(); }
    } catch (e) {
      report(group, id, 'fail', `${e.name === 'Error' ? '' : e.name + ': '}${e.message}`);
    } finally { $(id).disabled = false; }
  });
}

// ---- 1 environment ----
on('env', 'env', async () => {
  const r = (k, good, t) => report('env', k, good ? 'ok' : 'fail', t);
  r('secure', isSecureContext && !!crypto.subtle, 'חיבור מאובטח ומנגנון הצפנה');
  await put('probe', 1);
  r('idb', (await get('probe')) === 1, 'שמירה מקומית');
  const P = window.PublicKeyCredential;
  r('platform', !!P && await P.isUserVerifyingPlatformAuthenticatorAvailable(), 'אימות מובנה במכשיר');
  const caps = await P?.getClientCapabilities?.();
  report('env', 'prf', 'info', `תמיכת הדפדפן בגזירת מפתח: ${caps?.['extension:prf'] ?? 'לא דווח'}`);
  report('env', 'display', 'info', matchMedia('(display-mode: standalone)').matches ? 'נפתח כאפליקציה מותקנת' : 'נפתח בדפדפן');
  report('env', 'persist', 'info', `אחסון קבוע: ${await navigator.storage?.persist?.() ? 'אושר' : 'לא אושר'}`);
});

// ---- 2 encryption + recovery ----
on('create', 'vault', async () => {
  const text = $('text').value;
  if (!text) throw new Error('חסר טקסט דמה');
  const key = v.newRawKey(), code = await v.newRecoveryCode();
  const server = {
    wrapped: await v.wrapKey(key, OWNER, 'recovery', code),
    record: await v.seal(await v.importDek(key), OWNER, 'r1', 1, text),
  };
  await kv('readwrite', (s) => { s.delete('bio'); s.delete('pin'); return s.put(server, 'server'); });
  raw = key;
  $('code').textContent = code;
  for (const g of ['vault', 'bio', 'pin', 'offline']) delete results[g];
  const blob = JSON.stringify(await get('server'));
  const leak = [text, v.toB64(new TextEncoder().encode(text)), v.toB64(key), code, code.replaceAll('-', '')].some((x) => blob.includes(x));
  report('vault', 'leak', leak ? 'fail' : 'ok', 'העותק לשרת אינו כולל את הטקסט, המפתח או הקוד');
  let rejected = false;
  try { await v.unwrapKey(server.wrapped, OWNER, await v.newRecoveryCode()); } catch { rejected = true; }
  report('vault', 'wrong', rejected ? 'ok' : 'fail', 'קוד שחזור אחר נדחה');
});
on('recover', 'vault', async () => {
  const s = await need('server', 'קודם להצפין טקסט');
  let key;
  try { key = await v.unwrapKey(s.wrapped, OWNER, $('recIn').value); } catch { throw new Error('הקוד אינו נכון'); }
  await readWith(key);
  raw = key;
  report('vault', 'restored', 'ok', 'התוכן שוחזר מהעותק לשרת ומהקוד בלבד');
});

// ---- 3 fingerprint (WebAuthn PRF) ----
async function prfSecret(bio) {
  const a = await navigator.credentials.get({ publicKey: {
    challenge: v.random(32), userVerification: 'required', timeout: 60000,
    allowCredentials: [{ type: 'public-key', id: v.fromB64(bio.id) }],
    extensions: { prf: { eval: { first: v.fromB64(bio.salt) } } },
  } });
  const out = a.getClientExtensionResults().prf?.results?.first;
  if (!out) throw new Error('המכשיר אימת אותך אך לא סיפק מפתח. צריך קוד אישי');
  return new Uint8Array(out);
}
on('bioSet', 'bio', async () => {
  const key = needRaw(), salt = v.random(32);
  const c = await navigator.credentials.create({ publicKey: {
    rp: { name: 'בדיקה' }, user: { id: v.random(16), name: 'בדיקה', displayName: 'בדיקה' },
    challenge: v.random(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' },
    timeout: 60000, extensions: { prf: { eval: { first: salt } } },
  } });
  report('bio', 'enabled', 'info', `המכשיר דיווח על גזירת מפתח: ${c.getClientExtensionResults().prf?.enabled ?? 'לא דווח'}`);
  const bio = { id: v.toB64(new Uint8Array(c.rawId)), salt: v.toB64(salt) };
  bio.wrapped = await v.wrapKey(key, OWNER, 'prf', await prfSecret(bio));
  await put('bio', bio);
  report('bio', 'set', 'ok', 'הוגדרה פתיחה באימות המכשיר');
});
on('bioOpen', 'bio', async () => {
  const bio = await need('bio', 'קודם להגדיר');
  const key = await v.unwrapKey(bio.wrapped, OWNER, await prfSecret(bio));
  await readWith(key);
  raw = key;
  const off = !navigator.onLine;
  report('bio', off ? 'openOffline' : 'open', 'ok', `התוכן נפתח באימות המכשיר${off ? ', ללא רשת' : ''}`);
});

// ---- 4 personal code ----
on('pinSet', 'pin', async () => {
  const key = needRaw();
  if ($('pin').value.length < 6) throw new Error('צריך לפחות 6 תווים');
  await put('pin', await v.wrapKey(key, OWNER, 'pin', $('pin').value));
  $('pin').value = '';
  report('pin', 'set', 'ok', 'הוגדר קוד אישי, שמור במכשיר בלבד');
});
on('pinOpen', 'pin', async () => {
  const w = await need('pin', 'קודם להגדיר'), t = performance.now();
  let key;
  try { key = await v.unwrapKey(w, OWNER, $('pin').value); } catch { throw new Error('הקוד אינו נכון'); }
  const ms = Math.round(performance.now() - t), off = !navigator.onLine;
  await readWith(key);
  raw = key;
  $('pin').value = '';
  report('pin', off ? 'openOffline' : 'open', 'ok', `התוכן נפתח בקוד תוך ${ms} אלפיות שנייה${off ? ', ללא רשת' : ''}`);
});

// ---- 5 offline ----
on('offline', 'offline', async () => {
  let reachable = true;
  try { await fetch(`ping?${Date.now()}`, { cache: 'no-store' }); } catch { reachable = false; }
  if (reachable) throw new Error('יש עדיין חיבור. להפעיל מצב טיסה, לכבות Wi-Fi ולנסות שוב');
  const nav = performance.getEntriesByType('navigation')[0];
  if (!navigator.serviceWorker.controller || !(nav?.workerStart > 0)) throw new Error('לפתוח מחדש את הדף אחרי הניתוק');
  await need('server', 'התוכן המוצפן לא נשמר');
  report('offline', 'shell', 'ok', 'השרת מנותק, והדף והתוכן המוצפן זמינים');
});

// ---- 6 local notification ----
on('notify', 'notify', async () => {
  const p = await Notification.requestPermission();
  if (p !== 'granted') throw new Error(`אין הרשאה להתראות (${p})`);
  await (await navigator.serviceWorker.ready).showNotification('יש עדכון באפליקציה', { tag: 'demo', icon: 'icon-192.png', lang: 'he', dir: 'rtl' });
  report('notify', 'shown', 'info', 'נשלחה בקשה להציג. לוודא שההתראה הופיעה');
});

// ---- 7 finish ----
on('send', 'send', async () => {
  const { send, ...rest } = results;
  const lines = Object.entries(rest).flatMap(([g, rs]) => Object.values(rs).map((r) => `${g} | ${r.state} | ${r.text}`));
  await navigator.clipboard.writeText([navigator.userAgent, `${innerWidth}x${innerHeight}`, ...lines].join('\n'));
  report('send', 'sent', 'ok', 'התוצאות הועתקו. אפשר להדביק אותן בשיחה');
});
on('reset', 'send', async () => {
  await new Promise((ok, no) => {
    const r = indexedDB.deleteDatabase(DB);
    r.onsuccess = ok;
    r.onerror = () => no(r.error);
    r.onblocked = () => no(new Error('לסגור חלונות נוספים של הבדיקה'));
  });
  localStorage.removeItem(RES);
  results = {};
  raw = null;
  $('code').textContent = $('recIn').value = $('pin').value = '';
  render();
});

render();
navigator.serviceWorker?.register('sw.js').catch((e) => report('offline', 'sw', 'fail', `העותק המקומי לא הותקן: ${e.message}`));
