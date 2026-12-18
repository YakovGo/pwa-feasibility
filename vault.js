// Client-side vault built only on WebCrypto. The data key (DEK) is random;
// every unlock method wraps the same DEK with its own key-encryption key.
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32
const AES = { name: 'AES-GCM', length: 256 };
export const PBKDF2_ITERATIONS = 600000;

export const random = (n) => crypto.getRandomValues(new Uint8Array(n));
export const toB64 = (u) => btoa(String.fromCharCode(...u));
export const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

function base32(bytes) {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; out += ALPHABET[(value >>> bits) & 31]; value &= (1 << bits) - 1; }
  }
  return bits ? out + ALPHABET[(value << (5 - bits)) & 31] : out;
}

async function checksum(body) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(body)));
  return ALPHABET[h[0] & 31] + ALPHABET[h[1] & 31];
}

// 128 random bits (26 chars) + 2 checksum chars, shown as 7 groups of 4.
export async function newRecoveryCode() {
  const body = base32(random(16));
  return (body + await checksum(body)).match(/.{4}/g).join('-');
}

export async function parseRecoveryCode(input) {
  const s = input.toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (s.length !== 28 || s.slice(26) !== await checksum(s.slice(0, 26))) throw new Error('bad-recovery-code');
  return s.slice(0, 26);
}

async function hkdf(secret, salt, info) {
  const k = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) }, k, AES, false, ['encrypt', 'decrypt']);
}

async function kek(method, secret, salt, iterations) {
  if (method === 'recovery') return hkdf(enc.encode(await parseRecoveryCode(secret)), salt, 'vault/recovery/v1');
  if (method === 'prf') return hkdf(secret, salt, 'vault/prf/v1');
  if (method === 'pin') {
    const k = await crypto.subtle.importKey('raw', enc.encode(secret.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, k, AES, false, ['encrypt', 'decrypt']);
  }
  throw new Error('unknown-method');
}

const wrapAad = (owner, method) => enc.encode(JSON.stringify(['wrap', 1, owner, method]));
const recordAad = (owner, id, version) => enc.encode(JSON.stringify(['record', 1, owner, id, version]));

export const newRawKey = () => random(32);
export const importDek = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

export async function wrapKey(raw, owner, method, secret) {
  const salt = random(16), iv = random(12);
  const iterations = method === 'pin' ? PBKDF2_ITERATIONS : undefined;
  const key = await kek(method, secret, salt, iterations);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: wrapAad(owner, method) }, key, raw);
  return { v: 1, method, iterations, salt: toB64(salt), iv: toB64(iv), ct: toB64(new Uint8Array(ct)) };
}

// Returns the raw key so that another unlock method can be added.
export async function unwrapKey(wrapped, owner, secret) {
  const key = await kek(wrapped.method, secret, fromB64(wrapped.salt), wrapped.iterations);
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(wrapped.iv), additionalData: wrapAad(owner, wrapped.method) }, key, fromB64(wrapped.ct)));
}

export async function seal(dek, owner, id, version, text) {
  const iv = random(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: recordAad(owner, id, version) }, dek, enc.encode(text));
  return { v: 1, id, version, iv: toB64(iv), ct: toB64(new Uint8Array(ct)) };
}

export async function open(dek, owner, rec) {
  return dec.decode(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(rec.iv), additionalData: recordAad(owner, rec.id, rec.version) }, dek, fromB64(rec.ct)));
}
