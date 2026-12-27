// encr container format v1. See README for the full description.
import { argon2id } from 'hash-wasm';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { gcm, gcmsiv } from '@noble/ciphers/aes.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';

const PREFIX = 'encr1.';
const SALT = 32;
const FIXED = 3 + SALT;
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

// IDs are part of the format: never renumber, only add.
export const KEMS = {
  0: { name: 'None', kem: null, x: false },
  1: { name: 'ML-KEM-768', kem: ml_kem768, x: false },
  2: { name: 'ML-KEM-1024', kem: ml_kem1024, x: false },
  3: { name: 'ML-KEM-1024 + X25519', kem: ml_kem1024, x: true },
};
export const CIPHERS = {
  1: { name: 'AES-256-GCM', layers: [gcm] },
  2: { name: 'AES-256-GCM-SIV', layers: [gcmsiv] },
  3: { name: 'XChaCha20-Poly1305', layers: [xchacha20poly1305] },
  4: { name: 'XChaCha20 inside AES-256', layers: [xchacha20poly1305, gcmsiv] },
};
export const HARDENING = {
  1: { name: 'Argon2id, 64 MB', memorySize: 65536, iterations: 3, parallelism: 4 },
  2: { name: 'Argon2id, 256 MB', memorySize: 262144, iterations: 4, parallelism: 4 },
};

export class EncrError extends Error {}

const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const wipe = (...a) => a.forEach((b) => b?.fill(0));
const concat = (...a) => {
  const out = new Uint8Array(a.reduce((n, b) => n + b.length, 0));
  let o = 0;
  for (const b of a) { out.set(b, o); o += b.length; }
  return out;
};

export const toB64 = (b) => {
  let s = '';
  for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
export const fromB64 = (s) =>
  Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

async function stretch(password, salt, id) {
  const { memorySize, iterations, parallelism } = HARDENING[id];
  const pw = enc.encode(password.normalize('NFKC'));
  try {
    return await argon2id({ password: pw, salt, memorySize, iterations, parallelism, hashLength: 64, outputType: 'binary' });
  } catch {
    throw new EncrError('This device ran out of memory for the password hardening step. Close some tabs, or use the 64 MB setting.');
  } finally { wipe(pw); }
}

const expand = (root, label, n) => hkdf(sha512, root, undefined, enc.encode('encr1 ' + label), n);

// The KEM key pairs are rebuilt from the password each time, so nothing extra needs storing.
function keyPairs(root, suite) {
  const kemSeed = expand(root, 'ml-kem seed', 64);
  const kem = suite.kem.keygen(kemSeed);
  wipe(kemSeed);
  const xSecret = suite.x ? expand(root, 'x25519 secret', 32) : null;
  return { kem, xSecret };
}

// The final key always depends on the password root AND every shared secret, and is
// bound to the whole header, so the KEM layer can only add strength.
function layerKeys(root, secrets, header, layers) {
  const ikm = concat(root, ...secrets);
  const salt = sha512(header);
  const okm = hkdf(sha512, ikm, salt, enc.encode('encr1 layers'), layers.length * 56);
  wipe(ikm);
  return layers.map((fn, i) => ({
    fn,
    key: okm.slice(i * 56, i * 56 + 32),
    // Safe to derive: the key is unique per message because the salt is.
    nonce: okm.slice(i * 56 + 32, i * 56 + 32 + (fn === xchacha20poly1305 ? 24 : 12)),
  }));
}

/** entries: [{label, text}] */
export async function encrypt(entries, password, { kem = 3, cipher = 4, hardening = 1 } = {}) {
  if (!password) throw new EncrError('Enter a password.');
  if (!KEMS[kem] || !CIPHERS[cipher] || !HARDENING[hardening]) throw new EncrError('Unknown encryption setting.');
  let json = JSON.stringify(entries.map((e) => [e.label, e.text]));
  // Pad with JSON whitespace to a 256-byte step so the exact length is not exposed.
  const len = enc.encode(json).length;
  json += ' '.repeat((256 - (len % 256)) % 256);

  const salt = random(SALT);
  const root = await stretch(password, salt, hardening);
  const suite = KEMS[kem];
  const secrets = [], parts = [Uint8Array.of(kem, cipher, hardening), salt];
  if (suite.kem) {
    const { kem: pair, xSecret } = keyPairs(root, suite);
    const { cipherText, sharedSecret } = suite.kem.encapsulate(pair.publicKey);
    parts.push(cipherText); secrets.push(sharedSecret);
    if (suite.x) {
      const eph = random(32);
      parts.push(x25519.getPublicKey(eph));
      secrets.push(x25519.getSharedSecret(eph, x25519.getPublicKey(xSecret)));
      wipe(eph, xSecret);
    }
    wipe(pair.secretKey);
  }
  const header = concat(...parts);
  let data = enc.encode(json);
  for (const { fn, key, nonce } of layerKeys(root, secrets, header, CIPHERS[cipher].layers)) {
    const next = fn(key, nonce, header).encrypt(data);
    wipe(data, key);
    data = next;
  }
  wipe(root, ...secrets);
  return PREFIX + toB64(concat(header, data));
}

const headerLength = (s) => FIXED + (s.kem ? s.kem.lengths.cipherText : 0) + (s.x ? 32 : 0);

/** Reads only the public settings; needs no password. Returns null if not an encr message. */
export function inspect(text) {
  try {
    const clean = text.replace(/\s+/g, '');
    if (!clean.startsWith(PREFIX)) return null;
    const bytes = fromB64(clean.slice(PREFIX.length));
    const [kem, cipher, hardening] = bytes;
    if (!KEMS[kem] || !CIPHERS[cipher] || !HARDENING[hardening]) return null;
    if (bytes.length < headerLength(KEMS[kem]) + 16 * CIPHERS[cipher].layers.length) return null;
    return { bytes, kem, cipher, hardening };
  } catch { return null; }
}

export async function decrypt(text, password) {
  const info = inspect(text);
  if (!info) throw new EncrError('This isn’t a complete encr message. Paste all of it, starting with “encr1.”');
  if (!password) throw new EncrError('Enter the password.');
  const { bytes } = info;
  const suite = KEMS[info.kem];
  const n = headerLength(suite);
  const header = bytes.subarray(0, n);
  const root = await stretch(password, header.slice(3, FIXED), info.hardening);
  try {
    const secrets = [];
    if (suite.kem) {
      const { kem: pair, xSecret } = keyPairs(root, suite);
      const end = FIXED + suite.kem.lengths.cipherText;
      secrets.push(suite.kem.decapsulate(header.slice(FIXED, end), pair.secretKey));
      if (suite.x) secrets.push(x25519.getSharedSecret(xSecret, header.slice(end, end + 32)));
      wipe(pair.secretKey, xSecret);
    }
    let data = bytes.slice(n);
    for (const { fn, key, nonce } of layerKeys(root, secrets, header, CIPHERS[info.cipher].layers).reverse()) {
      data = fn(key, nonce, header).decrypt(data);
      wipe(key);
    }
    wipe(...secrets);
    const out = JSON.parse(dec.decode(data)).map(([label, text]) => ({ label, text }));
    wipe(data);
    return out;
  } catch {
    throw new EncrError('Couldn’t decrypt. Either the password is wrong or the message was changed.');
  } finally { wipe(root); }
}
