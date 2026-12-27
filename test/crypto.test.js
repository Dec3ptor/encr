import test from 'node:test';
import assert from 'node:assert/strict';
import { argon2id as wasmArgon } from 'hash-wasm';
import { argon2id as nobleArgon } from '@noble/hashes/argon2.js';
import { encrypt, decrypt, inspect, fromB64, toB64, KEMS, CIPHERS } from '../src/crypto.js';

const entries = [{ label: 'Wi-Fi', text: 'pässwörd 🔐\nline two' }, { label: '', text: '' }];

for (const kem of Object.keys(KEMS)) for (const cipher of Object.keys(CIPHERS))
  test(`round trip: ${KEMS[kem].name} / ${CIPHERS[cipher].name}`, async () => {
    const out = await encrypt(entries, 'correct horse', { kem: +kem, cipher: +cipher });
    assert.deepEqual(await decrypt(out, 'correct horse'), entries);
    assert.deepEqual(await decrypt(out.replace(/(.{60})/g, '$1\n'), 'correct horse'), entries);
    await assert.rejects(decrypt(out, 'correct horsf'), /password is wrong/);
  });

test('256 MB hardening round trip', async () => {
  assert.deepEqual(await decrypt(await encrypt(entries, 'p', { hardening: 2 }), 'p'), entries);
});

test('changing any region is rejected', async () => {
  const b = fromB64((await encrypt(entries, 'p')).slice(6));
  // hardening id, salt, KEM ciphertext start/end, X25519 key, body, final tag
  for (const i of [2, 3, 34, 35, 1602, 1603, 1634, 1635, b.length - 1]) {
    const c = b.slice(); c[i] ^= 1;
    await assert.rejects(decrypt('encr1.' + toB64(c), 'p'), undefined, `byte ${i}`);
  }
  for (const [i, v] of [[0, 2], [1, 3], [2, 2]]) {
    const c = b.slice(); c[i] = v;
    await assert.rejects(decrypt('encr1.' + toB64(c), 'p'), undefined, `setting ${i}`);
  }
});

test('same input gives different output each time; length is padded', async () => {
  const a = await encrypt([{ label: '', text: 'a' }], 'p');
  const b = await encrypt([{ label: '', text: 'a much longer secret' }], 'p');
  assert.notEqual(a, await encrypt([{ label: '', text: 'a' }], 'p'));
  assert.equal(a.length, b.length);
});

test('junk and truncated input', async () => {
  for (const s of ['', 'hello', 'encr1.', 'encr1.%%%', 'encr1.AAAA']) assert.equal(inspect(s), null);
  await assert.rejects(decrypt((await encrypt(entries, 'p')).slice(0, -8), 'p'));
});

test('large text', async () => {
  const big = [{ label: '', text: 'x'.repeat(1_000_000) }];
  assert.deepEqual(await decrypt(await encrypt(big, 'p'), 'p'), big);
});

test('Argon2id agrees with an independent implementation', async () => {
  const password = new Uint8Array([1, 2, 3]), salt = new Uint8Array(32).fill(7);
  const a = await wasmArgon({ password, salt, memorySize: 1024, iterations: 3, parallelism: 4, hashLength: 64, outputType: 'binary' });
  assert.deepEqual(a, nobleArgon(password, salt, { m: 1024, t: 3, p: 4, dkLen: 64 }));
});
