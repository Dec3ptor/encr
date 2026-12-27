# encr

Encrypt and decrypt text with your own password, in one self-contained page. Encrypt a single text, or several named texts together.

`index.html` is the whole site. Open it from disk, or serve it from any static host such as GitHub Pages. It works offline.

## What it does with your data

- Everything stays in the tab's memory. There is no storage, no cookies and no server.
- The page's Content Security Policy blocks its scripts from making network requests.
- "Clear everything" and leaving the page both empty all fields. JavaScript can't guarantee that every copy is erased from RAM.
- "Download" saves only the encrypted text, as `encrypted.txt`.
- Copying puts text on the system clipboard, which some devices keep or sync.

## Options

| Setting | Choices |
| --- | --- |
| Post-quantum layer | ML-KEM-1024 + X25519, ML-KEM-1024, ML-KEM-768 (FIPS 203), none |
| Cipher | XChaCha20-Poly1305 inside AES-256-GCM-SIV, AES-256-GCM-SIV, AES-256-GCM, XChaCha20-Poly1305 |
| Password hardening | Argon2id with 64 MB (t=3, p=4) or 256 MB (t=4, p=4) |

Decryption reads the settings from the message.

## Limits

- **The password is the weakest point.** Anyone holding the encrypted text can guess passwords offline. The ML-KEM keys are derived from the password, so that layer does not make a weak password safer.
- 256-bit ciphers with a strong password already resist known quantum attacks. ML-KEM is an extra layer here, not the only protection.
- There is no recovery for a forgotten password.
- The combined format is custom and has not been independently audited.

## Format (v1)

`encr1.` + base64url of `kem id | cipher id | hardening id | 32-byte salt | ML-KEM ciphertext | X25519 public key | encrypted data`

1. `root = Argon2id(NFKC(password), salt)`, 64 bytes.
2. HKDF-SHA-512 of `root` gives the ML-KEM seed and X25519 secret. A fresh shared secret is encapsulated to each.
3. HKDF-SHA-512 of `root | shared secrets`, salted with SHA-512 of the header, gives each cipher layer its key and nonce.
4. The header is authenticated by every layer. Text is padded to a multiple of 256 bytes.

## Develop

```
npm ci
npm test
npm run build   # writes index.html
```

Edit `src/`, not `index.html`. Built with [noble](https://paulmillr.com/noble/) and [hash-wasm](https://github.com/Daninet/hash-wasm) (MIT). Fonts are Hanken Grotesk and IBM Plex Mono (SIL OFL 1.1).
