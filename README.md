# RSA Cryptography Lab

Browser-first educational application for RSA key generation, public-key encryption and private-key decryption. The original direct RSA-OAEP format is preserved, with additional key import/export, fingerprint verification, a hybrid JWE mode and a local session-authentication exercise.

![Tested browser dashboard using synthetic sample text](docs/dashboard.png)

## Run (Node.js 24+)

```sh
npm ci
npm start
```

Open http://127.0.0.1:8000. No account, secret or database is required in the default demo. Web Crypto needs a secure context (HTTPS or localhost). The app does not send messages, keys or ciphertext to a crypto API.

### Try it

1. Choose 2048, 3072 or 4096-bit RSA and generate a pair (or import an existing public/private key independently).
2. Use sample text, select the encryption format, then encrypt and decrypt.
3. Compare the recovered plaintext with the original. Change the ciphertext to check authenticated decryption failure in JWE mode.
4. Share or download the SPKI public PEM and compare its SHA-256 fingerprint using a trusted channel.
5. Export PKCS#8 private PEM only if necessary. It is **unencrypted** and requires explicit confirmation. Store it safely outside this repository.

Only current keys and the latest 20 operation summaries are held in browser memory. No message or key material is written to localStorage, cookies or the server. Clearing/reloading releases application references; JavaScript cannot guarantee secure memory erasure. Previously downloaded files are not deleted. Imported keys are independent; this lab does not certify their owner or automatically assert that they match.

## Encryption formats

| Mode | Key / cipher | Output | Message limit |
|---|---|---|---|
| Classic | RSA-OAEP with SHA-256 | Standard Base64 | 190 UTF-8 bytes with RSA-2048 (318 with 3072, 446 with 4096) |
| Hybrid | RSA-OAEP-256 + AES-256-GCM | Restricted JWE Compact serialization | 64 KiB UTF-8 |

Classic mode accepts the original raw SPKI/PKCS#8 Base64 keys and Base64 ciphertext. For new larger messages, hybrid mode generates a fresh 256-bit AES key, encrypts the message with AES-GCM using a fresh 96-bit IV and a 128-bit tag, then encrypts the content key with the RSA public key. It emits the five JWE compact fields and authenticates the encoded protected header. The supported header contains only `alg: RSA-OAEP-256` and `enc: A256GCM`; no compression, extension, remote-key lookup or other algorithms are supported.

The lab provides confidentiality to a recipient with the matching private key, **not sender identity/authentication**. Anyone with the public key can create a ciphertext. Verify public-key fingerprints through a trusted channel.

## Optional local operator session

This is an opt-in authentication demonstration, not a production access-control system. The demo remains public at `/demo`; `/operator` requires a local session.

1. Copy `.env.example` to `.env`.
2. Generate a random 32+ character session secret and choose a username. Run `node create-password-hash.js` to enter your password without echo and put the resulting scrypt hash in `ADMIN_PASSWORD_HASH`.
3. Run `node --env-file=.env server.js`. Open http://127.0.0.1:8000.
4. The app rejects operator mode in production or when binding to a non-loopback host. It uses in-memory sessions, expires cookies after 30 minutes, regenerates on login and destroys sessions on logout. Credentials (not crypto data) are submitted to that local server.

## Hosted public workspace

The Render Blueprint publishes the same application as a static HTTPS site. Run `node scripts/build-static.mjs` to assemble exactly four original browser assets into `dist/`. The private operator server, login files, dependency metadata and test fixtures are deliberately excluded. The Blueprint declares a restrictive Content Security Policy (including no outbound browser connections), frame blocking, no referrer and no-store response headers. No server or credentials are needed for the public workspace; Web Crypto executes both actual encryption formats in the visitor's browser. Use only demonstration keys and messages on the public site. The local operator gate requires Express and is not deployed.

## Verification

```sh
npm test
npm audit --omit=dev
```

Tests cover the four-file static publish allowlist and header configuration, the original round trip, independent Node.js RSA/AES-GCM interoperability, exact UTF-8 input boundaries, malformed keys, wrong-key and tampered ciphertext rejection, supported formats, generated randomness, safe demo routes, local session login/logout and cross-origin request checks. GitHub Actions runs the same suite and dependency audit. A desktop and mobile browser smoke test also exercised key generation, import/export, direct and hybrid encryption, decryption, clearing, and session login/logout.

See [security notes](docs/SECURITY.md) for limitations.

## Standards

- [RFC 8017 §7.1](https://www.rfc-editor.org/rfc/rfc8017#section-7.1) — RSAES-OAEP
- [RFC 7516 §7.1](https://www.rfc-editor.org/rfc/rfc7516#section-7.1) — JWE Compact Serialization
- [RFC 7518 §4.3 and §5.3](https://www.rfc-editor.org/rfc/rfc7518) — RSA-OAEP-256 and AES-GCM
