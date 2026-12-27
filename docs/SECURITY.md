# Security notes

This educational lab uses browser Web Crypto primitives rather than hand-written RSA/AES math. It is not an independently audited production cryptosystem or a complete JOSE library.

- No encryption/decryption endpoint exists. All keys, plaintext and ciphertext are processed in the browser. The operator mode sends only local account credentials.
- The UI never automatically displays or exports the private key. Explicit export still produces an unencrypted file. Avoid using sensitive real data or actual production keys during demonstrations.
- Keys and message contents are not persisted by application code. Browser/OS memory, clipboard, extensions, screenshots, autofill, malicious scripts or downloads can still expose data; clearing is not secure erasure.
- The hosted static build copies only the four existing browser assets, with no operator server or login files. Its deployment configuration disables outbound browser connections through CSP. Plaintext and ciphertext fields opt out of browser autocomplete and spelling checks, but this cannot control extensions or the operating system.
- Use trusted HTTPS or localhost. The source host/browser must be trusted: a malicious or modified JavaScript bundle could access data before encryption.
- Verify public-key fingerprints independently. Encryption is not proof of sender identity. No signatures, certificate trust, password-encrypted private exports, revocation infrastructure or forward secrecy are implemented.
- Only supported key sizes with exponent 65537 and RSA-OAEP SHA-256 are accepted. The JWE profile allows the two fixed algorithms and rejects other headers, damaged envelopes and oversized input. Direct RSA is retained for legacy compatibility, not for splitting long messages into RSA blocks.
- Local operator mode is single-process, loopback-only, development-only, with HTTP on localhost and a session MemoryStore. Cookies are HttpOnly and SameSite Strict but not Secure on HTTP. Do not expose this mode to the internet. The default demo is intentionally public and has no ability to read an operator's browser memory.
- Dependency audit success is not a guarantee that no vulnerability exists. Tests are regression checks, not a security certification.
