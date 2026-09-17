const cryptoApi = globalThis.crypto?.subtle ? globalThis.crypto.subtle : null;

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes.buffer;
}

async function generateRsaKeyPair() {
  if (!cryptoApi) {
    throw new Error('Web Crypto API is not available in this runtime.');
  }

  return globalThis.crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt'],
  );
}

async function exportPublicKeyBase64(publicKey) {
  if (!cryptoApi) {
    throw new Error('Web Crypto API is not available in this runtime.');
  }

  const exported = await globalThis.crypto.subtle.exportKey('spki', publicKey);
  return arrayBufferToBase64(exported);
}

async function exportPrivateKeyBase64(privateKey) {
  if (!cryptoApi) {
    throw new Error('Web Crypto API is not available in this runtime.');
  }

  const exported = await globalThis.crypto.subtle.exportKey('pkcs8', privateKey);
  return arrayBufferToBase64(exported);
}

async function importPublicKey(base64Key) {
  if (!cryptoApi) {
    throw new Error('Web Crypto API is not available in this runtime.');
  }

  return globalThis.crypto.subtle.importKey(
    'spki',
    base64ToArrayBuffer(base64Key),
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    },
    true,
    ['encrypt'],
  );
}

async function importPrivateKey(base64Key) {
  if (!cryptoApi) {
    throw new Error('Web Crypto API is not available in this runtime.');
  }

  return globalThis.crypto.subtle.importKey(
    'pkcs8',
    base64ToArrayBuffer(base64Key),
    {
      name: 'RSA-OAEP',
      hash: 'SHA-256',
    },
    true,
    ['decrypt'],
  );
}

async function encryptText(publicKeyBase64, text) {
  if (!publicKeyBase64) {
    throw new Error('A public key is required for encryption.');
  }

  if (typeof text !== 'string' || text.length === 0) {
    throw new Error('Text to encrypt cannot be empty.');
  }

  const publicKey = await importPublicKey(publicKeyBase64);
  const encrypted = await globalThis.crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, new TextEncoder().encode(text));
  return arrayBufferToBase64(encrypted);
}

async function decryptText(privateKeyBase64, cipherTextBase64) {
  if (!privateKeyBase64) {
    throw new Error('A private key is required for decryption.');
  }

  if (typeof cipherTextBase64 !== 'string' || cipherTextBase64.trim().length === 0) {
    throw new Error('Cipher text cannot be empty.');
  }

  const privateKey = await importPrivateKey(privateKeyBase64);
  const decrypted = await globalThis.crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, base64ToArrayBuffer(cipherTextBase64));
  return new TextDecoder().decode(decrypted);
}

export {
  arrayBufferToBase64,
  base64ToArrayBuffer,
  generateRsaKeyPair,
  exportPublicKeyBase64,
  exportPrivateKeyBase64,
  importPublicKey,
  importPrivateKey,
  encryptText,
  decryptText,
};
