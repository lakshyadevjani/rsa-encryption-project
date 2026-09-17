import {
  generateRsaKeyPair,
  exportPublicKeyBase64,
  exportPrivateKeyBase64,
  encryptText,
  decryptText,
} from './rsa-crypto.js';

let publicKeyBase64 = '';
let privateKeyBase64 = '';

async function generateKeys() {
  try {
    const { publicKey, privateKey } = await generateRsaKeyPair();
    publicKeyBase64 = await exportPublicKeyBase64(publicKey);
    privateKeyBase64 = await exportPrivateKeyBase64(privateKey);

    document.getElementById('publicKey').value = publicKeyBase64;
    document.getElementById('privateKey').value = privateKeyBase64;
    document.getElementById('result').value = 'RSA Keys Generated';
  } catch (error) {
    document.getElementById('result').value = `Key generation failed: ${error.message}`;
  }
}

async function runEncryption() {
  try {
    const plaintext = document.getElementById('plaintext').value;

    if (!publicKeyBase64) {
      throw new Error('Generate keys first');
    }

    const encrypted = await encryptText(publicKeyBase64, plaintext);
    document.getElementById('ciphertext').value = encrypted;
    document.getElementById('result').value = 'Encryption successful';
  } catch (error) {
    document.getElementById('result').value = `Encryption failed: ${error.message}`;
  }
}

async function runDecryption() {
  try {
    const ciphertext = document.getElementById('ciphertext').value;

    if (!privateKeyBase64) {
      throw new Error('Generate keys first');
    }

    const decrypted = await decryptText(privateKeyBase64, ciphertext);
    document.getElementById('result').value = decrypted;
  } catch (error) {
    document.getElementById('result').value = `Decryption failed: ${error.message}`;
  }
}

window.generateKeys = generateKeys;
window.runEncryption = runEncryption;
window.runDecryption = runDecryption;