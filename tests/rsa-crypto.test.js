import test from 'node:test';
import assert from 'node:assert/strict';

import {
  generateRsaKeyPair,
  exportPublicKeyBase64,
  exportPrivateKeyBase64,
  encryptText,
  decryptText,
} from '../rsa-crypto.js';

test('RSA encryption round trip preserves the original message', async () => {
  const { publicKey, privateKey } = await generateRsaKeyPair();
  const publicKeyBase64 = await exportPublicKeyBase64(publicKey);
  const privateKeyBase64 = await exportPrivateKeyBase64(privateKey);

  const message = 'hello from RSA encryption';
  const ciphertext = await encryptText(publicKeyBase64, message);

  assert.notEqual(ciphertext, message);
  assert.ok(ciphertext.length > 0);

  const recovered = await decryptText(privateKeyBase64, ciphertext);
  assert.equal(recovered, message);
});
