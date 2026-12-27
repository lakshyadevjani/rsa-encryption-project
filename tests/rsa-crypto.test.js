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

import {
  exportPublicKeyPem,exportPrivateKeyPem,importPublicKey,importPrivateKey,
  publicFingerprint,oaepLimit,encryptDirect,decryptDirect,encryptHybrid,decryptHybrid,MAX_MESSAGE
} from '../rsa-crypto.js';
import { createHash,createPrivateKey,createPublicKey,privateDecrypt,publicEncrypt,createCipheriv,createDecipheriv,constants,randomBytes,generateKeyPairSync } from 'node:crypto';

const pair=await generateRsaKeyPair(),other=await generateRsaKeyPair();
const pkey=pair.publicKey,skey=pair.privateKey;
const pubPem=await exportPublicKeyPem(pkey),privPem=await exportPrivateKeyPem(skey);
const pubNode=createPublicKey(pubPem),privNode=createPrivateKey(privPem);
const rsaOptions=key=>({key,padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256'});
test('PEM and legacy Base64 round trip; SPKI fingerprint matches independent Node hash',async()=>{
 const importedPublic=await importPublicKey(pubPem),importedPrivate=await importPrivateKey(privPem);
 assert.equal(await publicFingerprint(importedPublic),createHash('sha256').update(pubNode.export({type:'spki',format:'der'})).digest('hex').match(/../g).join(':'));
 const s='\uFEFFUnicode text: नमस्ते 🔐';assert.equal(await decryptDirect(importedPrivate,await encryptDirect(importedPublic,s)),s);
 await assert.rejects(()=>importPublicKey(privPem));await assert.rejects(()=>importPrivateKey(pubPem));await assert.rejects(()=>importPublicKey('---bad---'));
 const weak=generateKeyPairSync('rsa',{modulusLength:1024}).publicKey.export({type:'spki',format:'pem'});await assert.rejects(()=>importPublicKey(weak),/RSA-OAEP/);
});
test('direct OAEP respects exact UTF-8 boundary, including multibyte strings',async()=>{
 assert.equal(oaepLimit(pkey),190);
 for(const s of ['x'.repeat(190),'é'.repeat(95)])assert.equal(await decryptDirect(skey,await encryptDirect(pkey,s)),s);
 await assert.rejects(()=>encryptDirect(pkey,'x'.repeat(191)),/190/);
 await assert.rejects(()=>encryptDirect(pkey,'é'.repeat(96)),/190/);
 await assert.rejects(()=>encryptDirect(pkey,''));await assert.rejects(()=>encryptDirect(pkey,'\ud800'));
});
test('direct ciphertext interoperates with native Node RSA in both directions',async()=>{
 const msg='original format remains compatible',ct=await encryptDirect(pkey,msg);
 assert.equal(privateDecrypt(rsaOptions(privNode),Buffer.from(ct,'base64')).toString(),msg);
 const nodeCipher=publicEncrypt(rsaOptions(pubNode),Buffer.from(msg)).toString('base64');
 assert.equal(await decryptDirect(skey,nodeCipher),msg);
});
test('direct ciphertext randomized, rejects wrong keys, malformed and modified data',async()=>{
 const a=await encryptDirect(pkey,'same message'),b=await encryptDirect(pkey,'same message');assert.notEqual(a,b);
 await assert.rejects(()=>decryptDirect(other.privateKey,a),/Decryption failed/);
 let buf=Buffer.from(a,'base64');buf[0]^=1;
 for(const value of [buf.toString('base64'),'not base64','YQ==',a.slice(0,-1),''])await assert.rejects(()=>decryptDirect(skey,value),/Decryption failed/);
});
test('hybrid JWE round trip: UTF-8 and 64 KiB maximum',async()=>{
 const s='🔐 नमस्ते '.repeat(2000);const ct=await encryptHybrid(pkey,s);
 assert.equal(ct.split('.').length,5);assert.equal(await decryptHybrid(skey,ct),s);
 const max='x'.repeat(MAX_MESSAGE);assert.equal(await decryptHybrid(skey,await encryptHybrid(pkey,max)),max);
 await assert.rejects(()=>encryptHybrid(pkey,'x'.repeat(MAX_MESSAGE+1)),/65536/);
});
test('hybrid JWE independently interoperates with native Node RSA and AES-GCM',async()=>{
 const msg='independent JWE compatibility',token=await encryptHybrid(pkey,msg),[h,w,i,c,t]=token.split('.');
 assert.deepEqual(JSON.parse(Buffer.from(h,'base64url')),{alg:'RSA-OAEP-256',enc:'A256GCM'});
 const cek=privateDecrypt(rsaOptions(privNode),Buffer.from(w,'base64url'));assert.equal(cek.length,32);
 const d=createDecipheriv('aes-256-gcm',cek,Buffer.from(i,'base64url'));d.setAAD(Buffer.from(h));d.setAuthTag(Buffer.from(t,'base64url'));
 assert.equal(Buffer.concat([d.update(Buffer.from(c,'base64url')),d.final()]).toString(),msg);
 // Different JSON order, independently constructed authenticated compact serialization.
 const h2=Buffer.from('{"enc":"A256GCM","alg":"RSA-OAEP-256"}').toString('base64url'),key2=randomBytes(32),iv=randomBytes(12),encryptor=createCipheriv('aes-256-gcm',key2,iv);
 encryptor.setAAD(Buffer.from(h2));const cipher2=Buffer.concat([encryptor.update(msg),encryptor.final()]);
 const independent=[h2,publicEncrypt(rsaOptions(pubNode),key2).toString('base64url'),iv.toString('base64url'),cipher2.toString('base64url'),encryptor.getAuthTag().toString('base64url')].join('.');
 assert.equal(await decryptHybrid(skey,independent),msg);
});
test('hybrid JWE rejects wrong key, tampered header/wrapped key/IV/cipher/tag, unsupported algorithm and malformed envelope',async()=>{
 const token=await encryptHybrid(pkey,'integrity check');assert.notEqual(token,await encryptHybrid(pkey,'integrity check'));
 await assert.rejects(()=>decryptHybrid(other.privateKey,token),/Decryption failed/);
 for(let i=0;i<5;i++){
  const parts=token.split('.');
  if(i===0)parts[0]=Buffer.from('{"enc":"A256GCM","alg":"RSA-OAEP-256"}').toString('base64url');
  else {const b=Buffer.from(parts[i],'base64url');b[0]^=1;parts[i]=b.toString('base64url');}
  await assert.rejects(()=>decryptHybrid(skey,parts.join('.')),/Decryption failed/);
 }
 const parts=token.split('.');parts[0]=Buffer.from('{"alg":"RSA1_5","enc":"A256GCM"}').toString('base64url');
 await assert.rejects(()=>decryptHybrid(skey,parts.join('.')),/Decryption failed/);
 for(const bad of ['',token+'.x','abc.def.ghi','a'.repeat(90001)])await assert.rejects(()=>decryptHybrid(skey,bad),/Decryption failed/);
});
test('3072-bit keys supported with adjusted direct limit',async()=>{
 const p=await generateRsaKeyPair(3072);assert.equal(oaepLimit(p.publicKey),318);
 assert.equal(await decryptDirect(p.privateKey,await encryptDirect(p.publicKey,'a'.repeat(318))),'a'.repeat(318));
 await assert.rejects(()=>generateRsaKeyPair(1024));
});
