import {generateRsaKeyPair,exportPublicKeyPem,exportPrivateKeyPem,importPublicKey,importPrivateKey,publicFingerprint,oaepLimit,encryptDirect,decryptDirect,encryptHybrid,decryptHybrid,MAX_MESSAGE} from './rsa-crypto.js';
const $=id=>document.getElementById(id);
let publicKey=null,privateKey=null,fingerprint='—',busy=false,history=[];
const lockIds=['generate','clear','sample','publicFile','privateFile','size','mode','plaintext','ciphertext','clearHistory','logout'];
function status(s,error=false){$('status').textContent=s;$('status').classList.toggle('error',error);}
function limit(){return $('mode').value==='hybrid'?MAX_MESSAGE:publicKey?oaepLimit(publicKey):Number($('size').value)/8-66;}
function update(){
 $('publicStatus').textContent=publicKey?publicKey.algorithm.modulusLength+'-bit loaded':'Not loaded';$('publicStatus').classList.toggle('loaded',!!publicKey);
 $('privateStatus').textContent=privateKey?privateKey.algorithm.modulusLength+'-bit loaded':'Not loaded';$('privateStatus').classList.toggle('loaded',!!privateKey);
 $('fingerprint').textContent=fingerprint;
 for(const id of lockIds)$(id).disabled=busy;
 $('exportPublic').disabled=busy||!publicKey;$('exportPrivate').disabled=busy||!privateKey;$('confirmExport').disabled=busy||!privateKey||!$('ack').checked;
 $('bytes').textContent=new TextEncoder().encode($('plaintext').value).length+' / '+limit().toLocaleString('en-US')+' bytes';
 $('formatNote').textContent=$('mode').value==='hybrid'?'RSA-OAEP-256 wraps a fresh AES-256-GCM key; compact JWE.':'Original RSA-OAEP / SHA-256; UTF-8 input limit depends on key size.';
 $('encrypt').disabled=busy||!publicKey||!$('plaintext').value;
 $('decrypt').disabled=busy||!privateKey||!$('ciphertext').value.trim();
 $('copyCipher').disabled=busy||!$('ciphertext').value;$('copyResult').disabled=busy||!$('result').value;
 $('plaintext').setAttribute('aria-invalid',String(new TextEncoder().encode($('plaintext').value).length>limit()));
 const body=$('history');body.replaceChildren();
 if(!history.length){const row=document.createElement('tr'),td=document.createElement('td');td.colSpan=5;td.className='note';td.textContent='No operations yet.';row.append(td);body.append(row);}
 for(const entry of history){const row=document.createElement('tr');[entry.time,entry.operation,entry.format,entry.success?'Passed':'Failed',entry.duration+' ms'].forEach((v,i)=>{const td=document.createElement('td');td.textContent=v;if(i===3)td.className=entry.success?'success':'failure';row.append(td);});body.append(row);}
}
async function run(operation,format,fn){
 if(busy)return;busy=true;update();const start=performance.now();let success=false;
 try{await fn();success=true;}catch(e){status(e instanceof Error?e.message:'Operation failed.',true);}
 finally{history.unshift({time:new Date().toLocaleTimeString(),operation,format,success,duration:Math.round(performance.now()-start)});history=history.slice(0,20);busy=false;update();}
}
function download(text,name){const url=URL.createObjectURL(new Blob([text],{type:'application/x-pem-file'}));const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function closeExport(){$('privateConfirm').hidden=true;$('ack').checked=false;}
$('generate').addEventListener('click',()=>run('Generate pair',$('size').value+'-bit',async()=>{const pair=await generateRsaKeyPair(Number($('size').value));const fp=await publicFingerprint(pair.publicKey);publicKey=pair.publicKey;privateKey=pair.privateKey;fingerprint=fp;closeExport();$('result').value='';status('RSA key pair generated locally. The previous keys, if any, were replaced.');}));
async function importFile(file,type){
 if(!file||file.size>20000)throw new Error('Choose a PEM or Base64 key file under 20 KB.');
 const text=await file.text();
 if(type==='public'){const key=await importPublicKey(text);const fp=await publicFingerprint(key);publicKey=key;fingerprint=fp;}
 else {privateKey=await importPrivateKey(text);closeExport();}
 status(type==='public'?'Public key imported. Verify its fingerprint with the sender.':'Private key imported to memory. No matching public key is assumed.');
}
for(const type of ['public','private'])$(type+'File').addEventListener('change',()=>run('Import '+type,'PEM / Base64',async()=>{const input=$(type+'File');try{await importFile(input.files[0],type);}finally{input.value='';}}));
$('exportPublic').addEventListener('click',()=>run('Export public','SPKI PEM',async()=>{download(await exportPublicKeyPem(publicKey),'rsa-public.pem');status('Public key download prepared.');}));
$('exportPrivate').addEventListener('click',()=>{$('privateConfirm').hidden=false;$('ack').checked=false;update();});
$('ack').addEventListener('change',update);
$('cancelExport').addEventListener('click',()=>{closeExport();update();});
$('confirmExport').addEventListener('click',()=>{if(!$('ack').checked)return;run('Export private','PKCS#8 PEM',async()=>{download(await exportPrivateKeyPem(privateKey),'rsa-private.pem');closeExport();status('Unencrypted private key downloaded. Keep it protected.');});});
$('encrypt').addEventListener('click',()=>run('Encrypt',$('mode').value==='hybrid'?'JWE Compact':'RSA-OAEP',async()=>{const mode=$('mode').value;$('ciphertext').value='';$('result').value='';$('ciphertext').value=await (mode==='hybrid'?encryptHybrid(publicKey,$('plaintext').value):encryptDirect(publicKey,$('plaintext').value));status('Encryption successful. Ciphertext is ready to share.');}));
$('decrypt').addEventListener('click',()=>run('Decrypt',$('mode').value==='hybrid'?'JWE Compact':'RSA-OAEP',async()=>{$('result').value='';$('result').value=await ($('mode').value==='hybrid'?decryptHybrid(privateKey,$('ciphertext').value):decryptDirect(privateKey,$('ciphertext').value));status('Decryption successful. The original text is shown below.');}));
$('sample').addEventListener('click',()=>{$('plaintext').value='Hello from the RSA Cryptography Lab. This sample is generated for demonstration.';update();});
$('clearHistory').addEventListener('click',()=>{history=[];update();});
$('clear').addEventListener('click',()=>{publicKey=null;privateKey=null;fingerprint='—';history=[];for(const id of ['plaintext','ciphertext','result','publicFile','privateFile'])$(id).value='';closeExport();status('Workspace cleared. Previously downloaded files are not deleted.');update();});
for(const id of ['mode','size','plaintext','ciphertext'])$(id).addEventListener(id==='mode'||id==='size'?'change':'input',update);
for(const [id,field] of [['copyCipher','ciphertext'],['copyResult','result']])$(id).addEventListener('click',async()=>{try{await navigator.clipboard.writeText($(field).value);status('Copied to clipboard. Clear your clipboard when finished.');}catch{status('Clipboard unavailable. Select and copy the text manually.',true);}});
if(location.pathname==='/operator'){ $('logout').hidden=false;$('logout').addEventListener('click',async()=>{try{const r=await fetch('/api/logout',{method:'POST',headers:{'X-RSA-Lab':'1'},credentials:'same-origin'});if(!r.ok)throw new Error('Sign out failed.');location.assign('/login');}catch(e){status(e.message,true);}});}
if(!globalThis.crypto?.subtle){status('Web Crypto is unavailable. Open the app on HTTPS or localhost.',true);busy=true;}
update();
