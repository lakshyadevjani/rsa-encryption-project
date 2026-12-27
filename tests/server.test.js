import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {randomBytes,scryptSync} from 'node:crypto';
import net from 'node:net';
async function launch(t,operator){
 const socket=net.createServer();await new Promise(ok=>socket.listen(0,'127.0.0.1',ok));const port=socket.address().port;await new Promise(ok=>socket.close(ok));
 const password=randomBytes(16).toString('hex'),salt=randomBytes(16).toString('hex');
 const env={...process.env,HOST:'127.0.0.1',PORT:String(port),NODE_ENV:'development',OPERATOR_MODE:operator?'1':'0',SESSION_SECRET:randomBytes(32).toString('hex'),ADMIN_USERNAME:'ci-operator',ADMIN_PASSWORD_HASH:salt+':'+scryptSync(password,salt,64).toString('hex')};
 const child=spawn(process.execPath,['server.js'],{env,stdio:'ignore'});t.after(async()=>{if(child.exitCode===null&&child.signalCode===null){const done=once(child,'exit');child.kill();await done;}});
 const base='http://127.0.0.1:'+port;for(let i=0;i<100;i++){try{if((await fetch(base+'/demo')).ok)return{base,password};}catch{}await new Promise(ok=>setTimeout(ok,50));}assert.fail('server startup failed');
}
test('public demo: CSP, no credential or crypto endpoints, no arbitrary files',async t=>{
 const {base}=await launch(t,false);
 const res=await fetch(base+'/demo');assert.equal(res.status,200);assert.match(res.headers.get('content-security-policy'),/script-src 'self'/);
 assert.match(await res.text(),/RSA Cryptography Lab/);assert.equal((await fetch(base+'/rsa-crypto.js')).status,200);
 for(const p of ['/api/encrypt','/api/decrypt','/api/login','/.env','/server.js','/package.json','/tests/server.test.js'])assert.equal((await fetch(base+p)).status,404);
});
test('local operator gate: rejected unauthenticated access, CSRF, invalid credentials, session login and revoked logout',async t=>{
 const {base,password}=await launch(t,true);let cookie='';
 const req=(p,method='GET',body,headers={})=>fetch(base+p,{method,headers:{'X-RSA-Lab':'1',Cookie:cookie,...(body?{'Content-Type':'application/json'}:{}),...headers},body:body?JSON.stringify(body):undefined,redirect:'manual'});
 assert.equal((await req('/operator')).status,302);
 assert.equal((await req('/api/login','POST',{username:'ci-operator',password},{Origin:'https://foreign.invalid'})).status,403);
 assert.equal((await req('/api/login','POST',{username:'ci-operator',password},{'X-RSA-Lab':'0'})).status,403);
 assert.equal((await req('/api/login','POST',{username:'ci-operator',password:'wrong'})).status,401);
 const login=await req('/api/login','POST',{username:'ci-operator',password});assert.equal(login.status,200);const set=login.headers.get('set-cookie');assert.match(set,/HttpOnly/i);assert.match(set,/SameSite=Strict/i);cookie=set.split(';')[0];
 assert.equal((await req('/operator')).status,200);assert.equal((await req('/api/logout','POST')).status,200);assert.equal((await req('/operator')).status,302);
});
test('operator mode fails closed on nonlocal host or production',async()=>{
 for(const env of [{HOST:'0.0.0.0',NODE_ENV:'development'},{HOST:'127.0.0.1',NODE_ENV:'production'}]){
  const child=spawn(process.execPath,['server.js'],{env:{...process.env,...env,OPERATOR_MODE:'1'},stdio:'ignore'});const [code]=await once(child,'exit');assert.notEqual(code,0);
 }
});
