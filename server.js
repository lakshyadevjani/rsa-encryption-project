import express from 'express';
import session from 'express-session';
import {scryptSync,timingSafeEqual} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import path from 'node:path';

const root=path.dirname(fileURLToPath(import.meta.url));
const app=express(),host=process.env.HOST||'127.0.0.1',port=Number(process.env.PORT||8000);
const operator=process.env.OPERATOR_MODE==='1';
app.disable('x-powered-by');
app.use((req,res,next)=>{
 res.set({'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Cache-Control':'no-store','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",'Permissions-Policy':'camera=(), microphone=(), geolocation=()'});
 next();
});
const send=(res,file)=>res.sendFile(path.join(root,file));
for(const file of ['main.js','rsa-crypto.js','style.css','login.js'])app.get('/'+file,(req,res)=>send(res,file));
app.get('/demo',(req,res)=>send(res,'index.html'));

if(operator){
 // Intentionally a LOCAL, single-user demonstration; no shared production session store.
 if(process.env.NODE_ENV==='production'||!['127.0.0.1','localhost','::1'].includes(host))throw new Error('Operator mode is restricted to local development.');
 const secret=process.env.SESSION_SECRET,username=process.env.ADMIN_USERNAME,hash=process.env.ADMIN_PASSWORD_HASH;
 if(!secret||secret.length<32||!username||!/^[a-f0-9]{32}:[a-f0-9]{128}$/.test(hash||''))throw new Error('Configure SESSION_SECRET, ADMIN_USERNAME and ADMIN_PASSWORD_HASH.');
 app.use('/api',(req,res,next)=>{
  if(req.method!=='POST'||req.get('X-RSA-Lab')!=='1'||req.get('Sec-Fetch-Site')==='cross-site')return res.status(403).json({error:'Request rejected'});
  const origin=req.get('Origin');
  if(origin&&origin!==req.protocol+'://'+req.get('host'))return res.status(403).json({error:'Origin rejected'});
  if(req.path==='/login'&&!req.is('application/json'))return res.status(415).json({error:'JSON required'});
  next();
 });
 app.use('/api',express.json({limit:'4kb',inflate:false}));
 app.use(session({name:'rsalab.sid',secret,resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:'strict',secure:false,maxAge:30*60*1000}}));
 let windowEnd=0,attempts=0;
 app.get('/login',(req,res)=>req.session.authenticated?res.redirect('/operator'):send(res,'login.html'));
 app.post('/api/login',(req,res)=>{
  if(Date.now()>=windowEnd){windowEnd=Date.now()+60000;attempts=0;}
  if(++attempts>8)return res.status(429).json({error:'Too many attempts. Try later.'});
  const p=req.body?.password,[salt,digest]=hash.split(':');
  const ok=typeof p==='string'&&Buffer.byteLength(p)<=256&&timingSafeEqual(scryptSync(p,salt,64),Buffer.from(digest,'hex'));
  if(!ok||req.body?.username!==username)return res.status(401).json({error:'Invalid credentials'});
  req.session.regenerate(err=>{if(err)return res.status(500).json({error:'Login unavailable'});req.session.authenticated=true;req.session.save(e=>e?res.status(500).json({error:'Login unavailable'}):res.json({success:true}));});
 });
 app.post('/api/logout',(req,res)=>{
  if(!req.session.authenticated)return res.status(401).json({error:'Unauthorized'});
  req.session.destroy(err=>{if(err)return res.status(500).json({error:'Logout unavailable'});res.clearCookie('rsalab.sid',{path:'/',httpOnly:true,sameSite:'strict'});res.json({success:true});});
 });
 app.get('/operator',(req,res)=>req.session.authenticated?send(res,'index.html'):res.redirect('/login'));
 app.get(['/','/index.html'],(req,res)=>res.redirect('/operator'));
}else{
 app.get(['/','/index.html'],(req,res)=>send(res,'index.html'));
}
app.use((req,res)=>res.status(404).json({error:'Not found'}));
app.use((err,req,res,next)=>{
 if(res.headersSent)return next(err);
 res.status([400,413,415].includes(err.status)?err.status:500).json({error:'Request rejected'});
});
app.listen(port,host,()=>console.log('RSA Lab listening on '+host+':'+port+(operator?' (local operator mode)':' (browser demo)')));
