'use strict';
const form=document.getElementById('loginForm'),message=document.getElementById('message'),password=document.getElementById('password');
form.addEventListener('submit',async e=>{
 e.preventDefault();const button=form.querySelector('button');button.disabled=true;message.textContent='Signing in…';
 try{
  const result=await fetch('/api/login',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-RSA-Lab':'1'},body:JSON.stringify({username:document.getElementById('username').value,password:password.value})});
  if(!result.ok)throw new Error(result.status===429?'Too many attempts; try later.':'Invalid credentials.');
  password.value='';location.assign('/operator');
 }catch(e){password.value='';message.textContent=e.message;button.disabled=false;}
});
