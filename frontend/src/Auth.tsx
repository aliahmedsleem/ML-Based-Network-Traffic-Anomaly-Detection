import {useEffect,useState,type ReactNode} from 'react';
import {Shield} from 'lucide-react';
let csrf='';
const originalFetch=window.fetch.bind(window);
window.fetch=(input,init)=>{if(typeof input==='string'&&input.startsWith('/api/')&&init?.method&& !['GET','HEAD','OPTIONS'].includes(init.method.toUpperCase())){const headers=new Headers(init.headers);headers.set('X-NetGuard-CSRF',csrf);return originalFetch(input,{...init,headers})}return originalFetch(input,init)};
export default function Auth({children}:{children:ReactNode}){
 const [user,setUser]=useState(''),[ready,setReady]=useState(false),[password,setPassword]=useState(''),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 useEffect(()=>{let active=true;async function check(){try{const r=await fetch('/api/auth/status');if(!r.ok)throw Error();const d=await r.json();if(active){csrf=d.csrf||'';setUser(d.user||'');setError('')}}catch{if(active)setError('Authentication service unavailable')}finally{if(active)setReady(true)}}void check();const timer=setInterval(check,30000);return()=>{active=false;clearInterval(timer)}},[]);
 async function login(){setBusy(true);setError('');try{const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'admin',password})});const d=await r.json();if(!r.ok)throw Error(d.error);csrf=d.csrf;setUser(d.user)}catch(e){setError(e instanceof Error?e.message:'Login failed')}finally{setPassword('');setBusy(false)}}
 async function logout(){try{const r=await fetch('/api/auth/logout',{method:'POST'});if(!r.ok)throw Error();csrf='';setUser('')}catch{setError('Logout failed; retry')}}
 if(!ready)return <div className="login-screen">Checking session…</div>;
 if(user)return <><div className="session-bar"><span>Administrator</span><button onClick={()=>void logout()}>Sign out</button>{error&&<span role="alert">{error}</span>}</div>{children}</>;
 return <div className="login-screen"><form className="login-card" onSubmit={e=>{e.preventDefault();void login()}}><Shield size={44} color="#43d5e7"/><h1>NetGuard</h1><p>Secure operations workspace</p><label>Username<input value="admin" readOnly autoComplete="username"/></label><label>Password<input type="password" autoComplete="current-password" value={password} onChange={e=>setPassword(e.target.value)} required/></label><button className="primary-action" disabled={busy||!password}>{busy?'Signing in…':'Sign in'}</button>{error&&<p role="alert">{error}</p>}</form></div>
}
