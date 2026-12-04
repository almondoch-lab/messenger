export const $=id=>document.getElementById(id);
export const show=(id,v)=>{$(id).hidden=!v};
export const status=t=>{$('status').textContent=t};
export function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
export function button(text,fn,cls=''){const b=el('button',text,cls);b.type='button';b.onclick=()=>run(fn);return b}
import {SERVER_URL} from './server-config.js';
let token='';
export function forgetToken(){token=''}
 // memory only; page refresh requires login
function backend(){if(['localhost','127.0.0.1'].includes(location.hostname)&&location.protocol==='http:')return location.origin;if(SERVER_URL.includes('REPLACE-ME'))throw Error('운영자가 서버 주소를 아직 설정하지 않았습니다.');const u=new URL(SERVER_URL);if(u.protocol!=='https:'||u.username||u.password||u.pathname!=='/'||u.search||u.hash)throw Error('HTTPS 서버 주소 설정을 확인하세요.');return u.origin}
export async function api(op,data){const headers={};if(token)headers.Authorization='Bearer '+token;if(data!==undefined)headers['Content-Type']='application/json';let response;try{response=await fetch(backend()+'/api/'+op,{method:data===undefined?'GET':'POST',headers,body:data===undefined?undefined:JSON.stringify(data),cache:'no-store',credentials:'omit',redirect:'error'})}catch(e){throw Error('서버에 연결되지 않습니다. 운영자에게 연결 상태를 확인하세요.')}const v=await response.json();if(!response.ok){if(response.status===401)token='';const e=Error(v.error||'서버 오류');e.code=response.status;throw e}if(op==='login')token=v.token||'';if(op==='logout')token='';return v}
export async function run(fn){try{await fn()}catch(e){status(e.message||'연결 오류')}}
export function form(id,fn){$(id).onsubmit=e=>{e.preventDefault();run(fn)}}
export function item(name,...buttons){const e=el('div',undefined,'item'),r=el('div',undefined,'row');e.append(el('span',name),r);r.append(...buttons);return e}
export function empty(e,msg){if(!e.childElementCount)e.append(el('p',msg,'muted'))}
export function live(refresh, lost){let ws=null,timer=null,stopped=false;function connect(){if(stopped)return;if(!token){lost('로그인이 필요합니다.');return}ws=new WebSocket(backend().replace(/^https:/,'wss:').replace(/^http:/,'ws:')+'/ws',['messenger.v6','auth.'+token]);ws.onmessage=e=>{try{const v=JSON.parse(e.data);if(v.event==='blocked'){stop();lost('운영자에 의해 수신이 중단되었습니다.');return}if(v.event==='refresh')refresh()}catch{}};ws.onclose=()=>{if(!stopped){lost('서버 연결 끊김 · 재연결 확인 중');const retry=async()=>{if(stopped)return;if(await refresh()){if(!stopped)connect()}else if(!stopped)timer=setTimeout(retry,3000)};timer=setTimeout(retry,1500)}};ws.onerror=()=>ws.close()};function stop(){stopped=true;clearTimeout(timer);if(ws)ws.close()};connect();return stop}
