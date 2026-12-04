// Browser-only cryptography. The recovery code is never sent to the server.
import {api} from './common.js';
const subtle=globalThis.crypto?.subtle, enc=new TextEncoder(),dec=new TextDecoder();
const rsa={name:'RSA-OAEP',hash:'SHA-256'}, ec={name:'ECDSA',namedCurve:'P-256'},sigAlg={name:'ECDSA',hash:'SHA-256'};
const random=n=>crypto.getRandomValues(new Uint8Array(n));
function b64(a){let s='',v=new Uint8Array(a);for(let i=0;i<v.length;i+=8192)s+=String.fromCharCode(...v.subarray(i,i+8192));return btoa(s)}
const un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const utf=x=>enc.encode(JSON.stringify(x));
function pubClean(p){return {rsa:{kty:'RSA',n:p.rsa.n,e:p.rsa.e},sig:{kty:'EC',crv:'P-256',x:p.sig.x,y:p.sig.y}}}
async function fingerprint(pub){return Array.from(new Uint8Array(await subtle.digest('SHA-256',utf(pubClean(pub))))).map(x=>x.toString(16).padStart(2,'0')).join('')}
let identity=null,sessionEpoch=0;
export function lock(){sessionEpoch++;identity=null}
export async function ownFingerprint(){return identity?await fingerprint(identity.pub):''}
export async function unlock(name){
  if(!subtle)throw Error('암호화 기능은 HTTPS 또는 이 컴퓨터의 localhost에서만 사용할 수 있습니다.');
  const epoch=++sessionEpoch;identity=null;
  let r=await api('keys_get',{}), bundle,pub;
  if(!r.pub){
    const k=await subtle.generateKey({name:'RSA-OAEP',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt']);
    const s=await subtle.generateKey(ec,true,['sign','verify']);
    pub=pubClean({rsa:await subtle.exportKey('jwk',k.publicKey),sig:await subtle.exportKey('jwk',s.publicKey)});
    bundle={rsa:await subtle.exportKey('jwk',k.privateKey),sig:await subtle.exportKey('jwk',s.privateKey)};
    const secret=random(32), code=b64(secret), iv=random(12);
    if(prompt('최초 암호화 복구 코드입니다. 다른 사람에게 보내지 말고 안전한 곳에 저장한 뒤 아래 코드를 그대로 붙여넣어 확인하세요. 잃으면 기존 대화 복구 불가.',code)!==code)throw Error('복구 코드 저장을 확인하지 않았습니다. 다시 로그인하세요.');
    const aes=await subtle.importKey('raw',secret,'AES-GCM',false,['encrypt']);
    const ct=await subtle.encrypt({name:'AES-GCM',iv,additionalData:utf([name,pub])},aes,utf(bundle));
    if(epoch!==sessionEpoch)throw Error('세션 변경');
    await api('keys_set',{pub,backup:{iv:b64(iv),ct:b64(ct)}});
  }else{
    pub=pubClean(r.pub);
    const code=prompt('저장해 둔 암호화 복구 코드 입력 (로그인 비밀번호와 다릅니다. 서버에 전송되지 않습니다.)');
    if(!code)throw Error('암호화 코드 입력이 필요합니다.');
    try{
      const raw=un64(code.trim());if(raw.length!==32)throw Error();
      const aes=await subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
      bundle=JSON.parse(dec.decode(await subtle.decrypt({name:'AES-GCM',iv:un64(r.backup.iv),additionalData:utf([name,pub])},aes,un64(r.backup.ct))));
    }catch{throw Error('복구 코드가 올바르지 않거나 키 정보가 변경되었습니다.');}
  }
  // Match restored keys with their public identity before use.
  if(JSON.stringify(pubClean({rsa:bundle.rsa,sig:bundle.sig}))!==JSON.stringify(pub))throw Error('개인키와 공개키가 일치하지 않습니다.');
  const priv=await subtle.importKey('jwk',bundle.rsa,rsa,false,['decrypt']);
  const sign=await subtle.importKey('jwk',bundle.sig,ec,false,['sign']);
  if(epoch!==sessionEpoch)throw Error('세션 변경');identity={name,pub,priv,sign};
}
async function trust(name,pub,ask){
  if(!identity)throw Error('암호화 잠금 상태');
  const fp=await fingerprint(pub);
  if(name===identity.name){if(fp!==await fingerprint(identity.pub))throw Error('내 키 불일치');return true;}
  const id='messenger6.pin.'+identity.name+'.'+name, saved=localStorage.getItem(id);
  if(saved&&saved!==fp)throw Error(name+'님의 보안 지문이 변경됐습니다. 전송/복호화를 중단합니다.');
  if(!saved){
    if(!ask)return false;
    const entered=prompt(name+'님의 기기에 표시된 보안 지문을 직접 확인한 후 입력하세요. 서버에서 받은 값만 믿으면 안 됩니다.\n비교할 지문: '+fp);
    if(!entered||entered.replace(/\s/g,'').toLowerCase()!==fp)throw Error(name+'님의 보안 지문 미확인. 송신하지 않았습니다.');
    localStorage.setItem(id,fp);
  }return true;
}
export async function verifyPeer(name,pub){return trust(name,pub,true)}
function header(room,name,e){return [1,room,name,e.iv,e.ct,Object.keys(e.keys).sort().map(k=>[k,e.keys[k]]),pubClean(e.pub)]}
export async function encryptMessage(room,name,members,text,image){
  const current=identity;if(!current||current.name!==name)throw Error('암호화 잠금 상태');
  const keys=Object.create(null),aesRaw=random(32),iv=random(12),aes=await subtle.importKey('raw',aesRaw,'AES-GCM',false,['encrypt']);
  for(const m of members){if(!m.pub)throw Error(m.name+'님이 아직 암호화 설정을 완료하지 않았습니다.');await trust(m.name,m.pub,true);const pub=await subtle.importKey('jwk',m.pub.rsa,rsa,false,['encrypt']);keys[m.name]=b64(await subtle.encrypt({name:'RSA-OAEP'},pub,aesRaw));}
  const ct=await subtle.encrypt({name:'AES-GCM',iv,additionalData:utf([1,room,name])},aes,utf({text,image}));
  const e={v:1,iv:b64(iv),ct:b64(ct),keys,pub:current.pub};e.sig=b64(await subtle.sign(sigAlg,current.sign,utf(header(room,name,e))));
  if(identity!==current)throw Error('세션 변경');return e;
}
export async function decryptMessage(room,m){
  const current=identity,e=m.envelope;if(!current||!Object.hasOwn(e.keys,current.name))throw Error('대화 복호화 권한 없음');
  if(!await trust(m.sender,e.pub,false))throw Error('참여자 보안 지문을 확인하면 대화를 표시합니다.');
  const pub=await subtle.importKey('jwk',e.pub.sig,ec,false,['verify']);
  if(!await subtle.verify(sigAlg,pub,un64(e.sig),utf(header(room,m.sender,e))))throw Error('메시지 서명 검증 실패');
  const raw=await subtle.decrypt({name:'RSA-OAEP'},current.priv,un64(e.keys[current.name]));
  const aes=await subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
  const result=JSON.parse(dec.decode(await subtle.decrypt({name:'AES-GCM',iv:un64(e.iv),additionalData:utf([1,room,m.sender])},aes,un64(e.ct))));
  if(identity!==current)throw Error('세션 변경');return result;
}
