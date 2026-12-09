import {validEmail,isGoogleHost} from './core.mjs';
import {isDevHost,shopHostname,shopPath} from './shop-domains.mjs';

export function shopURL(raw){
 try{const u=new URL(raw);if(!shopHostname(u.hostname)||u.username||u.password)return false;
  // 本地开发页：http + 固定端口 5176（仅 dev 包；正式域名一律 https + 无端口）
  const dev=isDevHost(u.hostname);
  if(!shopPath(u.pathname,dev))return false;
  if(dev)return u.protocol==='http:'&&u.port==='5176';
  return u.protocol==='https:'&&!u.port;
 }catch{return false;}
}
export function allowedReceiver(sender){return Number.isInteger(sender?.tab?.id)&&sender?.frameId===0&&shopURL(sender.url);}
export function validSession(session) {
  return session?.format==='google-cookie-export/v1'&&session?.source==='google-cookie-exporter'&&validEmail(session.email)&&Array.isArray(session.cookies)&&session.cookies.length>0&&session.cookies.length<=1000&&session.cookies.every(c=>c&&typeof c.name==='string'&&typeof c.value==='string'&&isGoogleHost(c.domain)&&typeof c.path==='string'&&typeof c.secure==='boolean'&&typeof c.httpOnly==='boolean'&&typeof c.session==='boolean'&&Number.isFinite(c.expires))&&new TextEncoder().encode(JSON.stringify(session)).length<=1024*1024;
}
// This store is deliberately ephemeral: no cookie or credential is persisted.
export class ConnectionStore {
  constructor(now=()=>Date.now()){this.now=now;this.pending=new Map();}
  purge(){for(const[id,item]of this.pending)if(this.now()>=item.expires)this.pending.delete(id);}
  stage(tabId,session,origin){this.purge();if(!Number.isInteger(tabId)||!validSession(session)||!shopURL(String(origin)+'/customer.html'))throw Error('invalid_session');while(this.pending.size>=4){for(const entry of this.pending){this.pending.delete(entry[0]);break;}}const id=Array.from(crypto.getRandomValues(new Uint8Array(16)),n=>n.toString(16).padStart(2,'0')).join('');this.pending.set(tabId,{session,id,origin,expires:this.now()+180000});return id;}
  take(sender,acknowledge=false){this.purge();if(!allowedReceiver(sender))return {ok:false,error:'not_allowed'};const item=this.pending.get(sender.tab.id);if(item&&item.origin!==new URL(sender.url).origin)return {ok:false,error:"origin_changed"};if(!acknowledge)this.pending.delete(sender.tab.id);return {ok:true,session:item?.session||null,...(item&&acknowledge?{delivery_id:item.id}:{})};}
  acknowledge(sender,id,email,success){this.purge();if(!allowedReceiver(sender))return false;const item=this.pending.get(sender.tab.id);if(!item||item.origin!==new URL(sender.url).origin||item.id!==id||success&&item.session.email.toLowerCase()!==String(email).toLowerCase())return false;this.pending.delete(sender.tab.id);return true;}
  remove(tabId,id){if(!id||this.pending.get(tabId)?.id===id)this.pending.delete(tabId);}
}
