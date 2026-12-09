import {validEmail} from './core.mjs';
const KEY='gemini-helper-account-context-v142',TTL=2*60*60*1000;
export function cleanContext(value,windowId){
 if(!value||!validEmail(value.email)||!Number.isInteger(windowId)||windowId<0)return null;
 const result={shopOrigin:typeof value.shopOrigin==='string'?value.shopOrigin:'',email:value.email,windowId,capturedAt:Number.isFinite(value.capturedAt)?value.capturedAt:Date.now()};
 if(Number.isInteger(value.accountTabId))result.accountTabId=value.accountTabId;
 try{const url=new URL(value.accountUrl);if(url.origin==='https://myaccount.google.com')result.accountUrl='https://myaccount.google.com/?authuser='+encodeURIComponent(value.email);}catch{}
 if(typeof value.storeId==='string'&&value.storeId.length<64)result.storeId=value.storeId;
 if(typeof value.connectionId==='string'&&/^[a-f0-9]{48}$/.test(value.connectionId))result.connectionId=value.connectionId;
 return result;
}
// Only metadata lives in browser-session memory; never cookie values or tokens.
export class AccountMemory{
 constructor(storage,now=()=>Date.now()){this.storage=storage;this.now=now;this.tail=Promise.resolve();}
 run(action){const result=this.tail.then(async()=>{
  const raw=(await this.storage.get(KEY))[KEY]||{},state={windows:raw.windows||{},tabs:raw.tabs||{},order:raw.order||0};
  for(const [id,value]of Object.entries(state.tabs))if(!Number.isFinite(value.at)||this.now()-value.at>TTL)delete state.tabs[id];
  const result=await action(state);await this.storage.set({[KEY]:state});return result;
 });this.tail=result.catch(()=>{});return result;}
 window(id){return this.run(state=>{
  const context=cleanContext(state.windows[id],id);
  const linked=Object.values(state.tabs).some(item=>item.windowId===id&&item.email.toLowerCase()===context?.email?.toLowerCase());
  return {context,connected:linked};
 });}
 remember(id,value){return this.run(state=>{const context=cleanContext(value,id);if(!context)throw Error('invalid_context');state.windows[id]=context;return context;});}
 link(tabId,windowId,value){return this.run(state=>{
  const context=cleanContext(value,windowId);if(!Number.isInteger(tabId)||!context)throw Error('invalid_context');
  state.tabs[tabId]={...context,at:this.now(),order:++state.order};state.windows[windowId]=context;
  const ids=Object.keys(state.tabs).sort((a,b)=>state.tabs[b].order-state.tabs[a].order);for(const id of ids.slice(32))delete state.tabs[id];
 });}
 linked(tabId,windowId){return this.run(state=>{const value=state.tabs[tabId];return value&&value.windowId===windowId?structuredClone(value):null;});}
 unlink(tabId){return this.run(state=>{delete state.tabs[tabId];});}
 close(tabId){return this.run(state=>{delete state.tabs[tabId];for(const value of Object.values(state.windows))if(value.accountTabId===tabId)delete value.accountTabId;for(const value of Object.values(state.tabs))if(value.accountTabId===tabId)delete value.accountTabId;});}
}
