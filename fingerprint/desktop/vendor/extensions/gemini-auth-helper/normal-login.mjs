import {allowedReceiver} from './shop-connection.mjs';
import {validEmail} from './core.mjs';
import {normalizeFactor, factorCode} from './second-factor.mjs';

// The ordinary sign-in tab never attaches the debugger or changes networking.
// Filling resembles a password manager: Google buttons are clicked by the user.
export class NormalLogin {
  constructor(api, identify, now=()=>Date.now()) {
    this.api=api;this.identify=identify;this.now=now;this.items=new Map();
  }
  clear(item){item.password='';item.twoFactor=null;item.automatic=false;}
  get(sender,id){this.purge();const item=this.items.get(id);return allowedReceiver(sender)&&item?.source===sender.tab.id&&item.origin===new URL(sender.url).origin?item:null;}
  forTarget(tabId){this.purge();return [...this.items.values()].find(item=>item.target===tabId)||null;}
  async open(sender,value){
    if(!allowedReceiver(sender)||!validEmail(value.email)||typeof value.password!=='string'||value.password.length>1024)throw Error('invalid_credentials');
    this.purge();const old=[...this.items.values()].find(item=>item.source===sender.tab.id&&item.email.toLowerCase()===value.email.toLowerCase()&&!item.closed);
    if(old){await this.focus(old);return old;}
    if(this.items.size>=4)throw Error('busy');
    const twoFactor=normalizeFactor(value.two_factor),id=Array.from(crypto.getRandomValues(new Uint8Array(24)),n=>n.toString(16).padStart(2,'0')).join('');
    const item={id,source:sender.tab.id,origin:new URL(sender.url).origin,window:sender.tab.windowId,target:null,email:value.email,password:value.password,twoFactor,automatic:!!value.password,state:'login_required',emailSubmitted:false,passwordSubmitted:false,secondFactorSubmitted:false,closed:false,navigated:false,expires:this.now()+600000,reading:false};
    this.items.set(id,item);
    try{
      let tab;
      try {
        tab = await this.api.tabs.create({ windowId: item.window, active: true });
      } catch (err) {
        const win = await this.api.windows.create({ focused: true, type: 'normal' });
        tab = win?.tabs?.[0] || (await this.api.tabs.query({ windowId: win.id }))[0];
        if (!tab) throw err;
      }
      item.target = tab.id;
      if(!this.items.has(id)){await this.api.tabs.remove(tab.id).catch(()=>{});throw Error('canceled');}
      return item;
    }catch(error){this.clear(item);this.items.delete(id);throw error;}
  }
  async focus(item){if(Number.isInteger(item.target)){await this.api.tabs.update(item.target,{active:true,...(!item.navigated?{url:'https://accounts.google.com/ServiceLogin?service=accountsettings&continue='+encodeURIComponent('https://myaccount.google.com/?authuser='+encodeURIComponent(item.email))}:{})});item.navigated=true;await this.api.windows.update(item.window,{focused:true});}}
  async result(item){
    if(item.closed||item.state==='browser_rejected'||item.state==='ready')return {state:item.state,...(item.state==='ready'?{email:item.email}:{})};
    if(!item.reading){
      item.reading=true;
      try{
        const tab=await this.api.tabs.get(item.target);
        if(new URL(tab.url).origin==='https://myaccount.google.com'){
          const email=await this.identify(tab);
          if(validEmail(email)){
            if(email.toLowerCase()===item.email.toLowerCase()){item.state='ready';this.clear(item);}
            else item.state='account_mismatch';
          }
        }
      }catch{}finally{item.reading=false;}
    }
    return {state:item.state,...(item.state==='ready'?{email:item.email}:{})};
  }
  async context(tabId,challenge){
    const item=this.forTarget(tabId);if(!item)return null;
    let code='';if(challenge==='totp'&&item.automatic&&!item.secondFactorSubmitted){try{code=await factorCode(item.twoFactor,this.now());}catch{this.advance(tabId,'manual_required');}}
    return {ok:true,mode:'normal_login',email:item.email,password:item.automatic&&!item.passwordSubmitted?item.password:'',automatic:item.automatic,emailSubmitted:item.emailSubmitted,passwordSubmitted:item.passwordSubmitted,secondFactorSubmitted:item.secondFactorSubmitted,hasSecondFactor:!!item.twoFactor,factor_code:code};
  }
  advance(tabId,stage){
    const item=this.forTarget(tabId);if(!item)return false;
    if(stage==='browser_rejected'){item.state=stage;this.clear(item);}
    else if(stage==='manual_required'){item.state='manual_required';this.clear(item);}
    else if(item.automatic&&['emailSubmitted','passwordSubmitted','secondFactorSubmitted'].includes(stage)){
      item[stage]=true;if(stage==='passwordSubmitted')item.password='';if(stage==='secondFactorSubmitted')item.twoFactor=null;
    }
    return true;
  }
  async finish(item,close=true){
    this.items.delete(item.id);this.clear(item);
    if(close&&Number.isInteger(item.target))await this.api.tabs.remove(item.target).catch(()=>{});
    try{await this.api.tabs.update(item.source,{active:true});await this.api.windows.update(item.window,{focused:true});}catch{}
  }
  removeTab(tabId){for(const item of this.items.values()){if(item.source===tabId){this.finish(item).catch(()=>{});}else if(item.target===tabId){item.target=null;item.closed=true;item.state='window_closed';this.clear(item);}}}
  purge(){for(const item of this.items.values())if(this.now()>=item.expires){this.items.delete(item.id);this.clear(item);}}
}
