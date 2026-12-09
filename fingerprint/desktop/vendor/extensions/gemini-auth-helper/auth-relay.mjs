import {allowedReceiver} from './shop-connection.mjs';
import {normalizeFactor} from './second-factor.mjs';
const CLIENT='936475272427.apps.googleusercontent.com';
const DELEGATED=new Set(["770921216749-kqvhihsqd63dr46o88729vktvhod06f5.apps.googleusercontent.com", "532713016892-ev29m8tv9gejefcvvv1o3coj5bhkc1ar.apps.googleusercontent.com"]);
const SCHEMES=new Set([...DELEGATED].map(id=>'com.google.sso.'+id.replace('.apps.googleusercontent.com','')+':'));
function unique(q,key){const values=q.getAll(key);if(values.length!==1||!values[0])throw Error('invalid_challenge');return values[0];}
function native(raw){const u=new URL(raw);if(!SCHEMES.has(u.protocol)||u.host||u.username||u.password||u.pathname!='/authCallback'||u.hash)throw Error('invalid_callback');return u;}
export function validateChallenge(value,now=Date.now()){
  if(!value||!/^[a-f0-9]{48}$/.test(value.task_id)||typeof value.authorization_url!=='string'||value.authorization_url.length>65536)throw Error('invalid_challenge');
  const expires=Date.parse(value.expires_at),u=new URL(value.authorization_url),q=u.searchParams;
  if(!Number.isFinite(expires)||expires<=now||u.origin!=='https://accounts.google.com'||u.username||u.password||!['/embedded/setup/v2/safarivc','/o/oauth2/auth','/o/oauth2/v2/auth'].includes(u.pathname))throw Error('invalid_challenge');
  if(unique(q,'client_id')!==CLIENT||!DELEGATED.has(unique(q,'delegated_client_id'))||unique(q,'code_challenge_method')!=='S256'||!/^[A-Za-z0-9_-]{43}$/.test(unique(q,'code_challenge'))||!unique(q,'scope').split(/\s+/).includes('https://www.google.com/accounts/OAuthLogin'))throw Error('invalid_challenge');
  if(unique(q,'redirect_uri')!==value.redirect_uri||q.getAll('state').length>1||q.has('state')&&!q.get('state'))throw Error('invalid_challenge');
  const expected=native(value.redirect_uri);if(expected.protocol!=='com.google.sso.'+unique(q,'delegated_client_id').replace('.apps.googleusercontent.com','')+':')throw Error('invalid_challenge');
  for(const [key]of expected.searchParams)if(['code','authorization_code','error'].includes(key)||expected.searchParams.getAll(key).length!==1||!expected.searchParams.get(key))throw Error('invalid_challenge');
  return {taskId:value.task_id,url:u.href,expected:expected.href,state:q.get('state')||'',expires:Math.min(expires,now+300000)};
}
export function callbackCandidate(raw,binding){
  try{
    if(typeof raw!=='string'||raw.length>65536)return null;
    let u=new URL(raw);
    // Only Google's two observed HTTPS hand-off pages may wrap a native URI.
    if(u.protocol==='https:'){
      if(u.origin!=='https://accounts.google.com'||u.username||u.password||u.hash)return null;
      if(u.pathname==='/CheckCookie'){
        u=new URL(unique(u.searchParams,'continue'));
        if(u.origin!=='https://accounts.google.com'||u.username||u.password||u.pathname!='/SafariVCRedirect'||u.hash)return null;
      }
      if(u.pathname!='/SafariVCRedirect')return null;
      u=new URL(unique(u.searchParams,'redirect_uri'));
    }
    u=native(u.href);const expected=native(binding.expected),q=u.searchParams;if(u.protocol!==expected.protocol)return null;
    for(const [key,value]of expected.searchParams)if(q.getAll(key).length!==1||q.get(key)!==value)return null;
    const codes=[...q.getAll('code'),...q.getAll('authorization_code')];
    if(q.has('error')||q.getAll('state').length>1||binding.state&&q.get('state')!==binding.state||codes.length!==1||!codes[0].trim()||codes[0].length>8192)return null;
    return u.href;
  }catch{return null;}
}
// Credentials, native contexts and callback codes are never written to storage.
export class AuthRelay{
  constructor(now=()=>Date.now()){this.now=now;this.tasks=new Map();}
  get(sender,id){this.purge();const item=this.tasks.get(id);return allowedReceiver(sender)&&item?.source===sender.tab.id&&item.origin===new URL(sender.url).origin?item:null;}
  stage(sender,value){if(!allowedReceiver(sender))throw Error('not_allowed');const b=validateChallenge(value,this.now());this.purge();const old=this.tasks.get(b.taskId);if(old){if(old.source!==sender.tab.id||old.binding.url!==b.url)throw Error('not_allowed');return old;}
    if(this.tasks.size>=4)throw Error('busy');
    const email=typeof value.email==='string'?value.email:'';const password=typeof value.password==='string'?value.password:'';
    if(password.length>1024||email&&!/^[^\s<>"'\\/@]+@[^\s<>"'\\/@]+\.[^\s<>"'\\/@]+$/.test(email)||password&&!email)throw Error('invalid_credentials');
    const twoFactor=normalizeFactor(value.two_factor);
    const item={twoFactor,secondFactorSubmitted:false,source:sender.tab.id,origin:new URL(sender.url).origin,binding:b,target:null,window:null,callback:null,closed:false,email,password,automatic:!!password,stage:password?'authorizing':'manual_required',selected:false,otherAccountSelected:false,emailSubmitted:false,passwordSubmitted:false};this.tasks.set(b.taskId,item);return item;}
  forTarget(tabId){this.purge();return [...this.tasks.values()].find(item=>item.target===tabId)||null;}
  advance(tabId,stage){const item=this.forTarget(tabId);if(!item)return false;
    if(stage==='manual_required'){item.automatic=false;item.password='';item.twoFactor=null;item.stage=stage;}
    else if(item.automatic&&['selected','otherAccountSelected','emailSubmitted','passwordSubmitted','secondFactorSubmitted'].includes(stage)){item[stage]=true;if(stage==='passwordSubmitted')item.password='';if(stage==='secondFactorSubmitted')item.twoFactor=null;}
    return true;}
  capture(tabId,raw){this.purge();for(const item of this.tasks.values())if(item.target===tabId&&!item.callback){const candidate=callbackCandidate(raw,item.binding);if(candidate){item.callback=candidate;item.password='';item.twoFactor=null;item.automatic=false;item.stage='callback_ready';this.onCapture?.(item,candidate);}}}
  removeTab(tabId){for(const[id,item]of this.tasks){if(item.source===tabId)this.tasks.delete(id);else if(item.target===tabId){item.closed=true;item.target=null;item.automatic=false;item.password='';item.twoFactor=null;item.stage='manual_required';}}}
  purge(){for(const[id,item]of this.tasks)if(this.now()>=item.binding.expires){this.tasks.delete(id);this.onExpire?.(item);}}
}
