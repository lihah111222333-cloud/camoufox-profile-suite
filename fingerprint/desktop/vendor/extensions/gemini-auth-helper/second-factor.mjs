export function normalizeFactor(value){
 if(!value||value.value==='')return null;
 if(typeof value.value!=='string'||value.value.length>2048)throw Error('invalid_credentials');
 if(value.mode==='code'){if(!/^\d{6}$/.test(value.value))throw Error('invalid_credentials');return {mode:'code',value:value.value};}
 if(value.mode!=='totp')throw Error('invalid_credentials');
 let secret=value.value.trim();
 if(secret.startsWith('otpauth://')){const url=new URL(secret);if(url.hostname!=='totp'||url.searchParams.has('algorithm')&&url.searchParams.get('algorithm').toUpperCase()!=='SHA1'||url.searchParams.has('digits')&&url.searchParams.get('digits')!=='6'||url.searchParams.has('period')&&url.searchParams.get('period')!=='30')throw Error('invalid_credentials');secret=url.searchParams.get('secret')||'';}
 secret=secret.toUpperCase().replace(/[\s-]/g,'').replace(/=+$/,'');if(!/^[A-Z2-7]{8,1024}$/.test(secret))throw Error('invalid_credentials');return {mode:'totp',value:secret};
}
export async function factorCode(factor,now=Date.now()){
 if(!factor)return '';if(factor.mode==='code')return factor.value;
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',bytes=[];let bits=0,value=0;
 for(const character of factor.value){value=(value<<5)|alphabet.indexOf(character);bits+=5;if(bits>=8){bits-=8;bytes.push(value>>>bits&255);}}
 const counter=new Uint8Array(8);let step=BigInt(Math.floor(now/30000));for(let i=7;i>=0;i--){counter[i]=Number(step&255n);step>>=8n;}
 const key=await crypto.subtle.importKey('raw',new Uint8Array(bytes),{name:'HMAC',hash:'SHA-1'},false,['sign']);
 const digest=new Uint8Array(await crypto.subtle.sign('HMAC',key,counter)),offset=digest[19]&15;
 return String(((digest[offset]&127)<<24|digest[offset+1]<<16|digest[offset+2]<<8|digest[offset+3])%1000000).padStart(6,'0');
}
