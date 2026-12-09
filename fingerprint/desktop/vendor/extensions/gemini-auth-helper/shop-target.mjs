import {allowedReceiver} from './shop-connection.mjs';
export function selectShopTarget(tabs,windowId,preferredId){
 const shops=tabs.filter(tab=>allowedReceiver({tab,url:tab.url,frameId:0}));
 const target=shops.find(tab=>tab.id===preferredId)||shops.find(tab=>tab.active&&tab.windowId===windowId)||shops.sort((a,b)=>(b.lastAccessed||0)-(a.lastAccessed||0))[0];
 if(!target)throw Error('shop_required');
 return target;
}
