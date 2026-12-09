// 客户页域名清单（正式流程，debug 关闭分支）：从哪个域名发起的授权任务，
// 回调只会回给该域名页面（AuthRelay 按发起 tab + origin 绑定），页面再上报对应域名接口。
// 域名 = 店铺对外域名（<slug>.919112.xyz / <slug>.aiaiaiaiaiai.lol + 裸域），不含内部
// 后台域；页面在根路径 "/"（store.html 由服务端直出），同时兼容旧 /customer.html。
// 本地开发页（仅 dev/debug 包）：见下方 @debug 段；manifest 由 pack.py 剔除。
export const SHOP_DOMAINS=["aiaiaiaiaiai.lol","919112.xyz"];
const SHOP_HOSTNAME=/^(?:[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\.)?(?:aiaiaiaiaiai\.lol|919112\.xyz)$/;
/** 店铺页路径：根路径或旧 /customer.html。dev 包另认 vite dev server 的店铺壳形态（见下 @debug 段）。 */
export function shopPath(pathname,devHost=false){return pathname==='/'||pathname==='/customer.html'||devHost&&devShopPath(pathname);}
const devShopPath=()=>false;
export const isDevHost=()=>false;
export function shopHostname(hostname){return typeof hostname==='string'&&(SHOP_HOSTNAME.test(hostname)||isDevHost(hostname));}
export function customerPatterns(){return SHOP_DOMAINS.flatMap(domain=>[`https://${domain}/*`,`https://*.${domain}/*`]);}
