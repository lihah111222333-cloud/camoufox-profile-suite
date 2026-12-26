// SPDX-License-Identifier: AGPL-3.0-or-later
// Promotion-channel pure-cloud i18n pack.

import type { I18nDictionary } from "./core";

export const promoMessages: I18nDictionary = {
  zh: {
    "promo.badge": "地推纯云端专版",
    "promo.title": "地推安全云端浏览器工作台",
    "promo.subtitle": "无需安装客户端、无需敲门直连。所有浏览会话在隔离云端节点运行，强制防截图水印与单向剪贴板保护，退出自动安全回收。",
    "promo.policyCardTitle": "渠道安全策略",
    "promo.watermarkRule": "强制透明动态水印（操作人 / 渠道 / 时间戳）",
    "promo.clipboardRule": "剪贴板受控策略：{mode}",
    "promo.clipboardToRemote": "仅允许本地粘贴到云端（禁止反向导出）",
    "promo.clipboardDisabled": "已禁用双向剪贴板",
    "promo.clipboardBoth": "双向受控剪贴板",
    "promo.durationRule": "单次会话时长上限：{minutes} 分钟",
    "promo.zeroDropRule": "严禁下载本地快照、严禁导出明文凭据",
    "promo.channelActive": "地推策略已同步",
    "promo.channelDefault": "默认强安全策略生效中",
  },
  en: {
    "promo.badge": "Field Promo Cloud Edition",
    "promo.title": "Promo Secure Cloud Browser Workspace",
    "promo.subtitle": "Zero app install and knock-free web access. Sessions run exclusively in isolated cloud nodes with enforced watermarking and clipboard protection.",
    "promo.policyCardTitle": "Channel Security Policy",
    "promo.watermarkRule": "Enforced translucent watermark (operator / channel / timestamp)",
    "promo.clipboardRule": "Clipboard mode: {mode}",
    "promo.clipboardToRemote": "Local-to-remote paste only (export blocked)",
    "promo.clipboardDisabled": "Clipboard disabled",
    "promo.clipboardBoth": "Controlled bidirectional clipboard",
    "promo.durationRule": "Maximum session duration: {minutes} min",
    "promo.zeroDropRule": "No local profile snapshots or raw credential exports",
    "promo.channelActive": "Channel policy synchronized",
    "promo.channelDefault": "Default strict policy active",
  },
};
