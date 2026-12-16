# 手机设备验证次数规则（2026-12-16）

## 规则

- 同一实际手机设备，滚动 7 天内最多 **2 次成功验证**；第 3 次应换设备。
- 计数按「成功验证次数」，不按不同账号数：同一账号的注册 crossflow 和 Antigravity 验证各算 1 次。
- 只统计成功的验证（`page_advanced`，`reason=verified`）；失败/配额写 `quota`，不当作成功次数。
- 一台设备达到 2 次成功后，优先按不可继续用于验证处理。

## 实测证据

`F2MTV20PHG03`：

| 时间（北京时间） | 账号 | 验证阶段 | 结果 |
|---|---|---|---|
| 15:42:18 | bisn555623@gmail.com | 注册 crossflow | 成功 |
| 15:50:54 | bisn555623@gmail.com | Antigravity | 成功 |
| 16:08:52 | ixiz774116@gmail.com | 注册 crossflow | 第 3 次，Google 报设备验证次数过多 |

因此按「同一设备 7 天内最多 2 次成功验证」执行；不按「最多 2 个不同账号」执行。

## 记录口径

- 成功：`verification_events.event_type=page_advanced`，`reason=verified`，带 `device_id`、`flow_type`、`account_email`（通过 run 关联）、`occurred_at`。
- 配额：`event_type=quota`，`reason=device_quota`。
- 一个 run 可能中途换设备；不能用 run 最终成功推断某个设备成功。
