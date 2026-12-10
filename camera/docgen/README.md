# camera/docgen —— 合成证件渲染管道（SPECIMEN only）

把一份**纯占位**的证件数据模型渲染成图，并用 ICAO 9303 的校验位规则做自洽校验，
最后（可选）用 tesseract 回读，验证渲染 → 拍摄退化 → OCR 这条链路是否还认得出字段。

```
DocSpec ──validate()──▶ schema 一致性
        └─generate()──▶ MRZ（TD3 2×44 / TD1 3×30）──validate()──▶ 校验位自洽
                        └─render()──▶ PNG（1000×630 / 1250×880 + 三档拍摄退化）
                                        └─ocr_check()──▶ 回读字段 vs DocSpec
```

> **数据边界**：本目录所有示例一律是 `SPECIMEN` / `JOHN DOE` / 虚构国 `UTO`（ICAO 9303
> 规范里长期使用的样本国代码 "Utopia"）。不生成、不读取、不引用任何真实个人信息；
> `portrait_path` 指向 `camera/inject/` 下的人像会被 schema 直接判错。
> 产物仅用于 OCR/KYC 流程的鲁棒性回归，不可当作任何真实证件使用。

## 目录

| 文件 | 作用 |
|---|---|
| `schema.py` | `DocSpec` 数据模型 + 字段一致性校验（日期、姓名大小写、版式/MRZ 组合、人像路径） |
| `mrz.py` | ICAO 9303 TD3/TD1 生成、7-3-1 校验位、`validate()`、`parse()`、两组官方向量 + 三个断言 |
| `render.py` | 纯 PIL/numpy 绘制底版/国徽/字段/人像/MRZ，三档拍摄退化，CLI |
| `ocr_check.py` | pytesseract 回读 MRZ 并与 `DocSpec` 对账；tesseract 缺失时优雅跳过 |
| `README.md` | 本文件 |

## 依赖

| 包 | 必需 | 用途 |
|---|---|---|
| `pillow` | 是 | 绘制 |
| `numpy` | 是 | 渐变、光照、噪声、单应矩阵 |
| `opencv-python-headless` | 否 | 四点透视；缺失时自动退化为 numpy 求单应 + PIL 变换 |
| `pytesseract` + 系统 `tesseract` | 否 | OCR 回读；**本机未安装系统级 tesseract，该项按设计跳过** |

```bash
# 仓库根目录；已有 camera/.venv312 可跳过创建
python3.12 -m venv camera/.venv312
# 注意：venv 被移动过时 bin/pip 的 shebang 会失效，统一用 `python -m pip`
camera/.venv312/bin/python -m pip install pillow numpy opencv-python-headless pytesseract
```

## 快速开始

```bash
# 0) 全部命令在仓库根目录执行

# 1) MRZ 自检：生成 → validate → 三处篡改 → 两组 ICAO 官方向量
camera/.venv312/bin/python -m camera.docgen.mrz --selftest

# 2) 渲染（身份证 1000×630）
camera/.venv312/bin/python -m camera.docgen.render --spec demo --out /tmp/doc.png

# 3) 护照资料页（1250×880）
camera/.venv312/bin/python -m camera.docgen.render --spec demo_passport --out /tmp/passport.png

# 4) 四档一次出齐：/tmp/doc_{none,mild,moderate,severe}.png
camera/.venv312/bin/python -m camera.docgen.render --spec demo --out /tmp/doc.png --degrade all --seed 11

# 5) OCR 回读（无 tesseract 时输出 SKIPPED 并退出 0）
camera/.venv312/bin/python -m camera.docgen.ocr_check --image /tmp/doc.png --spec demo

# 6) schema 自检
camera/.venv312/bin/python -m camera.docgen.schema
```

`--spec` 也接受 JSON 文件（字段与 `DocSpec` 一一对应）：

```json
{
  "country": "UTO",
  "doc_type": "passport",
  "number": "UT0000002",
  "surname": "DOE",
  "given_names": "JOHN",
  "sex": "M",
  "dob": "1990-01-01",
  "issue": "2025-12-11",
  "expiry": "2035-12-11",
  "mrz_format": "TD3",
  "layout": "passport_page_utopia",
  "portrait_path": ""
}
```

## schema 校验规则

* `country` 必须在 `COUNTRY_RULES` 注册；`UTO` 为合成国，`CHN/JPN/KOR` 走 Title Case，其余走全大写；
* `doc_type` ∈ `id_card | passport | driver_license`，且必须与 `layout` 登记的 `doc_type` 一致；
* `mrz_format` 必须与 `layout` 期望一致（护照 TD3、身份证/驾照 TD1），`None` 仅允许在不要求 MRZ 的版式；
* 日期 ISO 8601，且 `dob < issue < expiry`、`expiry > today`、`issue <= today`；
* 证件号 5–9 位大写字母/数字；姓名只允许拉丁大写/空格/连字符/撇号；
* `portrait_path` 若指向 `camera/inject/**`（含 `sources.json`）直接判错，防止真实人像进入样本。

## MRZ 实现要点

* 字符值：`0-9` → 0–9，`A-Z` → 10–35，`<` → 0；权重 **7-3-1** 循环，`sum % 10`；
* **TD3**（护照）：
  * 行 1 = `P<` + 签发国(3) + `SURNAME<<GIVEN<NAMES`（39 位，`<` 补齐）
  * 行 2 = 证件号(9)+校验 + 国籍(3) + 生日(6)+校验 + 性别 + 有效期(6)+校验 + 个人号(14)+校验 + 复合校验
* **TD1**（身份证/驾照）：
  * 行 1 = 类型(2) + 签发国(3) + 证件号(9)+校验 + 可选项(15)
  * 行 2 = 生日(6)+校验 + 性别 + 有效期(6)+校验 + 国籍(3) + 可选项(11) + 复合校验
  * 行 3 = 姓名(30)
* 复合校验覆盖：证件号+校验、生日+校验、有效期+校验（TD3 再加个人号+校验；TD1 再加两段可选项）；
* 回归向量：ICAO 9303 官方样本（`P<UTO…ERIKSSON` / `I<UTO…`）与生成结果都过 `validate()`。

## 渲染与退化

| 版式 | 尺寸 | MRZ |
|---|---|---|
| `id1_utopia`（身份证） | 1000×630 | TD1 3×30 |
| `passport_page_utopia`（护照资料页） | 1250×880 | TD3 2×44 |
| `dl_utopia`（驾照） | 1000×630 | TD1 3×30 |

绘制内容：渐变底版 + 正弦网纹 + 国徽占位圆（双环/五角星/`UTO`）+ 双列字段 +
右侧人像（无 `portrait_path` 时画几何剪影）+ 微缩文字行 + 底部 MRZ 白条 + `SPECIMEN` 斜水印。

退化三档（`--degrade mild|moderate|severe`，`--seed` 控制随机）：

| 档位 | 透视抖动 | 光照 | 噪声 σ | 摩尔纹 | 模糊 |
|---|---|---|---|---|---|
| `mild` | ±6 px | 10% | 2.0 | 0.012 | – |
| `moderate` | ±15 px | 20% | 5.0 | 0.026 | – |
| `severe` | ±28 px | 34% | 10.0 | 0.042 | 0.7 px |

透视优先用 OpenCV `getPerspectiveTransform + warpPerspective`；无 cv2 时用 numpy 解 8×8
单应、求逆后交给 `PIL.Image.transform(PERSPECTIVE)`，两条路径都验证过。

## OCR 回读

`ocr_check.py` 先确认 `pytesseract` 与 `tesseract` 都在，再裁底部 MRZ 区域（TD1 24%、
TD3 20%）→ 放大 1400px 宽 → `autocontrast` → 自适应二值化 → `--psm 6` + 字符白名单 OCR
→ 按行宽挑候选行 → `validate()` + `parse()` → 与 `DocSpec` 逐字段比对（7 项，输出命中率）。

缺 tesseract 时输出：

```
[ocr_check] SKIPPED: PATH 中找不到 tesseract 可执行文件（未安装系统级依赖）
```

退出码 0（跳过不算失败）；字段不一致时退出码 1。

## 接 KYC 还缺什么

当前只覆盖"视觉层 + MRZ 文本层"，真实证件核验链路还差：

1. **芯片层**：护照 NFC / eMRTD（BAC → PACE → Secure Messaging → SOD/CSCA 验签、DG1/DG2/DG14）；
   身份证需读卡器 APDU 与 SAM；
2. **光学防伪**：全息/OVI 变色油墨、UV 荧光、IR 吸收、激光穿孔、缩微文字（当前微缩只是装饰性 7px 文本）；
3. **物理纹理**：真实 guilloche 干涉花纹、凹版手感、纸张纤维、安全线；
4. **人像层**：证件照的 ghost image、背景分割、摩尔纹抑制；活体/翻拍检测（屏幕摩尔纹、反射高光）；
5. **条码/机读区外的编码**：PDF417（美国驾照）、Code 39、QR 芯片页；
6. **版式与字体**：OCR-B 等宽 MRZ 专用字体、各国真实字段命名与多语种混排；
7. **业务闭环**：KYC 供应商 API、证件有效期/制裁名单/黑名单校验、审计留痕与样本脱敏。

> 以上都属于"合成样本测试夹具"的扩展方向；本目录不会接入任何真实证件数据源。
