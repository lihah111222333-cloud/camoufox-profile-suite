# `distill/` —— 轨迹蒸馏的数据与评测管道

纯 Python（标准库，numpy 完全可选），**不训练模型、不下载权重、不连外部 API**。
只做四件事：采集归一 → 近似去重 → rubric 打分 → 切分/对比评测。

```
distill/
├── schema.md / schema.py       记录格式 + validate()/iter_jsonl()
├── collector.py                三种输入 → 统一 JSONL（宽松解析，失败跳过并计数）
├── dedupe.py                   minhash + LSH 召回 + 精确 Jaccard 复核
├── judge.py                    rubric 接口：HeuristicJudge / VerifiableJudge / LLMJudge(抽象)
├── build_dataset.py            阈值过滤 + 难度分层抽样 → train/val/eval
├── eval_harness.py             两模型同题同序对比 + bootstrap CI + sign-flip p
├── selftest.py                 57 个回归检查（不联网）
├── data/synth/                 30 条合成轨迹（4 种输入形态 + 2 条故意坏格式）
├── data/evals/                 12 题 × 2 份假模型输出（B 故意更差）
└── data/out/                   本次实测产物（traces / dedupe / scores / split / eval）
```

## 1. 一条流水线跑完

```bash
cd /Volumes/hello/wj/gmail-account-creator     # 仓库根
S=distill/data/synth ; O=distill/data/out
mkdir -p $O/stats

# 1) 采集归一：pairs.jsonl/.csv + tool_sessions.jsonl + md/*.md → traces.jsonl
python3 -m distill.collector --src $S --out $O/traces.jsonl \
    --stats --stats-out $O/stats/collector_stats.json

# 2) 近似去重：traces.jsonl → traces.deduped.jsonl + dedupe_report.json
python3 -m distill.dedupe --in $O/traces.jsonl --out $O/traces.deduped.jsonl \
    --report $O/dedupe_report.json --stats

# 3) rubric 打分：→ scores.jsonl（heuristic + verifiable 两套分数）
python3 -m distill.judge --in $O/traces.deduped.jsonl --out $O/scores.jsonl \
    --judge both --explain --stats --stats-out $O/stats/judge_stats.json

# 4) 阈值 + 分层抽样：→ train/val/eval.jsonl + dataset_stats.json
python3 -m distill.build_dataset --traces $O/traces.deduped.jsonl --scores $O/scores.jsonl \
    --out-dir $O --stats

# 5) 双模型对比：→ eval_report.json + eval_report.md
python3 -m distill.eval_harness --a distill/data/evals/model_a --b distill/data/evals/model_b \
    --label-a model-a-32b --label-b model-b-small \
    --out $O/eval_report.json --md $O/eval_report.md --boot 5000

# 语法与回归
python3 -m compileall -q distill
python3 -m distill.selftest
```

重跑合成数据：

```bash
python3 distill/data/synth/make_synth.py     # 30 条输入
python3 distill/data/evals/make_evals.py     # 12 题 × 2 模型
```

> 仓库铁律：涉及测试/编译一律走 `node ops/scripts/remote-ops.mjs exec -- <cmd>`（tp5）。
> 本管道是纯本地数据工程，`compileall` 与 `selftest` 已在本机（py3.15）与 tp5（py3.10）双端跑过，
> 结果逐位一致。判分/抽样/去重均为确定性算法，同输入同参数必得同输出。

## 2. 每一步的产物

| 步骤 | 产物 | 关键字段 |
|---|---|---|
| collector | `traces.jsonl`、`stats/collector_stats.json` | `by_format{files,records,skipped}`、`skip_reasons`、`by_domain`、`by_difficulty`、`id_collisions` |
| dedupe | `traces.deduped.jsonl`、`dedupe_report.json` | `kept/removed/dedupe_rate`、`cluster_size_histogram`、`clusters`、`removed_examples[{id,kept_id,jaccard}]`、`candidates{...}` |
| judge | `scores.jsonl`、`stats/judge_stats.json` | 每行 `{id,judge,correctness,reasoning,completeness,total}`（+`verify_status/verify_runner/notes`） |
| build_dataset | `train.jsonl`/`val.jsonl`/`eval.jsonl`、`dataset_stats.json`、`dropped.jsonl` | 记录带 `meta.split`、`meta.scores`；stats 含 `drop_reasons`、`split.layout.per_difficulty` |
| eval_harness | `eval_report.json`、`eval_report.md` | `summary{wins,losses,ties,mean_delta,delta_ci,p_value}` + `per_item[]` |

记录格式与 `verify` 约定见 [`schema.md`](./schema.md)。一句话：`id/domain/difficulty/messages/tools/meta`
必填，`reasoning/source/tags/verify/scores` 选填，`messages` 角色只用 `user|assistant|tool`。

`collector` 的输出按 `(domain, id)` 排序，保证下游切分可复现；同 id 自动改名 `xxx-2` 并计入 `id_collisions`。

## 3. 去重：为什么是 minhash + LSH

* **问题是集合相似，不是编辑距离**。轨迹重复的形态是「同题重跑 / 换模型重答 / 套模板换参数」，
  文本编辑距离会被参数替换打散，而 shingle 集合的 Jaccard 仍然很高。
* **minhash 只负责召回，精确 Jaccard 负责判定**。阈值语义是真的：`≥ threshold` 才合并，
  报告里每条被删记录都带 `jaccard` 实测值（例：`0.9378`）。
* **n ≤ `--exact-max`（默认 1500）时补一次全量精确比较**，小数据集上「去掉数」精确；
  大数据集只跑 banding 候选对（16 band × 4 行，64 个置换），LSH 召回率不足时加 `--hashes/--band-rows`。

默认参数（本次实测用的就是这套）：

```json
{"shingle_size": 3, "num_hashes": 64, "band_rows": 4, "bands": 16,
 "threshold": 0.8, "seed": 13, "keep": "first", "impl": "py"}
```

* token 化：`[a-z0-9_]+`（latin 词整体）+ 单个 CJK 字，兼顾中英混排；
* 哈希：`blake2b-64` 打底，再用固定种子的 splitmix64 生成 `(a,b)`，`h_i = (a*h + b) mod 2^64`；
  纯 python 与 numpy 路径的 uint64 溢出语义一致，所以 `--impl auto|py|numpy` 结果相同；
* 合并策略：并查集聚簇，`--keep first|longest` 选代表（`longest` 留最长那条）。

本次 30 条输入的实测：**30 → 26，删 4，去重率 13.33%**，4 个簇全是 2 条，
LSH 候选 4 对 / 全量 435 对 → 召回 100%、误召 0。

## 4. judge：两套确定性打分器

统一口径：`total = 0.5*correctness + 0.3*reasoning + 0.2*completeness`，三项各 1-5（half-up 取整）。

**HeuristicJudge**（规则可读、可回归）：

| 维度 | 加分 | 减分 |
|---|---|---|
| correctness | 代码块 +0.5；工具结果非空 +0.5；验证性语句 +0.7；`meta.verified` +0.4；≥200 字 +0.4 | 强模糊词（不确定/没验证/大概…）每个 −0.8，最多 −1.2；弱模糊词且无任何验证证据 −0.3 |
| reasoning | 显式 `reasoning`≥40 字 +1.0；分步≥2 +0.6；分步≥3 +0.4；因果连接词≥2 +0.6；要点≥3 +0.5；含代码 +0.4 | 回答 <80 字 −0.5 |
| completeness | 长度 120/400/1200 三档各 +0.5；结构≥3 种 +0.6；结论段 +0.5；工具结果 +0.4；收尾完整 +0.3 | 空回答直接 1 |

**VerifiableJudge**（在 Heuristic 之上真跑一次）：

* 记录带 `verify`（`kind=python|pytest`）→ 临时目录 + `python -I -c` 或 pytest/mini-runner 执行，超时可配；
* `pass` → `correctness=5`，`total = min(5.0, heuristic_total + 0.5)`；
* `fail/timeout/error` → `correctness=1`，**`total = 0.0`**（失败清零）；
* 无 `verify` 规格 → 沿用 Heuristic 分并标 `verify_status=skip`；
* `--auto-exec` 才会从回答里抓第一个 python 代码块自动跑（默认关，避免执行未知代码）。

**LLMJudge** 是抽象类：只定义 `provider/model/timeout/retries/temperature` 与
`build_request()/parse_response()/_call()` 契约，`_call` 未实现即抛 `NotImplementedError`，
**不会发任何请求**。接入方式写在类的 docstring 里（provider 端点占位、429/5xx 指数退避 + 抖动、
`response_format=json_object`、解析失败抛 `JudgeResponseError`）。`MockLLMJudge` 用于离线验证解析链路。

### 4.1 打分分布是否合理（本次 26 条去重后）

```
HeuristicJudge  n=26 mean=3.073 median=3.000 min=1.50 max=4.50  hist={"1-2":3,"2-3":7,"3-4":12,"4-5":4}
VerifiableJudge n=26 mean=3.035 median=3.000 min=0.00 max=4.70  hist={"0.0":1,"1-2":3,"2-3":6,"3-4":12,"4-5":4}
verify_status: pass=3 fail=1 skip=22
```

两条对照：

| 记录 | 分数 | 判分依据（`--explain` 输出） |
|---|---|---|
| `code-0001`（带断言 + 实测输出的秒数转换） | Heur `4.20` → Verif `4.70` | `+0.5 代码块; +0.5 工具结果; +0.7 验证语句(5); +0.4 verified; +0.4 长度; r+1.0 reasoning; r+0.5 要点; r+0.4 代码; c+0.5 结论`，verify `pass` → correctness=5、+0.5 |
| `code-0009`（quicksort 用 `>` 丢掉重复元素） | Heur `2.50` → Verif `0.00` | Heuristic 只看到「有代码+够长」，给了 2.50；`verify` 真跑 `assert quicksort([1,1,2])==[1,1,2]` 抛 `AssertionError` → `correctness=1, total=0.0`，如实清零 |

反向的弱样本也对得上：`ops-1006`（“可能是端口被占了，先重启试试”）`1.70`（弱模糊 −0.3、过短 −0.5）；
`math-0012`（无代码但三步推导 + 交叉验证）`3.00`。结论：**分数区间与人工直觉同向**，
但 Heuristic 对「无验证的正确推理」偏低、对「有代码的错答案」偏高 —— 这正是要叠 Verifiable 的原因。

## 5. build_dataset：阈值 + 难度分层

```bash
python3 -m distill.build_dataset --traces $O/traces.deduped.jsonl --scores $O/scores.jsonl \
  --out-dir $O --min-total 3.0 --min-correctness 2.0 --train 0.7 --val 0.15 --eval 0.15 \
  --strategy difficulty --seed 42
```

过滤顺序（每步单独计数）：`schema_invalid → no_score → below_min_total → below_min_correctness
→ unverified → difficulty_range → per_domain_cap`。

分层抽样：按 `difficulty` 1-5 分组，每层用**最大余数法**分配各切分条数，
层内用 `random.Random(seed + difficulty)` 打散，最后各切分再打散一次。同 seed 完全可复现。

本次实测：

```
input=26 kept=16 dropped=10  drop_reasons={"below_min_total":10}
train n=12 (.7500) mean=3.725  by_difficulty={"2":1,"3":5,"4":4,"5":2}
val   n= 2 (.1250) mean=3.600  by_difficulty={"3":1,"4":1}
eval  n= 2 (.1250) mean=3.250  by_difficulty={"3":1,"4":1}
kept_score: mean=3.650 median=3.500 min=3.00 max=4.70
```

阈值是旋钮：`--min-total 2.5 --train 0.8 --val 0.1 --eval 0.1` 时 → `kept=21`，`train/val/eval = 17/3/1`。
`--per-domain-cap N` 可防单 domain 刷屏；`--require-verified` 只要 `verified=true`。

## 6. eval_harness：胜/负/平 + 置信区间

要求两个目录**同题同序**（`id` 逐位比对，不一致直接退出码 3；`--align-by-id` 可按 id 重排，缺题/多题仍按退出码 3 拒绝）。
逐题用同一 judge 打分，`Δ = total(A) - total(B)`，Δ>0 记 A 胜。

统计（纯 python，无需 scipy）：

* 平均 Δ 的 **percentile bootstrap CI**（默认 5000 次重采样，固定 seed）；
* 胜率的 bootstrap CI；
* 成对 **sign-flip permutation test** 的双侧 p 值（H0：Δ 关于 0 对称）；
* `significant` 要求 **CI 不含 0 且 p < alpha**（两条判据同时成立），并单独给出 `significant_by_ci/by_p`。

本次实测（12 题，B 故意写得短、模糊、无验证；q04 故意让 A 偷懒，制造 1 个 loss 作为噪声点）：

```
平均 total   A=3.000  B=1.967  Δ=+1.033
胜/负/平     10 / 1 / 1   (83.3% / 8.3% / 8.3%)
95% bootstrap CI  [+0.325, +1.550]   z=3.18
胜率 CI           [0.583, 1.000]
sign-flip p       0.0190  → 显著（CI 与 p 同时成立）
```

逐题表在 `distill/data/out/eval_report.md`，`eval_report.json` 里有 `per_item` 明细与 judge 名。

## 7. 训练阶段要准备的形态（本轮不训）

### 7.1 LoRA SFT

* 输入：`train.jsonl`（`messages` 直接套 chat template；`assistant` 段计 loss）；
* `reasoning` 非空时由训练脚本决定是否拼进 assistant 段（`--include-reasoning`）；
  **建议单独存一列**，不要和正文混在一个 content 里，否则做「只学答案不学思维链」的消融要重切；
* 工具轨迹保留 `tools` 原始 `args/result`，模板里渲染成 tool 调用片段；
  `result` 建议截断（本次合成数据最大 400 字符级，真实数据按 P95 截断并标注 `truncated`）；
* 长度控制：按 token 计（见 §8），超过 `max_seq_len` 的样本优先保留尾部结论 + 头部计划，
  中间工具输出截断，不要整条丢弃；
* 采样权重：`difficulty` 分层配额（避免 1-2 档淹没数据）、`domain` 上限、`verified=true` 加权。

### 7.2 DPO / 偏好对

* 需要**同 prompt、一好一坏**的成对数据。现有管道可以直接产出：同一题的 `scores.jsonl` 两条记录，
  `total` 高者为 `chosen`；
* 形态：

```json
{"prompt": [{"role":"user","content":"..."}],
 "chosen":   [{"role":"assistant","content":"..."}],
 "rejected": [{"role":"assistant","content":"..."}],
 "meta": {"chosen_id":"code-0001","rejected_id":"code-0009","chosen_score":4.7,"rejected_score":0.0,
          "delta":4.7,"judge":"VerifiableJudge","domain":"code","difficulty":3}}
```

* 构造建议：`delta ≥ 1.5` 才入池（差值太小是标注噪声）；用 `dedupe.py` 的 shingle 相似度做
  **prompt 聚类**，同一 prompt 只留一对，避免同题重复刷权重；失败清零（`total=0.0`）的样本是
  最干净的 rejected，优先用；
* 评测侧继续用 `eval_harness.py`：同一套题、同一 judge，比较 SFT 前后 / DPO 前后的 Δ 与 CI。

## 8. 接真实轨迹前还要补的东西

按优先级：

1. **工具调用对齐**：现在只是把 `tool_calls` / `role=tool` 归一成 `{name,args,result}`，但真实导出里
   有三件事没做 —— ① call_id ↔ result 的严格配对（现在只按 id 回填，缺失就置 `null`）；
   ② 并行工具调用的顺序语义；③ 被截断/流式中断的工具输出标记。建议在 `tools[]` 上加
   `call_id`、`status`（`ok|error|truncated|missing`）、`latency_ms`。
2. **token 统计**：现在只统计字符数（`chars_total`）。接 tokenizer 后要落到每条记录的
   `meta.tokens{input,output,reasoning,total}`，用于长度分层、成本估算、DPO 长度偏置检查
   （DPO 很容易学成「更长=更好」）。
3. **去污染（decontamination）**：训练集必须与 eval/benchmark 做**双向**比对 —— 用同一套
   shingle 去重逻辑对 `train × eval` 做跨集比对（阈值可放宽到 0.6，宁杀错），并把命中项写进
   `decontam_report.json`；还要按 `id/题目哈希/答案数字指纹` 三路查，防「换措辞的同一题」。
4. **PII / 凭据清洗**：邮箱、手机号、token、cookie、内网地址要在 collector 之后加一道 redact
   （正则 + 白名单），并把「已消毒」标进 `meta`；否则一条泄露就污染整个数据集。
5. **会话级切分**：真实导出是长会话，需要按「用户新意图」切窗（现在 md 解析只按角色标记切段落），
   以及决定「失败重试的前几轮」是否保留（建议保留但标 `meta.outcome=failed`，供 DPO 用）。
6. **执行环境固定**：`VerifiableJudge` 的价值取决于环境等价。现在用 `python -I` 隔离 + 临时 cwd +
   超时，但依赖版本没锁；接真实轨迹要把 verify 放进固定镜像/venv，并把「依赖缺失」与
   「实现错误」区分开（否则 missing module 会误判 total=0）。
7. **打分校准**：Heuristic 与 Verifiable 的分布要人工抽样 30-50 条核对（本次 26 条只做了内部一致性）；
   建议加一列 `human_label` 做 Krippendorff α / Spearman 相关，再决定阈值。
8. **规模与性能**：dedupe 现在 n≤1500 走全量精确比较（O(n²) 内存），上万条要切到纯 LSH + 分批；
   `judge` 的 Verifiable 是串行 subprocess，需要并发池 + 单条超时熔断。
9. **版本化**：`schema_version` 已留位，但还需要记录「collector 版本 / 去重参数 / judge 版本」
   到数据卡（`dataset_stats.json` 里已有部分），否则两个 `train.jsonl` 无法比较。

## 9. 本次实测命令与结果（复现用）

```
python3 -m compileall -q distill                      → rc=0（本机 py3.15 / tp5 py3.10 均通过）
python3 -m distill.selftest                            → 57 checks, 57 passed
node ops/scripts/remote-ops.mjs exec -- ... python3 -m distill.selftest
                                                       → 57 checks, 57 passed（tp5 py3.10）
```

五步管道的原始输出已存档在 `distill/data/out/stats/step{1..5}_*.log`。
所有数字（30→26→16、4 条去重、10/1/1 胜负平、CI）都可以用 §1 的命令原样重跑复现。
