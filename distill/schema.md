# 轨迹记录格式（schema v1.0）

本目录所有中间产物（`traces.jsonl` / `train.jsonl` / `val.jsonl` / `eval.jsonl` /
`scores.jsonl`）都是 **一行一条 JSON**，UTF-8、无缩进、字段顺序稳定（`id` 在前，
便于 `diff`）。规范实现见 [`schema.py`](./schema.py)。

## 1. 一条记录

```json
{
  "id": "code-0007",
  "domain": "code",
  "difficulty": 3,
  "messages": [
    {"role": "user", "content": "用 python 写一个把秒数格式化成 hh:mm:ss 的函数，并自测。"},
    {"role": "assistant", "content": "思路：整除取时分秒。 ```python ... ``` 自测输出 01:02:03，通过。"},
    {"role": "tool", "content": "exit_code=0 stdout=01:02:03"}
  ],
  "reasoning": "先确定进位关系，再写断言，最后运行。",
  "tools": [
    {"name": "python", "args": {"code": "print(fmt(3723))"}, "result": "01:02:03"}
  ],
  "meta": {"model": "qwen3-coder", "ts": "2026-12-10T15:04:05Z", "verified": true},
  "verify": {"kind": "python", "code": "assert fmt(3723) == '01:02:03'"}
}
```

### 1.1 必填字段

| 字段 | 类型 | 约束 |
|---|---|---|
| `id` | str | 非空、≤160 字符、**不含空白**、文件内唯一 |
| `domain` | str | 非空、≤64 字符（`code` / `math` / `ops` / `web` / `data` / `text` …） |
| `difficulty` | int | `1..5`，不接受布尔与字符串（collector 负责归一） |
| `messages` | array | 非空、≤512 条；角色只用 `user` / `assistant` / `tool`；`content` 必须是字符串 |
| `tools` | array | 无工具调用写 `[]`；每项 `{name, args, result}` 三键齐全 |
| `meta` | object | 必须含 `model`(str) / `ts`(ISO8601) / `verified`(bool) |

`messages` 至少要有一条 `user` 和一条 `assistant`，且不能全部为空内容。

### 1.2 选填字段

| 字段 | 类型 | 用途 |
|---|---|---|
| `reasoning` | str | 思维链 / 计划。SFT 时决定是否进 loss（见 README §5） |
| `tools[i].args` | object\|str | 保持原始 JSON 即可，不要字符串化后再套引号 |
| `tools[i].result` | str\|null | 工具原始输出（截断策略见 README §5.4） |
| `source` | str | 溯源：`pairs.jsonl#L3` / `session-2026-12-09.md` / `export/tools.jsonl#L11` |
| `tags` | array[str] | 评测切片用（语言、任务类型） |
| `verify` | object | 可验证判分入口，见 §3 |
| `scores` | object\|array | judge 结果回填（`build_dataset` 会读 `meta.scores` 或独立 scores 文件） |
| `schema_version` | str | 当前 `"1.0"`；未知顶层字段一律判错，避免不同版本语义混淆 |

消息内允许的额外键只有 `name`、`tool_call_id`（对齐 OpenAI 风格工具消息）。

### 1.3 三种典型轨迹

**A. 纯 prompt/response 对**（最省事，SFT 主力）

```json
{"id":"text-0001","domain":"text","difficulty":1,
 "messages":[{"role":"user","content":"把这句话改得更简洁：……"},
             {"role":"assistant","content":"……"}],
 "tools":[],"meta":{"model":"m1","ts":"2026-12-10T00:00:00Z","verified":false}}
```

**B. 带工具调用的会话导出**（Agent / tool-use 轨迹）

```json
{"id":"agent-0003","domain":"ops","difficulty":4,
 "messages":[{"role":"user","content":"查一下服务为什么 502"},
             {"role":"assistant","content":"先看进程和端口。"},
             {"role":"tool","content":"nginx: active (running)"},
             {"role":"assistant","content":"nginx 正常，后端 8080 未监听 → 重启后端。"}],
 "tools":[{"name":"bash","args":{"cmd":"ss -lntp"},"result":"LISTEN 80"}],
 "meta":{"model":"m2","ts":"2026-12-10T00:00:00Z","verified":true}}
```

**C. 带推理的代码题**（可被 `VerifiableJudge` 真跑）

```json
{"id":"code-0002","domain":"code","difficulty":3,
 "messages":[{"role":"user","content":"写 lru_cache 装饰器"},
             {"role":"assistant","content":"```python\n...\n```\n自测通过"}],
 "reasoning":"用 OrderedDict 维护访问顺序",
 "tools":[{"name":"python","args":{},"result":"2/2 tests passed"}],
 "meta":{"model":"m3","ts":"2026-12-10T00:00:00Z","verified":true},
 "verify":{"kind":"python","code":"assert fib(10)==55"}}
```

## 2. 校验与读取

```python
from distill.schema import validate, iter_jsonl, load_jsonl, write_jsonl

errs = validate(record)          # [] 表示合法；否则是中文错误描述列表
for rec in iter_jsonl("traces.jsonl"):        # 脏行默认跳过
    ...
errors = {}
recs = load_jsonl("traces.jsonl", errors=errors)
errors  # {"bad_lines": 2, "samples": ["line 7: json error ...", ...]}
write_jsonl("out.jsonl", recs)   # 返回写入条数
```

`iter_jsonl(path, skip_invalid=False)` 遇到坏行直接抛带行号的 `ValueError`，
用于「数据必须干净」的评测集读取。

## 3. `verify`：可验证判分约定

```json
{"kind":"python","code":"assert solve(3) == 9"}
{"kind":"pytest","code":"def test_x():\n    assert solve(3) == 9"}
{"kind":"auto"}
```

* `python`：`python -I -c CODE`，退出码 0 视为通过；
* `pytest`：优先 `python -m pytest -q`，环境无 pytest 时退化为内置 mini-runner
  （收集 `test_*` 函数逐个调用，任一异常即失败）；
* `auto`：不执行，仅标记；由 `VerifiableJudge --auto-exec` 决定是否从代码块自动派生。

执行在临时目录、`-I` 隔离模式、可配置超时下进行；`pass → 加分`，`fail → total 归零`
（`correctness=1, total=0.0`）。**不要**把带网络访问或写系统路径的代码放进 `verify`。

## 4. 与训练框架的对接

* SFT：把 `messages` 直接喂 chat template，`assistant` 段计 loss；
  `reasoning` 非空时可拼进 assistant 段（`--include-reasoning`）。
* DPO：用 `id` + `prompt_hash` 对齐 chosen/rejected，形态见 README §5.3。
