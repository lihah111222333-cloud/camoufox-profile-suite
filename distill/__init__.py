"""`distill` —— 轨迹蒸馏的数据与评测管道（纯标准库，不训练模型）。

模块：
  schema        记录格式 + validate / iter_jsonl
  collector     多形态输入归一
  dedupe        minhash+LSH 近似去重
  judge         rubric 打分器（Heuristic / Verifiable / LLMJudge 抽象）
  build_dataset 阈值过滤 + 难度分层抽样
  eval_harness  双模型输出对比 + bootstrap 置信区间
"""

__version__ = "1.0.0"
SCHEMA_VERSION = "1.0"

__all__ = ["schema", "collector", "dedupe", "judge", "build_dataset", "eval_harness"]
