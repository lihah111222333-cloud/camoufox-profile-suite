"""近似去重：自实现 minhash + LSH 分桶，候选对再用精确 Jaccard 复核。

算法选择（为什么不是 simhash / 编辑距离）：
  * 轨迹级几乎重复（同题重跑、套模板换参数）是**集合相似**问题，shingle Jaccard 最贴合；
  * minhash+banding 把 O(n^2) 压到候选对规模，n 大时仍然线性扫描签名矩阵；
  * 候选对一定做**精确 Jaccard 复核**，所以阈值语义是真的（minhash 只负责召回）。

参数默认值：k=3 词级 shingle（zh/en 混排时 latin 词 + 单个 CJK 字都算 token）、
64 个置换、4 行一个 band → 16 个 band，threshold≈0.8 时召回足够；小数据集
（n ≤ --exact-max）额外做全量精确比较，保证「去掉数」精确。

用法::

    python -m distill.dedupe --in traces.jsonl --out traces.deduped.jsonl \\
        --report dedupe_report.json --stats
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import schema
from .schema import record_text, write_json, write_jsonl

MASK64 = (1 << 64) - 1
_TOKEN_RE = re.compile(r"[a-z0-9_]+|[\u4e00-\u9fff]|[^\s]", re.IGNORECASE)

try:  # numpy 完全可选，仅用于精确 Jaccard 的向量化
    import numpy as _np  # type: ignore
except Exception:  # noqa: BLE001
    _np = None


# --------------------------------------------------------------------------- #
# 文本 → shingle 集合
# --------------------------------------------------------------------------- #
def tokenize(text: str) -> List[str]:
    """latin 词整体成 token，CJK 逐字成 token，其余非空白字符单独成 token。"""
    return [t.lower() for t in _TOKEN_RE.findall(text or "")]


def shingles(tokens: Sequence[str], k: int = 3) -> Set[str]:
    if k <= 0:
        raise ValueError("shingle 长度必须 ≥ 1")
    if not tokens:
        return set()
    if len(tokens) <= k:
        return {" ".join(tokens)}
    return {" ".join(tokens[i : i + k]) for i in range(len(tokens) - k + 1)}


def jaccard(a: Set[str], b: Set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if not inter:
        return 0.0
    return inter / float(len(a) + len(b) - inter)


# --------------------------------------------------------------------------- #
# 哈希与置换
# --------------------------------------------------------------------------- #
def _base_hash(token: str) -> int:
    import hashlib

    digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
    return int.from_bytes(digest, "big")


def _splitmix64(state: int) -> int:
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    return z ^ (z >> 31)


def permutation_params(num_hashes: int, seed: int = 13) -> List[Tuple[int, int]]:
    """固定种子的 (a, b)：a 取奇数保证 mod 2^64 下是双射。"""
    params: List[Tuple[int, int]] = []
    state = seed & MASK64 or 1
    for _ in range(num_hashes):
        state = _splitmix64(state)
        a = _splitmix64(state) | 1
        state = _splitmix64(state)
        b = _splitmix64(state)
        params.append((a, b))
    return params


def minhash_signature(
    shingle_set: Set[str],
    params: Sequence[Tuple[int, int]],
) -> Tuple[int, ...]:
    """签名 = 每个置换下的最小哈希；空集合返回全 1（不与任何文档相似）。"""
    if not shingle_set:
        return tuple([MASK64] * len(params))
    hashes = [_base_hash(s) for s in shingle_set]
    sig = [MASK64] * len(params)
    for h in hashes:
        for idx, (a, b) in enumerate(params):
            value = (a * h + b) & MASK64
            if value < sig[idx]:
                sig[idx] = value
    return tuple(sig)


def lsh_candidates(
    signatures: Sequence[Sequence[int]], band_rows: int
) -> Set[Tuple[int, int]]:
    """banding 召回候选对：同一 band 内签名切片相同的文档两两成对。"""
    if band_rows <= 0 or not signatures:
        return set()
    num_hashes = len(signatures[0])
    bands = max(1, num_hashes // band_rows)
    pairs: Set[Tuple[int, int]] = set()
    for band in range(bands):
        start = band * band_rows
        buckets: Dict[Tuple[int, ...], List[int]] = {}
        for doc_idx, sig in enumerate(signatures):
            key = tuple(sig[start : start + band_rows])
            buckets.setdefault(key, []).append(doc_idx)
        for members in buckets.values():
            if len(members) < 2:
                continue
            for i in range(len(members)):
                for j in range(i + 1, len(members)):
                    pairs.add((members[i], members[j]))
    return pairs


# --------------------------------------------------------------------------- #
# 精确 Jaccard（纯 python / numpy 两条路径，结果必须一致）
# --------------------------------------------------------------------------- #
def pairwise_jaccard_py(sets: Sequence[Set[str]]) -> List[List[float]]:
    n = len(sets)
    matrix = [[1.0] * n for _ in range(n)]
    for i in range(n):
        for j in range(i + 1, n):
            value = jaccard(sets[i], sets[j])
            matrix[i][j] = value
            matrix[j][i] = value
    return matrix


def pairwise_jaccard_numpy(sets: Sequence[Set[str]]) -> List[List[float]]:
    """用 numpy 的布尔矩阵乘法算交集；与 py 版逐位一致（除浮点末位）。"""
    if _np is None:
        raise RuntimeError("numpy 不可用")
    n = len(sets)
    vocab: Dict[str, int] = {}
    rows: List[List[int]] = []
    for item in sets:
        idxs: List[int] = []
        for token in item:
            pos = vocab.get(token)
            if pos is None:
                pos = len(vocab)
                vocab[token] = pos
            idxs.append(pos)
        rows.append(idxs)
    mat = _np.zeros((n, max(1, len(vocab))), dtype=_np.float32)
    for r, idxs in enumerate(rows):
        if idxs:
            mat[r, idxs] = 1.0
    inter = mat @ mat.T
    counts = mat.sum(axis=1)
    union = counts[:, None] + counts[None, :] - inter
    with _np.errstate(divide="ignore", invalid="ignore"):
        sim = _np.where(union > 0, inter / union, 1.0)
    _np.fill_diagonal(sim, 1.0)
    return sim.tolist()


def pairwise_jaccard(sets: Sequence[Set[str]], impl: str = "auto") -> Tuple[List[List[float]], str]:
    use_numpy = impl == "numpy" or (impl == "auto" and _np is not None and len(sets) >= 200)
    if use_numpy and _np is not None:
        return pairwise_jaccard_numpy(sets), "numpy"
    return pairwise_jaccard_py(sets), "py"


# --------------------------------------------------------------------------- #
# 聚类
# --------------------------------------------------------------------------- #
class UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))
        self.rank = [0] * n

    def find(self, x: int) -> int:
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.rank[ra] < self.rank[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        if self.rank[ra] == self.rank[rb]:
            self.rank[ra] += 1


def _text_len(record: Dict[str, Any]) -> int:
    return len(record_text(record))


def dedupe_records(
    records: Sequence[Dict[str, Any]],
    *,
    threshold: float = 0.8,
    shingle_size: int = 3,
    num_hashes: int = 64,
    band_rows: int = 4,
    seed: int = 13,
    exact_max: int = 1500,
    impl: str = "auto",
    keep: str = "first",
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """返回 (保留记录, 报告)。报告字段见 README §3。"""
    started = time.time()
    n = len(records)
    band_rows = max(1, min(band_rows, max(1, num_hashes)))
    num_hashes = max(band_rows, (num_hashes // band_rows) * band_rows)

    token_sets: List[Set[str]] = []
    signatures: List[Tuple[int, ...]] = []
    params = permutation_params(num_hashes, seed)
    empty_text = 0
    for record in records:
        shingle_set = shingles(tokenize(record_text(record)), shingle_size)
        if not shingle_set:
            empty_text += 1
        token_sets.append(shingle_set)
        signatures.append(minhash_signature(shingle_set, params))

    candidates = lsh_candidates(signatures, band_rows)

    # 小数据集补全量精确比较：保证召回 100%，报告里标明来源
    exact_all = n <= max(0, exact_max)
    pairs_to_check: Set[Tuple[int, int]]
    if exact_all:
        pairs_to_check = {(i, j) for i in range(n) for j in range(i + 1, n)}
    else:
        pairs_to_check = candidates

    sim_matrix: List[List[float]] = []
    impl_used = "none"
    if exact_all:
        sim_matrix, impl_used = pairwise_jaccard(token_sets, impl)
        pair_sims = [(i, j, sim_matrix[i][j]) for (i, j) in pairs_to_check]
    else:
        pair_sims = [(i, j, jaccard(token_sets[i], token_sets[j])) for (i, j) in pairs_to_check]

    uf = UnionFind(n)
    matched: Dict[Tuple[int, int], float] = {}
    for i, j, sim in pair_sims:
        if sim >= threshold:
            uf.union(i, j)
            matched[(i, j)] = sim

    clusters: Dict[int, List[int]] = {}
    for idx in range(n):
        clusters.setdefault(uf.find(idx), []).append(idx)

    keep_idx: List[int] = []
    removed: List[Dict[str, Any]] = []
    cluster_sizes: List[int] = []
    cluster_members: List[List[str]] = []
    duplicate_groups = 0
    for root in sorted(clusters):
        members = sorted(clusters[root])
        if len(members) == 1:
            keep_idx.append(members[0])
            continue
        duplicate_groups += 1
        cluster_sizes.append(len(members))
        if keep == "longest":
            representative = max(members, key=lambda i: (_text_len(records[i]), -i))
        else:
            representative = members[0]
        keep_idx.append(representative)
        cluster_members.append([str(records[i].get("id")) for i in members])
        for idx in members:
            if idx == representative:
                continue
            sim = 0.0
            for (i, j), value in matched.items():
                if {i, j} == {idx, representative}:
                    sim = max(sim, value)
            if sim == 0.0:  # 经由传递闭包连通但两两不直接超阈值
                sim = jaccard(token_sets[idx], token_sets[representative])
            removed.append(
                {
                    "id": records[idx].get("id"),
                    "kept_id": records[representative].get("id"),
                    "jaccard": round(sim, 4),
                }
            )

    keep_idx.sort()
    kept = [records[i] for i in keep_idx]
    total_pairs = n * (n - 1) // 2
    dedupe_rate = (len(removed) / float(n)) if n else 0.0

    size_hist: Dict[str, int] = {}
    for size in cluster_sizes:
        size_hist[str(size)] = size_hist.get(str(size), 0) + 1

    report: Dict[str, Any] = {
        "algorithm": "minhash+lsh+exact-jaccard-verify",
        "input": n,
        "kept": len(kept),
        "removed": len(removed),
        "dedupe_rate": round(dedupe_rate, 4),
        "duplicate_groups": duplicate_groups,
        "cluster_size_histogram": dict(sorted(size_hist.items(), key=lambda kv: int(kv[0]))),
        "clusters": cluster_members,
        "removed_examples": removed[:20],
        "params": {
            "threshold": threshold,
            "shingle_size": shingle_size,
            "num_hashes": num_hashes,
            "band_rows": band_rows,
            "bands": max(1, num_hashes // band_rows),
            "seed": seed,
            "keep": keep,
            "exact_max": exact_max,
            "impl": impl,
        },
        "candidates": {
            "lsh_pairs": len(candidates),
            "pairs_checked": len(pairs_to_check),
            "total_possible_pairs": total_pairs,
            "exact_mode": exact_all,
            "jaccard_impl": impl_used,
        },
        "empty_text_records": empty_text,
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    return kept, report


def format_report(report: Dict[str, Any]) -> str:
    params = report["params"]
    cand = report["candidates"]
    lines = [
        "dedupe: %d -> %d (removed %d, rate %.2f%%)"
        % (report["input"], report["kept"], report["removed"], report["dedupe_rate"] * 100),
        "  params: k=%d hashes=%d band_rows=%d bands=%d threshold=%.2f keep=%s"
        % (
            params["shingle_size"],
            params["num_hashes"],
            params["band_rows"],
            params["bands"],
            params["threshold"],
            params["keep"],
        ),
        "  candidates: lsh_pairs=%d checked=%d exact_mode=%s impl=%s"
        % (cand["lsh_pairs"], cand["pairs_checked"], cand["exact_mode"], cand["jaccard_impl"]),
        "  clusters: groups=%d histogram=%s"
        % (
            report["duplicate_groups"],
            json.dumps(report["cluster_size_histogram"], ensure_ascii=False, sort_keys=True),
        ),
    ]
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m distill.dedupe", description="minhash+LSH 近似去重（含精确复核）"
    )
    parser.add_argument("--in", dest="inp", required=True, help="输入 traces JSONL")
    parser.add_argument("--out", required=True, help="去重后 JSONL")
    parser.add_argument("--report", default="dedupe_report.json")
    parser.add_argument("--threshold", type=float, default=0.8)
    parser.add_argument("--shingles", type=int, default=3, help="shingle 的 token 长度 k")
    parser.add_argument("--hashes", type=int, default=64, help="minhash 置换数")
    parser.add_argument("--band-rows", type=int, default=4, help="每个 band 的行数")
    parser.add_argument("--seed", type=int, default=13)
    parser.add_argument("--exact-max", type=int, default=1500, help="n ≤ 该值时全量精确比较")
    parser.add_argument("--impl", choices=["auto", "py", "numpy"], default="auto")
    parser.add_argument("--keep", choices=["first", "longest"], default="first")
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--fail-on-empty", action="store_true", help="输入为空时返回非零退出码")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    errors: Dict[str, Any] = {}
    records = schema.load_jsonl(args.inp, errors=errors)
    if not records:
        sys.stderr.write("输入为空或全部不可解析: %s\n" % args.inp)
        return 2 if args.fail_on_empty else 0
    kept, report = dedupe_records(
        records,
        threshold=args.threshold,
        shingle_size=args.shingles,
        num_hashes=args.hashes,
        band_rows=args.band_rows,
        seed=args.seed,
        exact_max=args.exact_max,
        impl=args.impl,
        keep=args.keep,
    )
    written = write_jsonl(args.out, kept)
    report["out"] = os.path.abspath(args.out)
    report["written"] = written
    report["input_bad_lines"] = errors.get("bad_lines", 0)
    write_json(args.report, report)
    if args.stats:
        print(format_report(report))
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
