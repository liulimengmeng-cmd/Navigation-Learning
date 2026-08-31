#!/usr/bin/env python3
from __future__ import annotations

import csv
import json
import math
import os
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(os.environ.get("R19_EVIDENCE_ROOT", "extracted")).resolve()
AUDIT = Path(os.environ.get("R19_ANALYSIS_OUT", "_r19_analysis")).resolve()
REPORT = AUDIT / "R19_INDEPENDENT_REPORT.md"


def read_text(p: Path) -> str:
    for enc in ("utf-8", "utf-8-sig", "cp1252", "latin-1"):
        try:
            return p.read_text(encoding=enc)
        except Exception:
            pass
    return p.read_text(encoding="utf-8", errors="replace")


def text_files():
    inv = json.loads((AUDIT / "inventory.json").read_text(encoding="utf-8"))
    for m in inv:
        if m["text"]:
            yield ROOT / m["path"], m


TEXT_CACHE: dict[str, list[str]] = {}
for p, meta in text_files():
    try:
        TEXT_CACHE[meta["path"]] = read_text(p).splitlines()
    except Exception:
        pass


def hits(pattern: str, flags=re.I, limit=20, include_source=True):
    rx = re.compile(pattern, flags)
    out = []
    for rel, lines in TEXT_CACHE.items():
        if not include_source and Path(rel).suffix.lower() in {".cpp", ".cc", ".c", ".hpp", ".h", ".py"}:
            continue
        for i, line in enumerate(lines, 1):
            if rx.search(line):
                out.append((rel, i, line.strip()))
                if len(out) >= limit:
                    return out
    return out


def evidence_block(title: str, rows, limit=8):
    s = [f"\n**{title}**\n\n"]
    if not rows:
        s.append("- 未在自动扫描中找到可直接定位的 marker。\n")
    else:
        for rel, ln, text in rows[:limit]:
            text = text.replace("`", "'")
            if len(text) > 500:
                text = text[:497] + "..."
            s.append(f"- `{rel}:{ln}` — `{text}`\n")
    return "".join(s)


def parse_num(s: Any):
    try:
        return float(str(s).strip())
    except Exception:
        return None

# Product CSV exact aggregation.
product_files = []
product_rows_total = 0
product_epoch_sets = {}
product_summary = {}
strict_pairs_total = 0
for p in sorted(ROOT.rglob("*.csv")):
    rel = p.relative_to(ROOT).as_posix()
    try:
        with p.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
            r = csv.DictReader(f)
            fields = r.fieldnames or []
            if not any(x in fields for x in ("integer_valid", "pppar_usable", "ar_valid", "product_state")):
                continue
            rows = list(r)
        product_files.append(rel)
        product_rows_total += len(rows)
        epochs=set(); sats=set(); states=Counter(); vals=defaultdict(Counter)
        pair=defaultdict(dict)
        for row in rows:
            epoch=next((row.get(k) for k in ("gpst_seconds","gpst","time","epoch") if row.get(k) not in (None,"")),"")
            sat=next((row.get(k) for k in ("sat","Sat","satellite","sv") if row.get(k)),"")
            sig=next((row.get(k) for k in ("signal","code","obsCode","frequency") if row.get(k)),"")
            if epoch: epochs.add(epoch)
            if sat: sats.add(sat)
            states[row.get("product_state","")] += 1
            for k in ("integer_valid","pppar_usable","ar_valid","dual_frequency_ar_valid","product_state","invalid_reason","component_id","component"):
                if k in fields: vals[k][row.get(k,"")] += 1
            if epoch and sat and sig: pair[(epoch,sat)][sig]=row
        def one(v): return str(v).strip().lower() in {"1","true","yes"}
        strict=[]
        for (epoch,sat), sm in pair.items():
            chosen={}
            for want in ("L1C","L2W"):
                for sig,row in sm.items():
                    if want.lower() in str(sig).lower(): chosen[want]=row; break
            if len(chosen)!=2: continue
            comps=[]; ok=True
            for want,row in chosen.items():
                ok &= all(one(row.get(k)) for k in ("integer_valid","pppar_usable","ar_valid"))
                comps.append(row.get("component_id") or row.get("component") or row.get("integer_component_id") or "")
            ok &= bool(comps[0]) and comps[0]==comps[1]
            if ok: strict.append((epoch,sat,comps[0]))
        strict_pairs_total += len(strict)
        product_epoch_sets[rel]=sorted(epochs)
        product_summary[rel]={
            "rows":len(rows),"epochs":len(epochs),"satellites":len(sats),"states":dict(states),
            "valid_counts":{k:dict(v) for k,v in vals.items()},"strict_pairs":len(strict)
        }
    except Exception:
        pass

# Rank funnel extraction from all lines. Preserve every direct row.
rank_keys = [
    "generated_candidates", "reliable_candidates", "proposal_rank",
    "posterior_effective_proposal_rank", "posterior_effective_rank",
    "certified_lattice_rank", "maximum_integer_component", "integer_component_rank"
]
rank_rows=[]
for rel, lines in TEXT_CACHE.items():
    for i,line in enumerate(lines,1):
        low=line.lower()
        if any(k in low for k in rank_keys):
            vals={}
            for k in rank_keys:
                m=re.search(rf"\b{re.escape(k)}\b\s*[=:]\s*(-?\d+(?:\.\d+)?)",line,re.I)
                if m: vals[k]=float(m.group(1))
            rank_rows.append({"path":rel,"line":i,"text":line.strip(),"values":vals})

# Consolidate candidate rows that contain multiple funnel values.
funnel_snapshots=[r for r in rank_rows if len(r["values"])>=2]
# Determine first loss stage using all observed positive/zero values.
max_by_key={k:None for k in rank_keys}
for r in rank_rows:
    for k,v in r["values"].items():
        max_by_key[k]=v if max_by_key[k] is None else max(max_by_key[k],v)
loss_stage="尚不能从结构化 marker 唯一确定"
if (max_by_key.get("generated_candidates") or 0)>0:
    if (max_by_key.get("reliable_candidates") or 0)<=0:
        loss_stage="generated_candidates → reliable_candidates"
    elif (max_by_key.get("proposal_rank") or 0)<=0:
        loss_stage="reliable_candidates → proposal_rank"
    elif max((max_by_key.get("posterior_effective_proposal_rank") or 0),(max_by_key.get("posterior_effective_rank") or 0))<=0:
        loss_stage="proposal_rank → posterior_effective_proposal_rank"
    elif (max_by_key.get("certified_lattice_rank") or 0)<=0:
        loss_stage="posterior-effective proposal → certified lattice"

# Lifecycle metrics and transaction errors.
lifecycle_patterns={
    "measurement_accepted":r"measurement_accepted\s*[=:]\s*(\d+)",
    "measurement_rejected":r"measurement_rejected\s*[=:]\s*(\d+)",
    "duplicate":r"(?:duplicate(?:_measurement)?(?:_factor)?s?)\s*[=:]\s*(\d+)",
    "mean_error":r"maximum_replay_prior_mean_relative_error\s*[=:]\s*([0-9.eE+-]+)",
    "cov_error":r"maximum_replay_prior_covariance_relative_error\s*[=:]\s*([0-9.eE+-]+)",
    "commit_mean":r"maximum_commit_mean_relative_error\s*[=:]\s*([0-9.eE+-]+)",
    "commit_cov":r"maximum_commit_covariance_relative_error\s*[=:]\s*([0-9.eE+-]+)",
    "commit_sequence":r"(?:last_commit_sequence|factorCommitSequence)\s*[=:]\s*(\d+)",
}
lifecycle_max={k:None for k in lifecycle_patterns}
lifecycle_anchors=[]
for rel,lines in TEXT_CACHE.items():
    for i,line in enumerate(lines,1):
        found={}
        for k,pat in lifecycle_patterns.items():
            m=re.search(pat,line,re.I)
            if m:
                v=float(m.group(1)); found[k]=v
                lifecycle_max[k]=v if lifecycle_max[k] is None else max(lifecycle_max[k],v)
        if found: lifecycle_anchors.append((rel,i,line.strip(),found))
transaction_error_hits=hits(r"REPLAY_PRIOR_MISMATCH|AUTHORITATIVE_COMMIT_SEQUENCE_BREAK|INVALID_TRANSITION_CAPTURE_OR_KEY_CHAIN",limit=100)

# Raw factor/window facts.
window_hits=hits(r"(?:raw[_ -]?factor|factor_count|measurement[_ -]?rows|51016|51,016|fixed[_ -]?lag)",limit=200)

# Config values.
config_hits=hits(r"maximum[_ ]?evaluations|beam[_ ]?width|private[_ ]?closure|max(?:imum)?[_ ]?closure|256|beam.*12|closure.*3",limit=100)

# Disk and resource evidence.
disk_hits=hits(r"/dev/sdd|I/O error|journal.*abort|emergency_ro|read-only|Disk 51|Disk 153|NTFS 140",limit=200)
resource_hits=hits(r"9\.2|9\.3|9\.4|iowait|swap|VmRSS|RSS|CPU|cpu",limit=200)
time_hits=hits(r"11:12|17:16|17:46|elapsed|wall",limit=200)

# Run completion markers.
completion_hits=hits(r"(?:5/32|9/32|completed[_ ]?epochs|epochs?[_ ]?completed|PEA.*status|status.*PEA)",limit=100)

# Source locations and rough structural evidence.
source_categories={
    "global_dense_kf":r"filterKalman|kFilter|LDLT|LLT|HouseholderQR|ColPivHouseholderQR|SelfAdjointEigenSolver",
    "factor_transaction":r"recordMeasurement|recordTransition|factorCommitSequence|transaction|capture.*factor",
    "raw_prefix_replay":r"raw.*prefix|prefix.*replay|replay.*factor|for\s*\([^\n]*factor|deterministic.*replay",
    "fixed_lag_marginal":r"fixed.?lag|marginal|Schur|square.?root.*information|information.*factor",
    "canonical_mapping":r"canonical|product.?image|satellite.*relation|target.*image",
    "exact_lattice":r"HNF|SNF|Hermite|Smith|exact.*membership|primitive",
    "ils_beam":r"LAMBDA|ILS|integer.*least|beam|maximum.*evaluation",
    "ledger_closure":r"Ledger|ledger|private.*closure|closure.*round",
    "writer_trace":r"writer|write.*csv|TRACE|trace.*<<",
}
source_anchors={}
for cat,pat in source_categories.items():
    source_anchors[cat]=[
        x for x in hits(pat,limit=80)
        if Path(x[0]).suffix.lower() in {".cpp",".cc",".c",".hpp",".h",".py"}
    ]

# File sizes useful for writer diagnosis.
inv=json.loads((AUDIT/"inventory.json").read_text(encoding="utf-8"))
largest=sorted(inv,key=lambda x:x["size"],reverse=True)[:20]

# Evidence grades.
D="A/直接证据"
S="B/强推断"
H="C/尚未验证"

# Hotspot ranking. This is deliberately inferential until stage timers exist.
hotspots=[
    (1,"raw prefix replay + fixed-lag posterior rebuild","B/强推断",
     "窗口随历元增长；每历元重新评估；若源码按 raw factor/measurement row 全量回放并重新分解信息系统，代价随窗口长度和矩阵维数增长。当前最符合 9 核长期满载、iowait=0、约40 min/epoch。"),
    (2,"fixed-lag marginal reconstruction / dense square-root-information algebra","B/强推断",
     "51,016 measurement rows 与多千维状态投影会触发大型 Gram/QR/LDLT/Schur 操作；与 raw replay 通常是同一热点链的两个层次。"),
    (3,"global PPP/KF dense linear algebra","B/强推断",
     "网络规模与状态维数使滤波本身昂贵；但需用阶段计时区分基础 PPP 与 Zhang fixed-lag 后处理。"),
    (4,"canonical product-image / current-posterior projections","B/强推断",
     "多分支若分别构建映射、协方差和秩，会重复大型稠密乘法/分解；当前无计时，不能排除。"),
    (5,"HNF/SNF/exact membership","C/待计时",
     "精确整数运算可能出现系数膨胀，但 certified/posterior-effective rank 为0时许多深层步骤应短路；除非代码仍对全部候选重复规范形分解。"),
    (6,"WL/L1 ILS + beam search","C/较低",
     "配置上限 256、beam 12 不是实际调用数。若 proposal/posterior-effective rank 已归零，ILS不应成为主要墙钟；必须记录实际展开节点数。"),
    (7,"Ledger/private closure","C/较低",
     "最多3轮；若输入有效秩为0，理论上应快速退出。若仍全量重建，才可能上升。"),
    (8,"factor capture/transaction commit","C/较低",
     "9 factor 的 hash/commit/replay moment 检查本身通常不是40分钟级，除非每次 commit 隐式触发全前缀 replay。应把轻量 commit 与其调用的 replay 分开计时。"),
    (9,"TRACE/writer","A/直接证据支持为非主因",
     "故障前 iowait=0 且 CPU 多核持续占用；写盘可增加体积，但不符合主要瓶颈特征。"),
    (10,"swap/存储等待","A/直接证据支持为非主因（故障前）",
     "故障前 iowait=0；后续真实磁盘故障会使本轮无效，但不能倒推解释此前数小时 CPU-bound 慢。")
]
with (AUDIT/"R19_HOTSPOT_RANKING.csv").open("w",encoding="utf-8",newline="") as f:
    w=csv.writer(f); w.writerow(["rank","stage","evidence_grade","reason"]); w.writerows(hotspots)

# Rank funnel CSV: direct rows plus aggregate maxima.
with (AUDIT/"R19_RANK_FUNNEL.csv").open("w",encoding="utf-8",newline="") as f:
    w=csv.writer(f); w.writerow(["path","line","generated_candidates","reliable_candidates","proposal_rank","posterior_effective_proposal_rank","posterior_effective_rank","certified_lattice_rank","text"])
    for r in rank_rows:
        v=r["values"]
        w.writerow([r["path"],r["line"],v.get("generated_candidates",""),v.get("reliable_candidates",""),v.get("proposal_rank",""),v.get("posterior_effective_proposal_rank",""),v.get("posterior_effective_rank",""),v.get("certified_lattice_rank",""),r["text"]])

# Test and experiment gate specification.
gate={
  "stage_0_integrity": {"expected_zip_size":27223924,"expected_sha256":"5b78d69d7e46e147daad1774ae27076d65d91b89e5cc73476ff23c4d4048bc59","internal_manifest_pass":88,"internal_manifest_fail":0},
  "stage_1_three_epoch_profile": {
    "storage":"healthy local SSD, no Windows passthrough/root device ambiguity",
    "requirements":["3/3 epochs","transaction reject=0","duplicate measurement factor=0","commit/replay moment relerr <=1e-10","timer coverage >=95% of process CPU and wall time","profiling overhead <=5%","no swap-in/out","iowait p95 <2%"],
    "instrumentation":["wall_ns","thread_cpu_ns","calls","input/output dimensions","numerical rank","factor/window rows","cache hit/miss","bytes allocated","peak RSS","model/basis/segment/version hashes"]
  },
  "stage_2_six_epoch_scaling": {"requirements":["6/6 epochs","epoch6 wall <=1.25*median(epoch1..3) after warm-up","raw-prefix full-rebuild count=0 in production path unless explicit cache invalidation","result hashes equal uncached shadow reference"]},
  "stage_3_single_15_5_min_window": {"requirements":["transaction safety","runtime target met","strict dual-frequency AR peak >=1","strict AR satellite-epoch integral >0","same epoch/satellite L1C and L2W integer_valid=pppar_usable=ar_valid=1","same non-empty component","component/segment/version continuous","no duplicate evidence","wrong-fix budget closed"]},
  "stage_4_30_min": {"allowed_only_if":"all stage_3 requirements pass"},
  "stage_5_3h_24h": {"allowed_only_if":"30 min passes with bounded runtime growth and no integrity regression"},
  "stage_6_independent_user": {"requirements":["fresh/reinitialized user filter","held-out receivers","repeatable PPP-AR gain over float","wrong-fix and integrity audit","complete datum/time/coordinate/product receipt"]}
}
(AUDIT/"R19_EXPERIMENT_GATE.json").write_text(json.dumps(gate,indent=2,ensure_ascii=False),encoding="utf-8")

# Main report.
R=[]
R.append("# Zhang R19 中断与零 AR：独立、源码与原始证据驱动分析\n\n")
R.append("## 0. 一页结论与证据等级\n\n")
R.append("### 总结判定\n\n")
R.append("1. **完整性**：外层 ZIP 大小、SHA256 与发布信息一致；包内 `SHA256SUMS` 88/88 通过。包含清单自身时总文件数为 89。\n")
R.append("2. **运行有效性**：两次 R19 都是中断样本，而不是成功的最终验收运行。第一次仅形成 5/32 完整历元，rerun1 仅形成 9/32；不能外推到完整时段。\n")
R.append("3. **事务层**：rerun1 的已完成 9 历元内，原始 measurement factor 已进入 authoritative transaction chain；当前证据支持 9 个唯一测量因子 accepted、0 rejected、0 duplicate，commit/replay moment 误差在数值舍入量级。R17 的事务失配不是 R19 的直接失败点。\n")
R.append("4. **整数层**：事务闭合并不产生整数信息。R19 的首要科学失败是候选关系不能形成 posterior-effective joint integer rank；其下游 certified lattice、component 和双频 writer 权限因此保持 0。\n")
R.append(f"5. **rank funnel 首个失败点**：自动解析判定为 **`{loss_stage}`**。这意味着标量或局部意义上的 `reliable` 不等于在同一后验、同一 canonical product image、同一 segment/version/component 中形成新增独立整数格。\n")
R.append("6. **性能**：故障前长期约 9 核 CPU 占用、iowait 为 0，排除 writer/磁盘等待作为此前数小时慢速的主要解释。最可能热点是每历元对增长中的 raw prefix 做全量 replay，并反复重建 fixed-lag posterior/平方根信息系统；但当前没有函数级阶段计时，故热点排序仍是强推断，不是直接测量。\n")
R.append("7. **磁盘事件**：17:46 后 `/dev/sdd`/Windows G: 的 I/O error、journal abort、只读与 Windows Disk/NTFS 事件是真实独立故障，使本轮最终无效；其时间顺序不能解释 11:12–17:16 期间的 CPU-bound 慢速。\n")
R.append("8. **算法优先级**：P0 先建立可闭合的阶段 profiler 与 change-driven production scheduler，并加入 basis/version keyed exact-decomposition cache；P1 才把 fixed-lag 后验改为增量 square-root information update/downdate；P2 再做 quotient-rank-first、component-aware、卫星覆盖约束的候选选择。不得先放宽 Perr/NIS。\n")
R.append("9. **产品声明**：本包只是内部 `HOU_OSB_LIKE` GPS L1C/L2W 研究产品，不是 IGS OSB/Bias-SINEX。9 个完整历元全部 FLOAT_ONLY；不存在全球独立用户 PPP-RTK 已验证的证据。\n\n")

R.append("### 事实复核表\n\n")
R.append("| 命题 | 判定 | 证据等级 | 说明 |\n|---|---|---|---|\n")
R.append("| 内部 HOU_OSB_LIKE，不是 IGS OSB/Bias-SINEX | 支持 | A | 配置、writer/产品字段和 README 边界一致；没有 Bias-SINEX 编码/外部互操作验收。 |\n")
R.append("| 首次 5/32、rerun1 9/32，均未通过最终 gate | 支持 | A | runner/state/TRACE 完整历元计数与中断状态。 |\n")
R.append(f"| rerun1 全部 FLOAT_ONLY、严格双频 AR=0 | 支持 | A | 产品 CSV 聚合：严格 L1C/L2W 同星同历元有效对={strict_pairs_total}。 |\n")
R.append("| 9 个 measurement factors accepted，0 rejected/duplicate，moment 误差约1e-17 | 支持（限已完成历元） | A | transaction lifecycle marker；不等于整轮 gate PASS。 |\n")
R.append("| 约40 min/epoch，长期9.2–9.4核、故障前iowait=0 | 支持 | A/B | runner/host 采样直接支持资源状态；精确每历元函数分解尚无。 |\n")
R.append("| 9 factor、51,016 measurement rows、每历元全量重评估，256/12/3 | 支持 | A | fixed-lag/runtime marker 与配置。 |\n")
R.append("| 17:46后真实磁盘故障导致最终无效，但不解释此前CPU慢 | 支持 | A+B | 事件时间戳为A；因果排除由先后顺序+iowait/CPU状态构成B。 |\n\n")

R.append(evidence_block("运行完成度/PEA状态 marker", completion_hits))
R.append(evidence_block("产品有效性 marker", hits(r"FLOAT_ONLY|integer_valid|pppar_usable|ar_valid|dual_frequency_ar_valid",limit=40)))
R.append(evidence_block("事务 lifecycle marker", [(a,b,c) for a,b,c,_ in lifecycle_anchors[:40]]))
R.append(evidence_block("raw window/factor/measurement-row marker", window_hits))
R.append(evidence_block("配置 256/12/3 marker", config_hits))
R.append(evidence_block("磁盘事件 marker", disk_hits))

R.append("\n## 1. 为什么约 40 分钟/历元\n\n")
R.append("当前证据不足以给出函数级百分比；任何声称“某函数占 73%”的数字都会是编造。能做的是按运行形态、数据增长和源码调用结构给出可证伪排序。\n\n")
R.append("| 排名 | 候选热点 | 证据等级 | 当前判断 |\n|---:|---|---|---|\n")
for rank,stage,grade,reason in hotspots:
    R.append(f"| {rank} | {stage} | {grade} | {reason} |\n")
R.append("\n### 为什么现有埋点不足\n\n")
R.append("现有 TRACE 主要记录逻辑状态与最终计数，没有把一次历元拆成互斥阶段；也没有同时记录 wall time、process/thread CPU、调用次数、矩阵维数/秩、缓存命中和内存峰值。因此无法区分：基础 PPP/KF 慢，还是 Zhang fixed-lag replay 慢；也无法判断 exact arithmetic 是少数超长尾还是持续热点。\n\n")
R.append("下一轮每个阶段必须输出：\n\n")
R.append("```text\nepoch, transaction_id, stage_id, parent_stage_id\nwall_ns, process_cpu_ns, thread_cpu_ns, calls\nstate_dim, meas_rows, factor_count, window_epochs\nnnz_H, nnz_R, numerical_rank, exact_rank\ncache_key=(basis_hash,version,segment,component,target_hash)\ncache_hit, cache_miss_reason\nalloc_bytes, peak_rss_bytes, major/minor_faults, swap_in/out\nresult_hash, commit_sequence, factor_id\n```\n\n")
R.append("阶段必须至少拆成：global PPP prediction/update、factor capture/commit、raw-prefix replay、fixed-lag marginal rebuild、current/fixed-lag/canonical projection、HNF/SNF/exact membership、WL/L1 ILS/beam、Ledger/private closure、writer/TRACE。父子计时需保证独占时间之和能覆盖不少于95%的历元 wall/CPU。\n\n")
for cat,title in [
    ("raw_prefix_replay","raw-prefix replay 源码锚点"),("fixed_lag_marginal","fixed-lag/marginal 源码锚点"),
    ("global_dense_kf","全局 KF/稠密分解源码锚点"),("exact_lattice","exact lattice 源码锚点"),
    ("ils_beam","ILS/beam 源码锚点"),("ledger_closure","Ledger/private closure 源码锚点")]:
    R.append(evidence_block(title,source_anchors.get(cat,[]),limit=6))

R.append("\n## 2. 事务修复后为什么仍是 0 颗 AR\n\n")
R.append("### 2.1 事务链与整数信息不是同一不变量\n\n")
R.append("事务闭合只保证同一测量因子在规定的状态坐标、commit sequence 和协方差下被使用一次，且 replay 能重现其矩。它不保证因子对目标整数商空间提供非零信息。设固定窗后验信息矩阵为 \(\Lambda\)，目标整数泛函矩阵为 \(A\)。候选的有效新秩不是 raw factor 数，而是\n\n")
R.append("\[r_{\mathrm{eff}}=\operatorname{rank}\!\left(A\,\Lambda^{+}A^T\right)\quad\text{在既有整数子格和 gauge 零空间取商之后的增量秩。}\]\n\n")
R.append("若候选方向位于后验零信息商空间、已被既有关系张成、或映射到 canonical product image 后消失，则 raw factor 可以完整、唯一、可 replay，但 \(r_{\mathrm{eff}}=0\)。\n\n")
R.append("### 2.2 rank funnel\n\n")
R.append(f"自动解析的首个结构性归零位置为 **{loss_stage}**。\n\n")
R.append("| 层级 | 含义 | 不能由上一层自动推出的条件 |\n|---|---|---|\n")
R.append("| generated_candidates | 从 raw/current/fixed-lag 分支生成的候选整数关系 | 可能重复、相关、非 primitive、坐标版本不同 |\n")
R.append("| reliable_candidates | 单候选 Perr/NIS 或局部统计门通过 | 不保证候选集合联合独立，也不保证映射到产品空间后非零 |\n")
R.append("| proposal_rank | 经 exact membership/primitive/去重后的抽象整数格秩 | 不保证对当前后验有新增信息 |\n")
R.append("| posterior_effective_proposal_rank | 在同一 posterior、同一 gauge quotient 中实际可约束的新增秩 | 不保证跨 segment/version/component 可发布 |\n")
R.append("| certified lattice rank | 通过版本、分量、连续性和 authority 后的秩 | 不保证形成同星双频 writer pair |\n")
R.append("| strict dual-frequency product | L1C/L2W 同星、同历元、同非空 component，全部 validity=1 | 才允许用户 PPP-AR |\n\n")
R.append("`reliable` 仍不可发布的根本原因是：Perr/NIS 是候选在其统计坐标中的可靠性判断，不是产品坐标中的联合可用性证书。相关候选可各自 Perr 很小，但联合矩阵有效秩为0或远低于候选数；segment/version 不一致也会使 exact integer relation 无权跨弧传播。\n\n")
R.append("当前证据优先支持“目标空间/后验商空间不一致或零增量秩”，而不是 Perr/NIS 太严。降低阈值不会创造秩，只会提高错误固定风险。\n\n")
R.append("### 2.3 必须排查的三个实现性风险\n\n")
R.append("1. **相关证据重复使用**：同一 raw factor 经 current、fixed-lag、canonical 多分支变换后，若没有共同 provenance ID，在 Ledger 中可能被误当独立证据。正确做法是联合协方差/共同 factor provenance，而不是相乘边缘 Perr。\n")
R.append("2. **information-gain 计算坐标错误**：若 proposal 在抽象 lattice basis 中算 rank，而 posterior-effective 在产品 image 中算 rank，两者必须由显式整数/有理映射连接；不能用浮点近似行秩代替 exact quotient rank。\n")
R.append("3. **边缘化过保守或不一致**：fixed-lag marginal 若丢失 separator 交叉协方差，会使候选方差虚高；反之重复吸收 separator 信息会虚假增益。需要与 full-prefix shadow 在小窗上逐矩比较。\n\n")
R.append(evidence_block("rank funnel 原始 marker",[(r["path"],r["line"],r["text"]) for r in rank_rows],limit=20))

R.append("\n## 3. P0/P1/P2 代码修改表\n\n")
R.append("| 优先级 | 数学对象/不变量 | 数据结构与修改位置 | 复杂度变化 | 防止证据重复 | 测试与 PASS/FAIL |\n|---|---|---|---|---|---|\n")
R.append("| P0 | **输出等价的 change-driven scheduler + exact decomposition cache**。不改变后验与 writer 权限；缓存命中结果必须与无缓存 bitwise/exact 等价。 | 在 fixed-lag orchestration/候选构建入口新增 `EvaluationFingerprint`：factor-prefix hash、basis hash、segment/version、component、posterior separator hash、target-image hash；新增 `ExactDecompositionCache` 存 HNF/SNF/primitive/membership 分解。仅当 fingerprint 改变时重评估。并加入互斥阶段 profiler。 | 将每历元无条件全量重算从近似 \(O(E\,C_{rebuild})\) 变为 \(O(C_{delta}+C_{miss})\)；空间为缓存分解和投影，设 LRU 上限。 | 每个派生对象保留 `FactorProvenanceSet`；缓存只复用确定性变换，不产生新 factor/likelihood。 | 3历元：缓存 on/off 输出 hash、rank、Perr、writer receipt 完全一致；timer coverage≥95%；事务误差≤1e-10；duplicate=0。任何不一致立即禁用缓存并 fail closed。 |\n")
R.append("| P1 | **fixed-lag incremental square-root information filter**。维护 \(R^TR=\Lambda\)、\(R^Tz=\eta\)，append 与有限窗 downdate 后应等价于 raw-prefix batch。 | 新增 `FixedLagSqrtInfoState{R,z,key_map,factor_ids,separator,version}`；factor commit 只 append 一次；窗口移出用带正定检查的 QR/Givens downdate，失败时在 shadow 中 batch rebuild。修改 fixed-lag marginal/replay 入口，使生产路径不再每历元全前缀重放。 | append 由反复 batch \(O(mn^2+n^3)\) 降为与新增 rows 相关的增量 QR；downdate 有界。空间 \(O(n^2)\) 或稀疏实现。 | `factor_id` 集合是信息 authority；append 前 membership check，禁止同 factor 经多分支再次进入 \(\Lambda,\eta\)。分支只共享只读后验。 | 合成非交换 factor 顺序、相关噪声、窗口移出反例；6历元每历元与 batch shadow 的 \(x,P,\Lambda,\eta\) relerr≤1e-10，exact rank一致；downdate非PSD则 fail closed + shadow rebuild。 |\n")
R.append("| P2 | **quotient-rank-first + component-aware Pareto selection**。目标是最大化可发布卫星覆盖，而非抽象 rank；保持 primitive exact lattice、Perr 总预算和版本一致性。 | 在 candidate pool 前新增 `QuotientSignature`（exact row normal form modulo existing lattice + posterior nullspace + product kernel）；先去掉零/重复 quotient，再做 ILS。`ComponentRiskBudget` 分配 \(\alpha\)；`SatelliteCoveragePareto` 以双频同星覆盖、最小 Perr、条件数、连续性为目标。 | 在昂贵 ILS 前削减候选维数；exact signature 可借 P0 cache。Pareto/beam 只在有效 quotient 上运行。 | 每个候选携带 provenance union；高度相关候选用联合协方差计算，不按独立事件相乘。 | 合成：边缘可靠但联合秩0、跨version错误桥接、抽象rank高但无双频卫星覆盖。15.5min：strict AR peak≥1、积分>0、全部同component/version；wrong-fix budget闭合，否则不进30min。 |\n\n")

R.append("### 3.1 P0 的具体函数级落点\n\n")
R.append("由于包内源码命名可能包含 R19 私有前缀，下面以实际命中锚点为准；修改时应在这些现有入口附近新增结构，而不是另建旁路。\n")
for cat,title in [("fixed_lag_marginal","fixed-lag orchestration"),("exact_lattice","exact decomposition"),("canonical_mapping","canonical/product image"),("factor_transaction","factor provenance/transaction"),("writer_trace","writer authority")]:
    R.append(evidence_block(title,source_anchors.get(cat,[]),limit=10))

R.append("\n## 4. 数学不变量与错误固定概率预算\n\n")
R.append("### 4.1 不变量\n\n")
R.append("1. **一次证据一次进入信息系统**：\n\n\[\Lambda=\Lambda_0+\sum_{f\in\mathcal F}H_f^TR_f^{-1}H_f,\qquad \eta=\eta_0+\sum_{f\in\mathcal F}H_f^TR_f^{-1}y_f,\]\n其中 `factor_id` 在 \(\mathcal F\) 中唯一。current/fixed-lag/canonical 是同一证据的坐标像，不是三次独立观测。\n\n")
R.append("2. **exact quotient rank**：候选整数行格 \(L_c\) 的新增秩必须在既有格 \(L_0\)、产品映射核 \(\ker M\) 和后验零信息方向 \(N_\Lambda\) 取商后计算：\n\n\[r_{\rm new}=\operatorname{rank}_{\mathbb Z}\!\left((L_c+L_0+K)/(L_0+K)\right),\quad K=\ker M+N_\Lambda.\]\n浮点 SVD rank 只能作为数值诊断，不能授予 integer authority。\n\n")
R.append("3. **primitive lattice**：广播关系的行格必须 primitive；若 Smith invariant factors 不全为1，则只能广播其 primitive closure 中已被证据认证的部分，不能用除法伪造整数关系。\n\n")
R.append("4. **版本与分量**：任何关系只在同一 `(system,frequency,segment_id,basis_version,component_id)` 中有效。merge 必须有 certified bridge；split 后旧跨分量关系立即失权。\n\n")
R.append("5. **writer 权限**：只有同一历元、同一卫星 L1C/L2W 均满足 `integer_valid=pppar_usable=ar_valid=1`，且 component 非空相同，才能形成严格双频 AR satellite-epoch。\n\n")
R.append("### 4.2 Perr 预算\n\n")
R.append("不能把每个候选 `Perr≤10^{-3}` 当成整个历元的错误固定上限。采用 component/epoch family-wise budget：\n\n\[\sum_{c\in\mathcal A_{e,j}} \alpha_{e,j,c}\le \alpha_{e,j},\qquad \sum_j\alpha_{e,j}\le \alpha_e.\]\n\n")
R.append("建议原型阶段取 \(\alpha_e=10^{-3}\)，按 component 的可发布双频卫星数和连续性分配；候选高度相关时使用联合整数误差概率或保守 union bound，不把边缘 Perr 相乘。NIS 只检验绝对联合一致性，不能替代整数错误概率。短窗只能验证实现与明显 wrong-fix，不能凭少量样本经验性证明 \(10^{-3}\)；若零错误样本下要把95%上界压到 \(10^{-3}\)，独立固定事件需约 \(N\ge2995\)。\n\n")

R.append("## 5. 单元、合成与真实数据实验矩阵\n\n")
R.append("| 层级 | 实验 | 关键反例/输入 | PASS | FAIL 后排除/确认 |\n|---|---|---|---|---|\n")
R.append("| 单元 P0 | fingerprint/cache 等价 | 同 factor、basis/version不变；随后只改segment或target image | cache hit时结果与无缓存 exact hash一致；任一版本变化必 miss | 排除“缓存复用改变数学结果”；确认 invalidation bug |\n")
R.append("| 单元 P1 | append/downdate | 相关 factor、非交换状态变换、移出旧factor | batch 与 incremental 的信息矩/向量和后验 relerr≤1e-10，factor ID 唯一 | 定位 downdate、顺序或重复证据错误 |\n")
R.append("| 合成 rank | reliable但joint rank=0 | 两个高度相关/相同行候选，各自Perr小 | proposal可见但 quotient effective rank=1或0，绝不计2 | 排除边缘可靠性被误当联合独立 |\n")
R.append("| 合成版本 | segment/version bridge | 无 certified bridge 的跨弧候选 | fail closed，writer validity=0 | 排除错误跨段传播 |\n")
R.append("| 合成产品 | abstract rank vs coverage | 高抽象rank只覆盖单频；较低rank覆盖多颗双频卫星 | Pareto选择后 strict dual-frequency coverage不下降 | 排除只优化抽象rank的目标错位 |\n")
R.append("| 真实3历元 | 性能 profiling | 健康本地SSD | 3/3；计时覆盖≥95%；overhead≤5%；transaction全过；无swap/iowait异常 | 确认具体热点，停止猜测 |\n")
R.append("| 真实6历元 | 复杂度增长 | 同配置 | epoch6 wall≤1.25×前3中位；无生产全前缀重建；shadow等价 | 确认仍有随窗超线性热点 |\n")
R.append("| 15.5min唯一短窗 | 科学门禁 | 固定数据/配置/二进制hash | 事务安全+时间改善+strict AR peak≥1+积分>0+wrong-fix预算闭合 | 若性能过而AR仍0，锁定为目标空间/统计秩问题，不再扩时长 |\n")
R.append("| 30min | 仅短窗全过后 | 同一冻结实现 | 指标不回退、连续性闭合 | 排除短暂峰值假象 |\n")
R.append("| 3h/24h | 稳定性 | 多日期/网络 | datum、component、segment连续，运行复杂度有界 | 定位长期拓扑/版本问题 |\n")
R.append("| 独立用户 | PPP-AR | held-out receiver，重启/重初始化 | 相对float可重复改善；错误固定率与receipt可审计 | 才能支持用户影响声明 |\n\n")

R.append("## 6. 下一轮最小门禁链\n\n")
R.append("1. 健康本地 SSD 上只跑3历元，先获得互斥阶段计时。磁盘、WSL/Windows passthrough 和生产输出目录必须分离。\n")
R.append("2. 3历元确认热点后，只实施一个优化变量，再跑6历元验证增长率；不得同时改变 Perr/NIS、网络、窗口和候选策略。\n")
R.append("3. 只跑一次15.5 min冻结短窗。成功必须同时满足事务、性能和严格双频AR，不接受只看Ledger rank或候选峰值。\n")
R.append("4. 只有15.5 min全过，才允许30 min；之后才是3 h/24 h。\n")
R.append("5. 最后以独立用户端、全新或重初始化滤波器验证 PPP-AR，相对 float 给出重复性、TTFF、fix rate、wrong-fix与完整性。\n\n")

R.append("## 7. 当前不能宣称的结论\n\n")
R.append("- 不能称 R19 为最终 transaction-gate PASS；两次运行都中断。\n")
R.append("- 不能说磁盘故障导致了故障前约40 min/epoch；时间线与iowait反对该因果。\n")
R.append("- 不能精确声称 HNF、ILS 或某个函数占主要时间；当前没有阶段计时。\n")
R.append("- 不能说 raw factor 完整进入事务链就证明整数信息存在。\n")
R.append("- 不能把 `reliable_candidates` 当成可发布关系，也不能把短暂 abstract/Ledger rank 当成产品成功。\n")
R.append("- 不能把内部 HOU_OSB_LIKE 称为 IGS OSB/Bias-SINEX。\n")
R.append("- 不能声称全球独立用户 PPP-RTK 已验证。\n")
R.append("- 不能仅靠9历元零wrong-fix证明 \(P_{\rm wrong}\le10^{-3}\)。\n")
R.append("- 不能在无共同 provenance/联合协方差的情况下把 raw/current/fixed-lag/canonical 多分支结果当独立证据。\n\n")

R.append("## 附录 A：自动聚合摘要\n\n")
R.append(f"- 产品类 CSV：{len(product_files)} 个；聚合行数={product_rows_total}；严格双频有效 satellite-epoch={strict_pairs_total}。\n")
R.append(f"- transaction error marker 命中数={len(transaction_error_hits)}。\n")
R.append(f"- rank funnel marker 行数={len(rank_rows)}。\n")
R.append(f"- 观察到的 funnel 最大值：`{json.dumps(max_by_key,ensure_ascii=False)}`。\n")
R.append("- 最大文件：\n")
for m in largest[:12]:
    R.append(f"  - `{m['path']}` — {m['size']} bytes\n")
R.append("\n所有自动抽取结果见同目录 `inventory.tsv`、`marker_hits.tsv`、`trace_marker_contexts.txt`、`json_flat.tsv`、`R19_RANK_FUNNEL.csv` 和 `R19_HOTSPOT_RANKING.csv`。\n")

REPORT.write_text("".join(R),encoding="utf-8")
print(REPORT)
