#!/usr/bin/env python3
from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(os.environ.get("R23_EVIDENCE_ROOT", "extracted")).resolve()
OUT = Path(os.environ.get("R23_ANALYSIS_OUT", "_r23_analysis")).resolve()
OUT.mkdir(parents=True, exist_ok=True)

TEXT_EXTS = {
    ".txt", ".md", ".log", ".trace", ".csv", ".json", ".yaml", ".yml",
    ".cpp", ".hpp", ".h", ".cc", ".cxx", ".patch", ".diff", ".sha256"
}
TARGET_TERMS = [
    "maximumPerr", "maximum_perr", "persistent", "ledger", "gauge", "family",
    "bridge", "component", "pair", "connect", "provenance", "risk", "Perr",
    "NIS", "accepted", "writer", "integer_valid", "pppar_usable", "ar_valid",
    "dual_frequency_ar_valid", "rank", "product_intersection", "joint"
]
EVENT_START = datetime(2024, 7, 17, 0, 13, 0)
EVENT_END = datetime(2024, 7, 17, 0, 15, 59)
BASE_TIME = datetime(2024, 7, 17, 0, 0, 0)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def is_text(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTS:
        return True
    if path.name in {"SHA256SUMS", "README"}:
        return True
    try:
        sample = path.read_bytes()[:4096]
        return b"\x00" not in sample
    except Exception:
        return False


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT))


files = sorted(p for p in ROOT.rglob("*") if p.is_file())
with (OUT / "file_inventory.tsv").open("w", encoding="utf-8", newline="") as f:
    w = csv.writer(f, delimiter="\t")
    w.writerow(["path", "size", "sha256", "text"])
    for p in files:
        w.writerow([rel(p), p.stat().st_size, sha256(p), int(is_text(p))])

# Locate core evidence files by content, not by report filenames.
csv_candidates: list[tuple[Path, list[str]]] = []
for p in files:
    if p.suffix.lower() != ".csv":
        continue
    try:
        with p.open(newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            header = next(reader, [])
        csv_candidates.append((p, header))
    except Exception:
        pass

product_candidates = []
covariance_candidates = []
for p, h in csv_candidates:
    hs = set(h)
    if {"satellite", "observable", "integer_valid", "pppar_usable", "ar_valid"}.issubset(hs):
        product_candidates.append(p)
    if "covariance" in " ".join(x.lower() for x in h) or "row_key" in hs or "column_key" in hs:
        covariance_candidates.append(p)

traces = sorted([p for p in files if p.suffix.lower() == ".trace"], key=lambda p: p.stat().st_size, reverse=True)
source_files = [p for p in files if p.name == "ppp_ambres.cpp"]
patches = [p for p in files if p.suffix.lower() in {".patch", ".diff"}]
configs = [p for p in files if p.suffix.lower() in {".yaml", ".yml"}]
jsons = [p for p in files if p.suffix.lower() == ".json"]
logs = [p for p in files if p.suffix.lower() in {".log", ".txt"}]

paths = {
    "root": str(ROOT),
    "product_candidates": [rel(p) for p in product_candidates],
    "covariance_candidates": [rel(p) for p in covariance_candidates],
    "traces": [rel(p) for p in traces],
    "ppp_ambres_sources": [rel(p) for p in source_files],
    "patches": [rel(p) for p in patches],
    "configs": [rel(p) for p in configs],
    "jsons": [rel(p) for p in jsons],
}
(OUT / "paths.json").write_text(json.dumps(paths, indent=2, ensure_ascii=False), encoding="utf-8")

with (OUT / "csv_headers.tsv").open("w", encoding="utf-8", newline="") as f:
    w = csv.writer(f, delimiter="\t")
    w.writerow(["path", "header"])
    for p, h in csv_candidates:
        w.writerow([rel(p), "|".join(h)])


def bool1(v: Any) -> bool:
    if v is None:
        return False
    return str(v).strip().lower() in {"1", "1.0", "true", "yes", "y"}


def to_int(v: Any, default: int = 0) -> int:
    try:
        return int(float(str(v).strip()))
    except Exception:
        return default


def epoch_key(row: dict[str, str]) -> str:
    for k in ("gpst_seconds", "gpst", "time", "epoch"):
        if k in row and row[k] not in {None, ""}:
            return row[k]
    raise KeyError("No epoch column")


def epoch_sort_value(s: str) -> float:
    try:
        return float(s)
    except Exception:
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
        except Exception:
            return float("inf")


def epoch_label(ep: str, first_numeric: float | None) -> str:
    try:
        x = float(ep)
        if first_numeric is not None:
            return (BASE_TIME + timedelta(seconds=x - first_numeric)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    return ep

strict_summary: dict[str, Any] = {}
component_rows: list[dict[str, Any]] = []
strict_timeline: list[dict[str, Any]] = []
product_event_rows: list[dict[str, str]] = []
product_path: Path | None = product_candidates[0] if product_candidates else None
if product_path:
    with product_path.open(newline="", encoding="utf-8", errors="replace") as f:
        rows = list(csv.DictReader(f))
    eps = sorted({epoch_key(r) for r in rows}, key=epoch_sort_value)
    first_numeric = None
    try:
        first_numeric = float(eps[0])
    except Exception:
        pass
    strict_counts = []
    component_rank_integral = 0
    for ep in eps:
        eprows = [r for r in rows if epoch_key(r) == ep]
        label = epoch_label(ep, first_numeric)
        bysat: dict[str, list[dict[str, str]]] = defaultdict(list)
        for r in eprows:
            bysat[r.get("satellite", "")].append(r)
        strict_sats: list[str] = []
        comp_members: dict[str, set[str]] = defaultdict(set)
        label_mismatch: list[str] = []
        for sat, srows in bysat.items():
            good: dict[str, list[dict[str, str]]] = {}
            for obs in ("L1C", "L2W"):
                good[obs] = [
                    r for r in srows
                    if r.get("observable") == obs
                    and all(bool1(r.get(k)) for k in (
                        "integer_valid", "pppar_usable", "ar_valid", "dual_frequency_ar_valid"
                    ))
                    and str(r.get("integer_component_id", "")).strip() != ""
                ]
            c1 = {r.get("integer_component_id", "") for r in good["L1C"]}
            c2 = {r.get("integer_component_id", "") for r in good["L2W"]}
            common = sorted((c1 & c2) - {""})
            if common:
                cid = common[0]
                strict_sats.append(sat)
                comp_members[cid].add(sat)
                # Product-state is only a cross-check.
                selected = [r for r in good["L1C"] + good["L2W"] if r.get("integer_component_id") == cid]
                for r in selected:
                    ps = str(r.get("product_state", ""))
                    if ps and ps not in {"AR_VALID", "PRODUCT_FIXED"}:
                        label_mismatch.append(f"{sat}:{r.get('observable')}:{ps}")
        strict_sats.sort()
        ranksum = 0
        comp_desc = []
        for cid, members in sorted(comp_members.items()):
            mem = sorted(members)
            computed = max(0, len(mem) - 1)
            matching = [r for r in eprows if r.get("integer_component_id") == cid]
            reported_sizes = sorted({to_int(r.get("integer_component_size"), -1) for r in matching if r.get("integer_component_size") not in {None, ""}})
            reported_ranks = sorted({to_int(r.get("integer_component_rank"), -1) for r in matching if r.get("integer_component_rank") not in {None, ""}})
            reported_size = max(reported_sizes) if reported_sizes else len(mem)
            reported_rank = max(reported_ranks) if reported_ranks else computed
            ranksum += computed
            comp_desc.append(f"{cid}[{','.join(mem)}];n={len(mem)};r={computed}")
            component_rows.append({
                "epoch": label,
                "epoch_raw": ep,
                "component_id": cid,
                "members": " ".join(mem),
                "strict_satellite_count": len(mem),
                "computed_rank_n_minus_1": computed,
                "reported_size": reported_size,
                "reported_rank": reported_rank,
                "size_consistent": int(reported_size == len(mem)),
                "rank_consistent": int(reported_rank == computed),
            })
        component_rank_integral += ranksum
        strict_counts.append(len(strict_sats))
        strict_timeline.append({
            "epoch": label,
            "epoch_raw": ep,
            "strict_ar_satellites": len(strict_sats),
            "satellite_list": " ".join(strict_sats),
            "component_count": len(comp_members),
            "component_rank_sum": ranksum,
            "largest_component_size": max([len(x) for x in comp_members.values()] or [0]),
            "components": " | ".join(comp_desc),
            "product_state_crosscheck_mismatches": " | ".join(label_mismatch),
        })
        try:
            dt = datetime.strptime(label, "%Y-%m-%d %H:%M:%S")
            if EVENT_START <= dt <= EVENT_END:
                product_event_rows.extend(eprows)
        except Exception:
            pass
    strict_summary = {
        "product_path": rel(product_path),
        "product_epochs": len(eps),
        "strict_ar_peak": max(strict_counts or [0]),
        "strict_ar_satellite_epoch_integral": sum(strict_counts),
        "strict_ar_nonzero_epochs": sum(1 for x in strict_counts if x > 0),
        "component_rank_integral": component_rank_integral,
        "timeline_counts": [r["strict_ar_satellites"] for r in strict_timeline],
    }
    if strict_timeline:
        with (OUT / "strict_ar_timeline.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(strict_timeline[0].keys()))
            w.writeheader(); w.writerows(strict_timeline)
    if component_rows:
        with (OUT / "strict_component_membership.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(component_rows[0].keys()))
            w.writeheader(); w.writerows(component_rows)
    if product_event_rows:
        fields = list(product_event_rows[0].keys())
        with (OUT / "event_product_rows_001300_001559.csv").open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader(); w.writerows(product_event_rows)

(OUT / "strict_summary.json").write_text(json.dumps(strict_summary, indent=2, ensure_ascii=False), encoding="utf-8")

# Trace extraction and marker inventory.
time_re = re.compile(r"time=(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")
interesting_re = re.compile(
    r"maximumPerr|Perr|perr|GAUGE|Gauge|gauge|LEDGER|Ledger|ledger|FAMILY|family|"
    r"BRIDGE|Bridge|bridge|COMPONENT|Component|component|PAIR|Pair|pair|"
    r"accepted=|status=|writer|WRITER|NIS|nis|RISK|risk|provenance|"
    r"product_rank|dual_rank|joint|JOINT|cycle_slip|CYCLE_SLIP|pivot|PIVOT|"
    r"representation_version|integer_component_version|mapping|MAPPING"
)
trace_counts: list[dict[str, Any]] = []
if traces:
    trace = traces[0]
    marker_counter: Counter[str] = Counter()
    event_lines: list[tuple[int, str, str]] = []
    all_risk_lines: list[tuple[int, str]] = []
    bridge_lines: list[tuple[int, str]] = []
    with trace.open(encoding="utf-8", errors="replace") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.rstrip("\n")
            if line.startswith("ZHANG_"):
                marker_counter[line.split()[0]] += 1
            mt = time_re.search(line)
            if mt:
                try:
                    dt = datetime.strptime(mt.group(1), "%Y-%m-%d %H:%M:%S")
                except Exception:
                    dt = None
                if dt and EVENT_START <= dt <= EVENT_END and interesting_re.search(line):
                    event_lines.append((lineno, mt.group(1), line))
            if re.search(r"maximumPerr|combined.*Perr|persistent.*Perr|gauge.*Perr|family.*Perr|failure_probability|accepted=0|accepted=1", line, re.I):
                all_risk_lines.append((lineno, line))
            if re.search(r"bridge|component[_ -]?incidence|candidate[_ -]?edge|cross[_ -]?component|component.*pair|pair.*component", line, re.I):
                bridge_lines.append((lineno, line))
    with (OUT / "trace_marker_counts.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["marker", "count"]); w.writerows(sorted(marker_counter.items()))
    with (OUT / "trace_event_excerpt_001300_001559.tsv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter="\t"); w.writerow(["line", "time", "text"]); w.writerows(event_lines)
    with (OUT / "trace_all_risk_lines.tsv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter="\t"); w.writerow(["line", "text"]); w.writerows(all_risk_lines)
    with (OUT / "trace_bridge_component_candidate_lines.tsv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter="\t"); w.writerow(["line", "text"]); w.writerows(bridge_lines)

# Source token occurrences and exact contexts.
source_occurrences: list[tuple[str, int, str]] = []
all_source_texts: dict[Path, list[str]] = {}
for p in files:
    if p.suffix.lower() not in {".cpp", ".hpp", ".h", ".cc", ".cxx", ".patch", ".diff"}:
        continue
    lines = read_text(p).splitlines()
    all_source_texts[p] = lines
    for i, line in enumerate(lines, 1):
        if any(term.lower() in line.lower() for term in TARGET_TERMS):
            source_occurrences.append((rel(p), i, line))
with (OUT / "source_token_occurrences.tsv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, delimiter="\t"); w.writerow(["path", "line", "text"]); w.writerows(source_occurrences)

with (OUT / "source_maximumPerr_contexts.txt").open("w", encoding="utf-8") as f:
    for p, lines in all_source_texts.items():
        hits = [i for i, line in enumerate(lines) if re.search(r"maximumPerr|maximum_perr", line, re.I)]
        for idx in hits:
            lo=max(0,idx-35); hi=min(len(lines),idx+36)
            f.write(f"\n===== {rel(p)}:{idx+1} =====\n")
            for j in range(lo,hi):
                f.write(f"{j+1:8d}  {lines[j]}\n")

for p in source_files:
    lines = read_text(p).splitlines()
    for lo, hi, name in [(18120,18420,"ppp_ambres_18120_18420.txt"), (18000,18600,"ppp_ambres_18000_18600.txt")]:
        with (OUT / name).open("w", encoding="utf-8") as f:
            f.write(f"SOURCE {rel(p)}\n")
            for j in range(max(1,lo), min(len(lines),hi)+1):
                f.write(f"{j:8d}  {lines[j-1]}\n")
        break

# Patch excerpts.
with (OUT / "patch_target_excerpts.tsv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, delimiter="\t"); w.writerow(["path", "line", "text"])
    for p in patches:
        for i, line in enumerate(read_text(p).splitlines(), 1):
            if interesting_re.search(line) or re.search(r"maximumPerr|ProductIntegerLedger|gauge", line, re.I):
                w.writerow([rel(p), i, line])

# Config excerpts.
with (OUT / "config_target_excerpts.tsv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, delimiter="\t"); w.writerow(["path", "line", "text"])
    for p in configs:
        for i, line in enumerate(read_text(p).splitlines(), 1):
            if re.search(r"joint|ledger|gauge|perr|success_rate|solution_ratio|nis|component|replay|fixed_lag|beam|pareto", line, re.I):
                w.writerow([rel(p), i, line])

# JSON target-key inventory, retaining source path and JSON pointer.
def walk_json(obj: Any, pointer: str = "") -> Iterable[tuple[str, Any]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            ptr = f"{pointer}/{k}"
            yield ptr, v
            yield from walk_json(v, ptr)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            ptr = f"{pointer}/{i}"
            yield ptr, v
            yield from walk_json(v, ptr)

with (OUT / "json_target_key_values.tsv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, delimiter="\t"); w.writerow(["path", "pointer", "value"])
    for p in jsons:
        try:
            obj = json.loads(read_text(p))
        except Exception:
            continue
        for ptr, val in walk_json(obj):
            if any(term.lower() in ptr.lower() for term in TARGET_TERMS):
                if isinstance(val, (dict, list)):
                    rep = json.dumps(val, ensure_ascii=False, separators=(",", ":"))
                    if len(rep) > 1000:
                        rep = rep[:1000] + "..."
                else:
                    rep = str(val)
                w.writerow([rel(p), ptr, rep])

# Runner/state/host evidence excerpts.
with (OUT / "run_state_host_excerpts.tsv").open("w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, delimiter="\t"); w.writerow(["path", "line", "text"])
    for p in logs:
        for i, line in enumerate(read_text(p).splitlines(), 1):
            if re.search(r"32/32|status|exit|PEA|epoch|covariance|product|I/O|input/output error|read-only|swap|elapsed|user time|maximum resident|filesystem|/dev/", line, re.I):
                w.writerow([rel(p), i, line])

# Human-readable auto-summary.
summary_lines = [
    "R23 AUTO-GENERATED RAW-EVIDENCE INDEX SUMMARY",
    f"root={ROOT}",
    f"files={len(files)}",
    f"product_candidates={paths['product_candidates']}",
    f"trace={paths['traces'][:1]}",
    f"sources={paths['ppp_ambres_sources']}",
    json.dumps(strict_summary, ensure_ascii=False),
]
(OUT / "auto_summary.txt").write_text("\n".join(summary_lines) + "\n", encoding="utf-8")
print("Generated", OUT)
