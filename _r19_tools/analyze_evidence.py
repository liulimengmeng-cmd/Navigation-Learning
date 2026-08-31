#!/usr/bin/env python3
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(os.environ.get("R19_EVIDENCE_ROOT", "extracted")).resolve()
OUT = Path(os.environ.get("R19_ANALYSIS_OUT", "_r19_analysis")).resolve()
OUT.mkdir(parents=True, exist_ok=True)
SELECTED = OUT / "selected"
SELECTED.mkdir(parents=True, exist_ok=True)

TEXT_EXTS = {
    ".txt", ".md", ".json", ".yaml", ".yml", ".csv", ".log", ".trace",
    ".cpp", ".cc", ".c", ".hpp", ".h", ".py", ".sh", ".cmake", ".ini",
    ".conf", ".cfg", ".tsv", ".out", ".err"
}
MARKERS = [
    "REPLAY_PRIOR_MISMATCH", "AUTHORITATIVE_COMMIT_SEQUENCE_BREAK",
    "INVALID_TRANSITION_CAPTURE_OR_KEY_CHAIN", "factorCommitSequence",
    "factor_chronology_hash", "measurement_invocations", "measurement_accepted",
    "measurement_rejected", "duplicate", "commit", "replay", "moment",
    "FLOAT_ONLY", "integer_valid", "pppar_usable", "ar_valid",
    "dual_frequency_ar_valid", "certified", "lattice", "rank",
    "generated_candidates", "reliable_candidates", "proposal_rank",
    "posterior_effective_proposal_rank", "posterior_effective", "Perr", "NIS",
    "primitive", "membership", "segment", "version", "component",
    "fixed-lag", "fixed lag", "fixedLag", "marginal", "prefix", "raw factor",
    "beam", "closure", "HNF", "SNF", "ILS", "LAMBDA", "integer least",
    "maximum evaluations", "beam width", "private closure", "evaluation",
    "elapsed", "wall", "CPU", "iowait", "swap", "memory", "RSS", "VmRSS",
    "Disk 51", "Disk 153", "NTFS 140", "I/O error", "emergency_ro",
    "read-only", "journal aborted", "/dev/sdd", "gpst_seconds",
    "HOU_OSB_LIKE", "Bias-SINEX", "IGS OSB", "writer", "receipt",
    "canonical", "product image", "quotient", "information gain"
]
MARKER_RE = re.compile("|".join(re.escape(x) for x in sorted(MARKERS, key=len, reverse=True)), re.I)
TIME_RE = re.compile(r"(?P<date>20\d{2}[-/]\d{2}[-/]\d{2})[ T](?P<time>\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)")
GPST_RE = re.compile(r"\b(\d{2}:\d{2}:\d{2}(?:\.\d+)?)\b")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def is_text(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTS:
        return True
    try:
        b = path.read_bytes()[:4096]
    except Exception:
        return False
    if b"\0" in b:
        return False
    try:
        b.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def read_text(path: Path) -> str:
    for enc in ("utf-8", "utf-8-sig", "cp1252", "latin-1"):
        try:
            return path.read_text(encoding=enc, errors="strict")
        except Exception:
            pass
    return path.read_text(encoding="utf-8", errors="replace")


files = sorted(p for p in ROOT.rglob("*") if p.is_file())
rows = []
for p in files:
    rel = p.relative_to(ROOT).as_posix()
    rows.append({
        "path": rel,
        "size": p.stat().st_size,
        "sha256": sha256(p),
        "text": is_text(p),
        "suffix": p.suffix.lower(),
    })

with (OUT / "inventory.tsv").open("w", encoding="utf-8", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["path", "size", "sha256", "text", "suffix"], delimiter="\t")
    w.writeheader(); w.writerows(rows)

(OUT / "inventory.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")

# Copy selected original evidence, preserving relative paths, with conservative per-file cap.
select_terms = re.compile(
    r"readme|sha256|trace|product|covariance|quality|config|runner|state|host|test|disk|event|"
    r"ppppp|zhang|algebra|fixed|lag|lattice|integer|ledger|canonical|writer|capture|transaction",
    re.I,
)
selected_manifest = []
for p, meta in zip(files, rows):
    rel = p.relative_to(ROOT)
    if meta["text"] and select_terms.search(rel.as_posix()) and meta["size"] <= 8_000_000:
        dst = SELECTED / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dst)
        selected_manifest.append(rel.as_posix())
(OUT / "selected_manifest.txt").write_text("\n".join(selected_manifest) + "\n", encoding="utf-8")

# Concatenate README/config/state/runner/quality/disk/test small texts verbatim with line numbers.
family_patterns = {
    "readmes": re.compile(r"readme", re.I),
    "quality_json": re.compile(r"quality.*\.json$|analysis.*\.json$", re.I),
    "configs": re.compile(r"config|\.ya?ml$", re.I),
    "runner_state_host": re.compile(r"runner|state|host", re.I),
    "disk_events": re.compile(r"disk|i.?o|event|ntfs|journal|dmesg", re.I),
    "tests": re.compile(r"test", re.I),
}
for family, pat in family_patterns.items():
    chunks = []
    for p, meta in zip(files, rows):
        rel = p.relative_to(ROOT).as_posix()
        if not meta["text"] or meta["size"] > 4_000_000 or not pat.search(rel):
            continue
        text = read_text(p)
        chunks.append(f"\n===== FILE: {rel} | size={meta['size']} | sha256={meta['sha256']} =====\n")
        chunks.extend(f"{i:07d}: {line}\n" for i, line in enumerate(text.splitlines(), 1))
    (OUT / f"{family}_verbatim.txt").write_text("".join(chunks), encoding="utf-8")

# Marker hits for every text file, line-addressable.
with (OUT / "marker_hits.tsv").open("w", encoding="utf-8", newline="") as f:
    w = csv.writer(f, delimiter="\t")
    w.writerow(["path", "line", "markers", "text"])
    for p, meta in zip(files, rows):
        if not meta["text"]:
            continue
        rel = p.relative_to(ROOT).as_posix()
        try:
            for i, line in enumerate(read_text(p).splitlines(), 1):
                hits = sorted(set(m.group(0) for m in MARKER_RE.finditer(line)), key=str.lower)
                if hits:
                    w.writerow([rel, i, ",".join(hits), line[:12000]])
        except Exception as e:
            w.writerow([rel, -1, "READ_ERROR", repr(e)])

# Generic JSON flattening and verbatim pretty output.
def flatten(obj: Any, prefix: str = "") -> Iterable[tuple[str, Any]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            yield from flatten(v, key)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from flatten(v, f"{prefix}[{i}]")
    else:
        yield prefix, obj

json_flat_rows = []
json_pretty = []
for p, meta in zip(files, rows):
    if p.suffix.lower() != ".json" or meta["size"] > 25_000_000:
        continue
    rel = p.relative_to(ROOT).as_posix()
    try:
        obj = json.loads(read_text(p))
        json_pretty.append(f"\n===== FILE: {rel} =====\n{json.dumps(obj, indent=2, ensure_ascii=False)}\n")
        for key, value in flatten(obj):
            json_flat_rows.append((rel, key, json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else value))
    except Exception as e:
        json_pretty.append(f"\n===== FILE: {rel} | JSON_ERROR={e!r} =====\n")
(OUT / "json_pretty.txt").write_text("".join(json_pretty), encoding="utf-8")
with (OUT / "json_flat.tsv").open("w", encoding="utf-8", newline="") as f:
    w = csv.writer(f, delimiter="\t"); w.writerow(["path", "key", "value"]); w.writerows(json_flat_rows)

# CSV summaries and targeted product validity statistics.
csv_summaries: dict[str, Any] = {}
product_stats: dict[str, Any] = {}
for p, meta in zip(files, rows):
    if p.suffix.lower() != ".csv":
        continue
    rel = p.relative_to(ROOT).as_posix()
    try:
        with p.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            fieldnames = reader.fieldnames or []
            count = 0
            values: dict[str, Counter] = {k: Counter() for k in fieldnames}
            epoch_values = set()
            sats = set(); signals = set()
            valid_joint = defaultdict(dict)
            for row in reader:
                count += 1
                for k in fieldnames:
                    v = row.get(k, "")
                    if len(values[k]) < 2000 or v in values[k]:
                        values[k][v] += 1
                epoch = next((row.get(k) for k in ("gpst_seconds", "gpst", "time", "epoch") if row.get(k) not in (None, "")), None)
                sat = next((row.get(k) for k in ("sat", "Sat", "satellite", "sv") if row.get(k)), None)
                sig = next((row.get(k) for k in ("signal", "code", "obsCode", "frequency") if row.get(k)), None)
                if epoch is not None: epoch_values.add(epoch)
                if sat: sats.add(sat)
                if sig: signals.add(sig)
                if epoch is not None and sat and sig:
                    key = (epoch, sat)
                    valid_joint[key][sig] = {
                        "integer_valid": row.get("integer_valid"),
                        "pppar_usable": row.get("pppar_usable"),
                        "ar_valid": row.get("ar_valid"),
                        "dual_frequency_ar_valid": row.get("dual_frequency_ar_valid"),
                        "component": row.get("component_id") or row.get("component") or row.get("integer_component_id") or "",
                        "product_state": row.get("product_state", ""),
                    }
            summary = {
                "rows": count,
                "columns": fieldnames,
                "epochs_count": len(epoch_values),
                "epochs": sorted(epoch_values)[:200],
                "satellites_count": len(sats),
                "satellites": sorted(sats),
                "signals": sorted(signals),
                "selected_value_counts": {
                    k: dict(v.most_common(100)) for k, v in values.items()
                    if re.search(r"valid|usable|state|reason|component|solution|signal|code|epoch|gpst", k, re.I)
                },
            }
            csv_summaries[rel] = summary
            if any(k in fieldnames for k in ("integer_valid", "pppar_usable", "ar_valid")):
                def one(v: Any) -> bool:
                    return str(v).strip().lower() in {"1", "true", "yes"}
                strict_pairs = []
                for (epoch, sat), sigmap in valid_joint.items():
                    chosen = {}
                    for wanted in ("L1C", "L2W"):
                        for sig, d in sigmap.items():
                            if wanted.lower() in str(sig).lower():
                                chosen[wanted] = d; break
                    if len(chosen) != 2:
                        continue
                    c1 = chosen["L1C"].get("component", "")
                    c2 = chosen["L2W"].get("component", "")
                    ok = all(one(chosen[s].get(k)) for s in chosen for k in ("integer_valid", "pppar_usable", "ar_valid"))
                    ok = ok and bool(c1) and c1 == c2
                    if ok:
                        strict_pairs.append({"epoch": epoch, "sat": sat, "component": c1})
                product_stats[rel] = {"strict_dual_frequency_pairs": strict_pairs, "count": len(strict_pairs)}
    except Exception as e:
        csv_summaries[rel] = {"error": repr(e)}
(OUT / "csv_summaries.json").write_text(json.dumps(csv_summaries, indent=2, ensure_ascii=False), encoding="utf-8")
(OUT / "product_validity.json").write_text(json.dumps(product_stats, indent=2, ensure_ascii=False), encoding="utf-8")

# TRACE/log epoch and lifecycle extraction with contexts.
trace_candidates = [(p, m) for p, m in zip(files, rows) if m["text"] and (re.search(r"trace", p.name, re.I) or p.suffix.lower() in {".trace", ".log", ".out", ".err"})]
trace_index: dict[str, Any] = {}
contexts = []
for p, meta in trace_candidates:
    rel = p.relative_to(ROOT).as_posix()
    lines = read_text(p).splitlines()
    epoch_markers = []
    counter = Counter()
    marker_line_nums = []
    for i, line in enumerate(lines, 1):
        for key in [
            "measurement_accepted", "measurement_rejected", "transition_accepted",
            "transition_rejected", "transform_accepted", "transform_rejected",
            "factor_chronology_hash", "maximum_replay_prior_mean_relative_error",
            "maximum_replay_prior_covariance_relative_error", "FLOAT_ONLY",
            "generated_candidates", "reliable_candidates", "proposal_rank",
            "posterior_effective_proposal_rank", "certified_lattice_rank",
            "fixed_lag", "raw_factor", "measurement_rows", "HOU_OSB_LIKE"
        ]:
            if key.lower() in line.lower():
                counter[key] += 1
        if MARKER_RE.search(line):
            marker_line_nums.append(i)
        if re.search(r"(?:Epoch|epoch|gpst|Time).*\b\d{2}:\d{2}:\d{2}", line):
            epoch_markers.append({"line": i, "text": line[:3000]})
    # Merge contexts around marker lines.
    ranges = []
    for n in marker_line_nums:
        a, b = max(1, n-3), min(len(lines), n+3)
        if ranges and a <= ranges[-1][1] + 1:
            ranges[-1] = (ranges[-1][0], max(ranges[-1][1], b))
        else:
            ranges.append((a,b))
    contexts.append(f"\n######## FILE {rel} lines={len(lines)} size={meta['size']} ########\n")
    for a,b in ranges[:20000]:
        contexts.append(f"\n--- {rel}:{a}-{b} ---\n")
        contexts.extend(f"{j:07d}: {lines[j-1]}\n" for j in range(a,b+1))
    trace_index[rel] = {
        "line_count": len(lines), "size": meta["size"], "marker_counts": dict(counter),
        "epoch_markers_sample": epoch_markers[:500], "context_range_count": len(ranges)
    }
(OUT / "trace_index.json").write_text(json.dumps(trace_index, indent=2, ensure_ascii=False), encoding="utf-8")
(OUT / "trace_marker_contexts.txt").write_text("".join(contexts), encoding="utf-8")

# Extract lifecycle key-value rows and rank-funnel-looking rows from all text.
lifecycle_rows = []
rank_rows = []
kv_re = re.compile(r"\b([A-Za-z][A-Za-z0-9_./-]{2,})\s*[=:]\s*([^,;\s]+)")
for p, meta in zip(files, rows):
    if not meta["text"]:
        continue
    rel = p.relative_to(ROOT).as_posix()
    for i, line in enumerate(read_text(p).splitlines(), 1):
        low = line.lower()
        if any(k in low for k in ("measurement_accepted", "factor_chronology_hash", "maximum_replay_prior", "last_commit_sequence", "transaction")):
            lifecycle_rows.append({"path": rel, "line": i, "text": line[:12000], "kv": dict(kv_re.findall(line))})
        if any(k in low for k in ("generated_candidates", "reliable_candidates", "proposal_rank", "posterior_effective", "certified_lattice", "lattice rank", "quotient")):
            rank_rows.append({"path": rel, "line": i, "text": line[:12000], "kv": dict(kv_re.findall(line))})
(OUT / "lifecycle_rows.json").write_text(json.dumps(lifecycle_rows, indent=2, ensure_ascii=False), encoding="utf-8")
(OUT / "rank_funnel_rows.json").write_text(json.dumps(rank_rows, indent=2, ensure_ascii=False), encoding="utf-8")

# Source symbol and context extraction.
source_terms = [
    "fixedLag", "fixed_lag", "rawPrefix", "prefixReplay", "replay", "marginal",
    "canonical", "productImage", "HNF", "SNF", "hermite", "smith",
    "integerLeast", "LAMBDA", "beam", "privateClosure", "Ledger", "ledger",
    "posteriorEffective", "proposalRank", "reliableCandidate", "generatedCandidate",
    "exactMembership", "primitive", "component", "segment", "version",
    "capture", "transaction", "writer", "outputZhang", "factor"
]
source_re = re.compile("|".join(re.escape(x) for x in source_terms), re.I)
source_contexts = []
source_hits = []
for p, meta in zip(files, rows):
    if p.suffix.lower() not in {".cpp", ".cc", ".c", ".hpp", ".h", ".py"}:
        continue
    rel = p.relative_to(ROOT).as_posix()
    lines = read_text(p).splitlines()
    hit_lines = [i for i, line in enumerate(lines,1) if source_re.search(line)]
    for i in hit_lines:
        source_hits.append({"path": rel, "line": i, "text": lines[i-1][:5000]})
    ranges = []
    for n in hit_lines:
        a,b=max(1,n-12),min(len(lines),n+18)
        if ranges and a <= ranges[-1][1]+1:
            ranges[-1]=(ranges[-1][0],max(ranges[-1][1],b))
        else:
            ranges.append((a,b))
    if ranges:
        source_contexts.append(f"\n######## SOURCE {rel} lines={len(lines)} ########\n")
        for a,b in ranges:
            source_contexts.append(f"\n--- {rel}:{a}-{b} ---\n")
            source_contexts.extend(f"{j:07d}: {lines[j-1]}\n" for j in range(a,b+1))
(OUT / "source_hits.json").write_text(json.dumps(source_hits, indent=2, ensure_ascii=False), encoding="utf-8")
(OUT / "source_contexts.txt").write_text("".join(source_contexts), encoding="utf-8")

# Timestamps / performance marker extraction.
perf_rows = []
for p, meta in zip(files, rows):
    if not meta["text"]:
        continue
    rel = p.relative_to(ROOT).as_posix()
    for i,line in enumerate(read_text(p).splitlines(),1):
        if TIME_RE.search(line) or re.search(r"elapsed|wall|cpu|iowait|swap|rss|memory|seconds|minutes", line, re.I):
            perf_rows.append({"path": rel, "line": i, "text": line[:12000]})
(OUT / "performance_rows.json").write_text(json.dumps(perf_rows, indent=2, ensure_ascii=False), encoding="utf-8")

# Human-readable top-level index.
counts = Counter(r["suffix"] or "<none>" for r in rows)
index_md = [
    "# R19 automated evidence index\n\n",
    f"- Evidence root: `{ROOT}`\n",
    f"- File count including manifest: **{len(files)}**\n",
    f"- Total extracted bytes: **{sum(r['size'] for r in rows)}**\n",
    f"- Text files: **{sum(1 for r in rows if r['text'])}**\n",
    f"- Selected verbatim originals copied: **{len(selected_manifest)}**\n\n",
    "## Suffix counts\n\n",
]
for k,v in counts.most_common():
    index_md.append(f"- `{k}`: {v}\n")
index_md += [
    "\n## Generated audit files\n\n",
    "- `inventory.tsv/json`: exact path, size and SHA256\n",
    "- `*_verbatim.txt`: line-numbered README/config/quality/runner/disk/test evidence\n",
    "- `marker_hits.tsv`: all marker hits across text files\n",
    "- `json_flat.tsv`, `json_pretty.txt`: JSON evidence\n",
    "- `csv_summaries.json`, `product_validity.json`: generic CSV/product checks\n",
    "- `trace_index.json`, `trace_marker_contexts.txt`: raw TRACE/log evidence\n",
    "- `lifecycle_rows.json`, `rank_funnel_rows.json`: transaction and rank rows\n",
    "- `source_hits.json`, `source_contexts.txt`: source call-site evidence\n",
    "- `performance_rows.json`: timestamp/resource rows\n",
]
(OUT / "INDEX.md").write_text("".join(index_md), encoding="utf-8")
print(json.dumps({"files": len(files), "selected": len(selected_manifest), "out": str(OUT)}, indent=2))
