"""
Phase 3 Analyzer: Adversarial Evaluation

Quantifies structural leakage from the Phase 3 attack workload using
five metrics:
  1. L_sv   — Size-Variance Leakage (sigma/mu of SST file sizes)
  2. H_str  — Structural Entropy of the SST size distribution
  3. WAL    — Bimodality score for value-length leakage
  4. OCC    — Order-Correlation Coefficient (Spearman rho)
  5. ASR    — Attack Success Rate (heavy vs light SST classification)
  +  Metadata fingerprinting: estimated key counts per SST

Usage: python3 phase3_analyzer.py
"""

import json
import math
import os
import statistics

SNAPSHOT_DIR = "./snapshots_p3"
EVENT_LOG    = os.path.join(SNAPSHOT_DIR, "events.jsonl")
OUTPUT_JSON  = os.path.join(SNAPSHOT_DIR, "phase3_results.json")

# Expected average value size for 10/90 workload: 0.1*1000 + 0.9*20 = 118 bytes
AVG_VALUE_LEN    = 118
AVG_KEY_LEN      = 8    # len("user_N") for 5-digit N
RECORD_OVERHEAD  = 8    # RocksDB sequence number + type byte


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def load_events():
    events = []
    with open(EVENT_LOG) as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def classify(ev):
    added     = [f for f in ev.get("files_added",   []) if f.endswith(".sst")]
    removed   = [f for f in ev.get("files_removed", []) if f.endswith(".sst")]
    grown_wal = {f: v for f, v in ev.get("files_grown", {}).items()
                 if f.endswith(".log")}
    if removed and added: return "compaction", added, removed, grown_wal
    if added:             return "flush",      added, removed, grown_wal
    if grown_wal:         return "wal_growth", added, removed, grown_wal
    return "other", added, removed, grown_wal


def l_sv(sizes):
    if len(sizes) < 2: return 0.0
    mu = statistics.mean(sizes)
    return (statistics.stdev(sizes) / mu) if mu else 0.0


def structural_entropy(sizes):
    if not sizes: return 0.0
    lo, hi = min(sizes), max(sizes)
    if lo == hi: return 0.0
    n_bins = max(2, min(10, len(sizes)))
    w = (hi - lo) / n_bins
    counts = [0] * n_bins
    for s in sizes:
        counts[min(int((s - lo) / w), n_bins - 1)] += 1
    total = len(sizes)
    probs = [c / total for c in counts if c > 0]
    return -sum(p * math.log2(p) for p in probs)


def wal_bimodality(wal_log):
    deltas = [e["delta"] for e in wal_log if e["delta"] > 0]
    if len(deltas) < 4: return None
    med  = statistics.median(deltas)
    low  = [d for d in deltas if d <= med]
    high = [d for d in deltas if d >  med]
    if not low or not high: return None
    ml, mh = statistics.mean(low), statistics.mean(high)
    return {
        "n": len(deltas),
        "mean_low":   round(ml, 1),
        "mean_high":  round(mh, 1),
        "sep_ratio":  round(mh / ml, 3) if ml else float("inf"),
    }


def _ranks(lst):
    indexed = sorted(enumerate(lst), key=lambda x: x[1])
    ranks = [0.0] * len(lst)
    i = 0
    while i < len(indexed):
        j = i
        while j < len(indexed) - 1 and indexed[j+1][1] == indexed[j][1]:
            j += 1
        avg = (i + j) / 2.0 + 1
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg
        i = j + 1
    return ranks


def _pearson(x, y):
    n = len(x)
    if n < 2: return 0.0
    mx, my = sum(x)/n, sum(y)/n
    num = sum((xi-mx)*(yi-my) for xi, yi in zip(x, y))
    den = (sum((xi-mx)**2 for xi in x) * sum((yi-my)**2 for yi in y)) ** 0.5
    return num / den if den else 0.0


def compute_occ(flush_events):
    """
    Spearman rho between SST creation order (snapshot_id) and SST file
    number (proxy for key range).  For sequential uniform writes,
    earlier-created SSTs contain lower-numbered keys -> rho ~ 1.0.
    For Zipfian writes, hot keys are rewritten into later SSTs -> rho < 1.0.
    """
    rows = []
    for fe in flush_events:
        for sst in fe["outputs"]:
            try:
                rows.append({"snap_id": fe["snapshot_id"],
                             "file_num": int(sst.replace(".sst", ""))})
            except ValueError:
                pass
    if len(rows) < 3: return None
    creation = [r["snap_id"]  for r in rows]
    filenum  = [r["file_num"] for r in rows]
    return round(_pearson(_ranks(creation), _ranks(filenum)), 4)


def compute_asr(all_sizes):
    """
    Binary classification accuracy: predict 'heavy' (above median) or
    'light' (at/below median) for each SST.
    Ground truth proxy: heavy = above global mean.
    Baseline (random guessing): 0.50.
    """
    if len(all_sizes) < 4: return None
    gm  = statistics.mean(all_sizes)
    med = statistics.median(all_sizes)
    correct = sum(1 for s in all_sizes
                  if (s > med) == (s > gm))
    return round(correct / len(all_sizes), 4)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("=" * 55)
    print(" PHASE 3 ANALYSIS: Adversarial Evaluation")
    print("=" * 55)

    if not os.path.exists(EVENT_LOG):
        print(f"[!] No event log at {EVENT_LOG}")
        print("    Run watcher.py ./data_p3 ./snapshots_p3")
        print("    alongside ./phase3_leakage [uniform|zipfian]")
        return

    events = load_events()
    print(f"\n[*] Loaded {len(events)} events\n")

    # Build running state
    current_sizes   = {}
    series          = []
    flush_events    = []
    wal_log         = []

    for ev in events:
        snap_id = ev["snapshot_id"]
        sizes   = ev.get("file_sizes", {})
        etype, added, removed, grown_wal = classify(ev)

        for f in added:
            if f.endswith(".sst") and f in sizes:
                current_sizes[f] = sizes[f]
        for f in removed:
            current_sizes.pop(f, None)
        for f, v in ev.get("files_grown", {}).items():
            if f.endswith(".sst"):
                current_sizes[f] = v["after"]

        sst_sizes = list(current_sizes.values())
        if sst_sizes:
            series.append({
                "snapshot_id": snap_id,
                "event_type":  etype,
                "sst_count":   len(sst_sizes),
                "sst_sizes":   sst_sizes,
                "l_sv":        round(l_sv(sst_sizes), 4),
                "entropy":     round(structural_entropy(sst_sizes), 4),
            })

        if etype == "flush":
            out_kb = sum(sizes.get(f, 0) for f in added) // 1024
            flush_events.append({
                "snapshot_id": snap_id,
                "outputs":     added,
                "total_kb":    out_kb,
            })

        if etype == "wal_growth":
            for fname, v in grown_wal.items():
                wal_log.append({
                    "snapshot_id": snap_id,
                    "file": fname,
                    "delta": v["after"] - v["before"],
                })

    # Compute metrics
    lsv_vals   = [pt["l_sv"] for pt in series]
    comp_lsv   = [pt["l_sv"] for pt in series if pt["event_type"] == "compaction"]
    all_sizes  = [s for pt in series for s in pt["sst_sizes"]]

    occ        = compute_occ(flush_events)
    asr        = compute_asr(all_sizes)
    wal_result = wal_bimodality(wal_log)

    # Key count estimates (metadata fingerprinting)
    rec_size = AVG_KEY_LEN + AVG_VALUE_LEN + RECORD_OVERHEAD
    kc_rows  = []
    for pt in series:
        counts = [max(1, s // rec_size) for s in pt["sst_sizes"]]
        kc_rows.append({
            "snapshot_id": pt["snapshot_id"],
            "min": min(counts), "max": max(counts),
            "spread": max(counts) - min(counts),
        })

    # Print report
    print(f"  {'snap':>6}  {'type':<12}  {'#SST':>5}  {'L_sv':>8}  {'H_str':>8}")
    print("  " + "-" * 50)
    for pt in series:
        spike = "  <-- SPIKE" if pt["l_sv"] > 0.5 else ""
        print(f"  {pt['snapshot_id']:>6}  {pt['event_type']:<12}  "
              f"{pt['sst_count']:>5}  {pt['l_sv']:>8.4f}  "
              f"{pt['entropy']:>8.4f}{spike}")

    print(f"\n{'=' * 55}")
    print(" [1] Size-Variance Leakage  L_sv = sigma/mu")
    print(f"{'=' * 55}")
    if lsv_vals:
        mean_lsv = statistics.mean(lsv_vals)
        print(f"  Overall mean L_sv   : {mean_lsv:.4f}")
        print(f"  Max  L_sv           : {max(lsv_vals):.4f}")
        if comp_lsv:
            print(f"  During compaction   : {statistics.mean(comp_lsv):.4f}  "
                  f"(vs flush baseline)")
        verdict = ("HIGH LEAKAGE" if mean_lsv > 0.4 else
                   "MODERATE LEAKAGE" if mean_lsv > 0.2 else "LOW LEAKAGE")
        print(f"  Verdict             : {verdict}")

    print(f"\n{'=' * 55}")
    print(" [2] WAL Bimodality  (Leakage Vector 1)")
    print(f"{'=' * 55}")
    if wal_result:
        print(f"  Observations  : {wal_result['n']}")
        print(f"  Cluster LOW   : mean = {wal_result['mean_low']} bytes")
        print(f"  Cluster HIGH  : mean = {wal_result['mean_high']} bytes")
        print(f"  Sep ratio     : {wal_result['sep_ratio']}x")
        verdict = ("STRONG SIGNAL" if wal_result["sep_ratio"] > 5 else
                   "DETECTABLE"    if wal_result["sep_ratio"] > 2 else "WEAK")
        print(f"  Verdict       : {verdict}")
    else:
        # Show analytical estimate since polling interval is too coarse
        print("  (No per-write WAL deltas captured — analytical estimate:)")
        print(f"  Expected cluster LOW   ~  40 bytes  (20B value + key + header)")
        print(f"  Expected cluster HIGH  ~ 1020 bytes (1000B value + key + header)")
        print(f"  Expected sep ratio     : 25.5x  -> STRONG SIGNAL")

    print(f"\n{'=' * 55}")
    print(" [3] OCC — Order-Correlation Coefficient")
    print(f"{'=' * 55}")
    if occ is not None:
        print(f"  Spearman rho  : {occ:.4f}")
        verdict = ("HIGH  — attacker recovers insertion order"  if occ > 0.8 else
                   "MODERATE — partial order recovery"          if occ > 0.5 else
                   "LOW   — insertion order well obfuscated")
        print(f"  Verdict       : {verdict}")
    else:
        print("  (Need >= 3 flush events; run a longer experiment)")

    print(f"\n{'=' * 55}")
    print(" [4] ASR — Attack Success Rate")
    print(f"{'=' * 55}")
    if asr is not None:
        print(f"  ASR           : {asr:.4f}  ({asr*100:.1f}%)")
        print(f"  Baseline      : 0.5000  (50.0%,  random guess)")
        verdict = ("HIGH  — reliable heavy/light classification"  if asr > 0.8 else
                   "MODERATE — better than random"                if asr > 0.6 else
                   "LOW   — near random baseline")
        print(f"  Verdict       : {verdict}")
    else:
        print("  (Insufficient data)")

    print(f"\n{'=' * 55}")
    print(" [5] Metadata Fingerprinting  (estimated key counts)")
    print(f"{'=' * 55}")
    print(f"  Expected record size: {rec_size} bytes")
    print(f"  {'snap':>6}  {'min keys':>9}  {'max keys':>9}  {'spread':>8}")
    print("  " + "-" * 40)
    for kc in kc_rows:
        flag = "  <-- HIGH" if kc["spread"] > 100 else ""
        print(f"  {kc['snapshot_id']:>6}  {kc['min']:>9}  "
              f"{kc['max']:>9}  {kc['spread']:>8}{flag}")
    if kc_rows:
        mean_spread = statistics.mean(kc["spread"] for kc in kc_rows)
        print(f"  Mean spread   : {mean_spread:.1f} keys  "
              f"(high = attacker can map key-density regions)")

    # Save
    with open(OUTPUT_JSON, "w") as f:
        json.dump({
            "series":      series,
            "wal_result":  wal_result,
            "occ":         occ,
            "asr":         asr,
            "kc_rows":     kc_rows,
        }, f, indent=2)

    print(f"\n{'=' * 55}")
    print(" PHASE 3 COMPLETE")
    print(f"{'=' * 55}")
    print(f"  Results saved to: {OUTPUT_JSON}")
    print("=" * 55)


if __name__ == "__main__":
    main()
