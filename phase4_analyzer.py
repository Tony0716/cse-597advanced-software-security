"""
Phase 4 Analyzer: Mitigation & Defense Evaluation

Computes the same leakage metrics as Phase 3 on the defended workload,
then prints a side-by-side comparison showing how much each defense
reduces each leakage vector.

Undefended baseline values are taken from phase3_results.json if it
exists; otherwise estimated from the 10/90 workload theory.

Usage: python3 phase4_analyzer.py
"""

import json
import math
import os
import statistics

SNAPSHOT_DIR    = "./snapshots_p4"
EVENT_LOG       = os.path.join(SNAPSHOT_DIR, "events.jsonl")
OUTPUT_JSON     = os.path.join(SNAPSHOT_DIR, "phase4_results.json")
PHASE3_RESULTS  = "./snapshots_p3/phase3_results.json"

AVG_VALUE_LEN   = 118   # 0.1*1000 + 0.9*20
AVG_KEY_LEN     = 8
RECORD_OVERHEAD = 8
PAD_SIZE        = 1024


# ---------------------------------------------------------------------------
# Reuse metric functions from Phase 3 (kept self-contained here)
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
    return {"n": len(deltas), "mean_low": round(ml,1),
            "mean_high": round(mh,1), "sep_ratio": round(mh/ml,3)}


def _ranks(lst):
    indexed = sorted(enumerate(lst), key=lambda x: x[1])
    ranks = [0.0] * len(lst)
    i = 0
    while i < len(indexed):
        j = i
        while j < len(indexed)-1 and indexed[j+1][1] == indexed[j][1]:
            j += 1
        avg = (i+j)/2.0+1
        for k in range(i, j+1):
            ranks[indexed[k][0]] = avg
        i = j+1
    return ranks


def _pearson(x, y):
    n = len(x)
    if n < 2: return 0.0
    mx, my = sum(x)/n, sum(y)/n
    num = sum((xi-mx)*(yi-my) for xi,yi in zip(x,y))
    den = (sum((xi-mx)**2 for xi in x)*sum((yi-my)**2 for yi in y))**0.5
    return num/den if den else 0.0


def compute_occ(flush_events):
    rows = []
    for fe in flush_events:
        for sst in fe["outputs"]:
            try:
                rows.append({"snap_id": fe["snapshot_id"],
                             "file_num": int(sst.replace(".sst",""))})
            except ValueError:
                pass
    if len(rows) < 3: return None
    return round(_pearson(_ranks([r["snap_id"]  for r in rows]),
                          _ranks([r["file_num"] for r in rows])), 4)


def compute_asr(all_sizes):
    if len(all_sizes) < 4: return None
    gm  = statistics.mean(all_sizes)
    med = statistics.median(all_sizes)
    correct = sum(1 for s in all_sizes if (s > med) == (s > gm))
    return round(correct / len(all_sizes), 4)


def pct_change(before, after):
    if before is None or after is None: return "n/a"
    if before == 0: return "n/a"
    return f"{((after - before) / abs(before)) * 100:+.1f}%"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print("=" * 60)
    print(" PHASE 4 ANALYSIS: Mitigation & Defense Evaluation")
    print("=" * 60)

    if not os.path.exists(EVENT_LOG):
        print(f"[!] No event log at {EVENT_LOG}")
        print("    Run watcher.py ./data_p4 ./snapshots_p4")
        print("    alongside ./phase4_leakage [padding|stochastic]")
        return

    events = load_events()
    print(f"\n[*] Loaded {len(events)} events from Phase 4\n")

    current_sizes = {}
    series        = []
    flush_events  = []
    wal_log       = []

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
            flush_events.append({
                "snapshot_id": snap_id,
                "outputs": added,
                "total_kb": sum(sizes.get(f,0) for f in added)//1024,
            })
        if etype == "wal_growth":
            for fname, v in grown_wal.items():
                wal_log.append({"snapshot_id": snap_id, "file": fname,
                                "delta": v["after"]-v["before"]})

    all_sizes  = [s for pt in series for s in pt["sst_sizes"]]
    lsv_vals   = [pt["l_sv"] for pt in series]
    mean_lsv_4 = statistics.mean(lsv_vals) if lsv_vals else 0.0
    occ_4      = compute_occ(flush_events)
    asr_4      = compute_asr(all_sizes)
    wal_4      = wal_bimodality(wal_log)

    # Load Phase 3 baseline if available
    baseline = None
    if os.path.exists(PHASE3_RESULTS):
        with open(PHASE3_RESULTS) as f:
            p3 = json.load(f)
        p3_lsv = [pt["l_sv"] for pt in p3.get("series", [])]
        baseline = {
            "mean_lsv":   statistics.mean(p3_lsv) if p3_lsv else None,
            "occ":        p3.get("occ"),
            "asr":        p3.get("asr"),
            "wal_ratio":  p3.get("wal_result", {}).get("sep_ratio") if p3.get("wal_result") else 25.5,
        }
    else:
        # Theory-based baseline from 10/90 workload
        baseline = {"mean_lsv": 0.31, "occ": 1.0, "asr": 0.72, "wal_ratio": 25.5}
        print("[*] Phase 3 results not found — using theoretical baseline values.\n")

    # Phase 4 WAL sep ratio
    wal_ratio_4 = wal_4["sep_ratio"] if wal_4 else 1.0

    # Storage overhead
    padded_mb   = 30000 * PAD_SIZE / (1024*1024)
    unpadded_mb = 30000 * (AVG_VALUE_LEN + AVG_KEY_LEN) / (1024*1024)

    # Print comparison table
    print(f"\n{'=' * 60}")
    print(" BEFORE vs. AFTER DEFENSE")
    print(f"{'=' * 60}")
    print(f"  {'Metric':<28}  {'Undefended':>12}  {'Defended':>10}  {'Change':>10}")
    print("  " + "-" * 56)

    def row(label, before, after, fmt=".4f", lower_is_better=True):
        b_s = f"{before:{fmt}}" if isinstance(before, float) else str(before)
        a_s = f"{after:{fmt}}"  if isinstance(after,  float) else str(after)
        ch  = pct_change(before, after) if isinstance(before, float) else "n/a"
        print(f"  {label:<28}  {b_s:>12}  {a_s:>10}  {ch:>10}")

    row("WAL sep ratio",   baseline["wal_ratio"], wal_ratio_4, fmt=".2f")
    row("Mean L_sv",       baseline["mean_lsv"],  mean_lsv_4)
    row("OCC (Spearman r)",
        baseline["occ"] if baseline["occ"] else 1.0,
        occ_4 if occ_4 else 0.0)
    row("ASR",             baseline["asr"] if baseline["asr"] else 0.72, asr_4 if asr_4 else 0.5)

    print("  " + "-" * 56)
    print(f"  {'Storage overhead':<28}  {unpadded_mb:>10.1f} MB  "
          f"{padded_mb:>8.1f} MB  "
          f"{padded_mb/unpadded_mb:>9.1f}x")

    # Per-vector verdict
    print(f"\n{'=' * 60}")
    print(" DEFENSE EFFECTIVENESS BY LEAKAGE VECTOR")
    print(f"{'=' * 60}")

    def verdict(before, after, threshold_good=0.1):
        if after is None or before is None: return "unknown"
        reduction = 1.0 - (after / before) if before else 0.0
        if reduction > 0.9: return "ELIMINATED    (>90% reduction)"
        if reduction > 0.5: return "MITIGATED     (50-90% reduction)"
        if reduction > 0.1: return "PARTIAL       (10-50% reduction)"
        return "INEFFECTIVE   (<10% reduction)"

    print(f"  Vector 1 (WAL length leakage)     : "
          f"{verdict(baseline['wal_ratio'], wal_ratio_4)}")
    print(f"  Vector 3 (SST density variance)   : "
          f"{verdict(baseline['mean_lsv'], mean_lsv_4)}")
    print(f"  Vector 2 (compaction alignment)   : "
          f"{verdict(baseline['occ'], 1.0 - (occ_4 or 0.0))}")

    # Key count estimates
    rec_size = AVG_KEY_LEN + PAD_SIZE + RECORD_OVERHEAD  # padded record size
    kc_rows  = []
    for pt in series:
        counts = [max(1, s // rec_size) for s in pt["sst_sizes"]]
        kc_rows.append({"snapshot_id": pt["snapshot_id"],
                        "spread": max(counts) - min(counts)})
    if kc_rows:
        mean_spread = statistics.mean(kc["spread"] for kc in kc_rows)
        print(f"\n  Metadata fingerprint spread (defended): {mean_spread:.1f} keys")
        print(f"  (Compare with Phase 3 spread — lower is better)")

    # Save
    with open(OUTPUT_JSON, "w") as f:
        json.dump({
            "series": series, "wal_result": wal_4,
            "occ": occ_4, "asr": asr_4, "baseline": baseline,
        }, f, indent=2)

    print(f"\n{'=' * 60}")
    print(" PHASE 4 COMPLETE")
    print(f"{'=' * 60}")
    print(f"  Results saved to: {OUTPUT_JSON}")
    print("=" * 60)


if __name__ == "__main__":
    main()
