"""
Phase 4: Mitigation & Defense — Full Leakage Quantification
Metrics computed:
  - L_sv         : Size-Variance Leakage  = σ/μ of SST file sizes
  - H_str        : Structural Entropy of the SST size distribution
  - WAL bimodality: cluster separation ratio for value-length leakage
  - OCC          : Order-Correlation Coefficient (Spearman ρ between
                   SST creation order and inferred key-range order)
  - ASR          : Attack Success Rate — binary classification accuracy
                   for predicting "heavy" vs "light" SST files
  - Key-count estimate: metadata fingerprinting via SST size / record size
"""

import json
import math
import os
import statistics

SNAPSHOT_BASE_DIR = "./snapshots"
EVENT_LOG         = os.path.join(SNAPSHOT_BASE_DIR, "events.jsonl")
LINEAGE_JSON      = os.path.join(SNAPSHOT_BASE_DIR, "lineage.json")


# ---------------------------------------------------------------------------
# Metric functions
# ---------------------------------------------------------------------------

def l_sv(sizes):
    """
    Size-Variance Leakage = σ / μ  (coefficient of variation).
    High value → attacker can distinguish 'heavy' vs 'light' SST files,
    leaking key-density distribution across the keyspace.
    """
    if len(sizes) < 2:
        return 0.0
    mu = statistics.mean(sizes)
    if mu == 0:
        return 0.0
    return statistics.stdev(sizes) / mu


def structural_entropy(sizes):
    """
    Shannon entropy of the SST file-size distribution.

    Each file is one observation; we bin sizes into deciles so that
    entropy reflects the *shape* of the distribution, not just concentration.
    A perfectly uniform distribution → high entropy (low leakage).
    A bimodal or heavy-tailed distribution → low entropy (high leakage).

    Note: the naive formula  H = -Σ(s_i/S · log(s_i/S))  is NOT used here
    because it measures data concentration (which file holds the most bytes),
    not the distribution of sizes as a random variable.
    """
    if not sizes:
        return 0.0
    n_bins = max(2, min(10, len(sizes)))
    lo, hi = min(sizes), max(sizes)
    if lo == hi:
        return 0.0
    bin_width = (hi - lo) / n_bins
    counts = [0] * n_bins
    for s in sizes:
        idx = min(int((s - lo) / bin_width), n_bins - 1)
        counts[idx] += 1
    total = len(sizes)
    probs = [c / total for c in counts if c > 0]
    return -sum(p * math.log2(p) for p in probs)


def wal_bimodality(wal_events):
    """
    Quantify how bimodal the WAL delta distribution is.
    Returns (mean_low, mean_high, separation_ratio) by splitting deltas
    at the overall median.

    For our workload: even-index keys have 500B values, odd-index keys have
    50B values.  An attacker observing WAL deltas should see two clusters.
    separation_ratio >> 1 means the two clusters are well separated → leakage.
    """
    deltas = [e["delta"] for e in wal_events if e["delta"] > 0]
    if len(deltas) < 4:
        return None
    med = statistics.median(deltas)
    low  = [d for d in deltas if d <= med]
    high = [d for d in deltas if d >  med]
    if not low or not high:
        return None
    mean_low  = statistics.mean(low)
    mean_high = statistics.mean(high)
    sep_ratio = mean_high / mean_low if mean_low > 0 else float("inf")
    return {
        "n_deltas":    len(deltas),
        "mean_low":    round(mean_low,  1),
        "mean_high":   round(mean_high, 1),
        "sep_ratio":   round(sep_ratio, 3),
        "all_deltas":  sorted(deltas),
    }


# ---------------------------------------------------------------------------
# OCC — Order-Correlation Coefficient
# ---------------------------------------------------------------------------

def _ranks(lst):
    """Return rank (1-indexed) for each element; ties get average rank."""
    indexed = sorted(enumerate(lst), key=lambda x: x[1])
    ranks = [0.0] * len(lst)
    i = 0
    while i < len(indexed):
        j = i
        # Find all tied elements
        while j < len(indexed) - 1 and indexed[j+1][1] == indexed[j][1]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1  # 1-indexed average
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_rank
        i = j + 1
    return ranks


def _pearson(x, y):
    n = len(x)
    if n < 2:
        return 0.0
    mx, my = sum(x) / n, sum(y) / n
    num = sum((xi - mx) * (yi - my) for xi, yi in zip(x, y))
    den = (sum((xi - mx) ** 2 for xi in x) *
           sum((yi - my) ** 2 for yi in y)) ** 0.5
    return num / den if den > 0 else 0.0


def compute_occ(lineage):
    """
    Order-Correlation Coefficient (Spearman ρ).

    Measures how well the SST creation order (observable by the attacker
    from snapshot_id timestamps) predicts the actual key-range order.

    For sequential uniform writes: the first-flushed SST contains the
    lowest-numbered keys, the second-flushed contains the next range, etc.
    → OCC ≈ 1.0  (attacker can fully recover insertion order)

    For Zipfian writes: hot keys are repeatedly overwritten, so late flushes
    can contain low-numbered hot keys that were rewritten recently.
    → OCC < 1.0  (insertion order is harder to recover)

    We use SST file number as a proxy for key range (lower file number =
    earlier compaction = lower key range for sequential workloads).
    """
    flush_events = lineage.get("flush_events", [])
    lg = lineage.get("lineage_graph", {})

    if len(flush_events) < 3:
        return None

    rows = []
    for fe in flush_events:
        snap_id = fe["snapshot_id"]
        for sst_name in fe["outputs"]:
            # Extract numeric part of SST filename (e.g. "000009.sst" → 9)
            try:
                file_num = int(sst_name.replace(".sst", ""))
            except ValueError:
                continue
            rows.append({"snap_id": snap_id, "file_num": file_num})

    if len(rows) < 3:
        return None

    # Creation order rank: which SST appeared earliest (by snapshot_id)
    creation_order = [r["snap_id"]  for r in rows]
    # Key-range proxy rank: lower SST file number ≈ earlier key range
    file_numbers   = [r["file_num"] for r in rows]

    rho = _pearson(_ranks(creation_order), _ranks(file_numbers))
    return round(rho, 4)


# ---------------------------------------------------------------------------
# ASR — Attack Success Rate
# ---------------------------------------------------------------------------

def compute_asr(series):
    """
    Binary classification accuracy for predicting "heavy" vs "light" SSTs.

    The attacker's rule: if a file's size is above the median → predict "heavy"
    (contains large values); below median → predict "light."

    Ground truth: for our 10/90 workload (every 10th write is 1000B, rest 20B),
    SSTs flushed during periods with more large-value writes will be larger.
    We use each SST's size relative to the cross-snapshot mean as the label:
      true "heavy" = size > global_mean_size  (more large values than average)
      true "light" = size ≤ global_mean_size

    ASR = fraction of files where attacker prediction matches true label.
    """
    all_sizes = []
    for pt in series:
        all_sizes.extend(pt["sst_sizes"])

    if len(all_sizes) < 4:
        return None

    global_mean   = statistics.mean(all_sizes)
    global_median = statistics.median(all_sizes)

    correct = 0
    total   = 0
    for pt in series:
        for size in pt["sst_sizes"]:
            predicted_heavy = size > global_median   # attacker's rule
            true_heavy      = size > global_mean     # ground truth proxy
            if predicted_heavy == true_heavy:
                correct += 1
            total += 1

    return round(correct / total, 4) if total > 0 else None


# ---------------------------------------------------------------------------
# Metadata Fingerprinting — key count estimation via SST file size
# ---------------------------------------------------------------------------

def key_count_estimates(series, key_len=8, val_len_mean=118):
    """
    Estimate the number of unique keys in each SST file from its size.

    Formula:  estimated_keys ≈ file_size_bytes / (key_len + val_len_mean + overhead)

    For our 10/90 workload: avg value = 0.1*1000 + 0.9*20 = 118B.
    key_len ≈ 8 bytes (len("user_N") for N up to 5 digits).
    RocksDB per-record overhead ≈ 8 bytes (sequence number + type flag).
    Total expected record size ≈ 134 bytes.

    If the attacker knows the key schema and value distribution, they can
    estimate how many keys each encrypted SST file contains.
    High variance in estimated key counts directly leaks the value-length
    distribution (Leakage Vector 3 / Metadata Fingerprinting).
    """
    record_size = key_len + val_len_mean + 8  # 8B = sequence + type overhead
    estimates   = []
    for pt in series:
        counts = [max(1, s // record_size) for s in pt["sst_sizes"]]
        estimates.append({
            "snapshot_id": pt["snapshot_id"],
            "estimated_key_counts": counts,
            "min": min(counts),
            "max": max(counts),
            "spread": max(counts) - min(counts),
        })
    return estimates


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_events():
    events = []
    with open(EVENT_LOG) as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def load_lineage():
    with open(LINEAGE_JSON) as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# Per-snapshot SST size series
# ---------------------------------------------------------------------------

def build_size_series(events):
    """
    Walk the event stream in order and maintain a running view of which SST
    files exist and their sizes at each snapshot.  Returns a list of dicts:
      { snapshot_id, sst_sizes: [bytes], event_type, l_sv, entropy }
    """
    current_sizes = {}   # filename → size_bytes
    series = []

    for ev in events:
        snap_id    = ev["snapshot_id"]
        file_sizes = ev.get("file_sizes", {})

        # Update our running view from the watcher's recorded sizes
        for f in ev.get("files_added", []):
            if f.endswith(".sst") and f in file_sizes:
                current_sizes[f] = file_sizes[f]
        for f in ev.get("files_removed", []):
            current_sizes.pop(f, None)
        for f, v in ev.get("files_grown", {}).items():
            if f.endswith(".sst"):
                current_sizes[f] = v["after"]

        sst_sizes = list(current_sizes.values())
        if not sst_sizes:
            continue

        series.append({
            "snapshot_id": snap_id,
            "event_type":  _classify_type(ev),
            "sst_count":   len(sst_sizes),
            "sst_sizes":   sst_sizes,
            "l_sv":        round(l_sv(sst_sizes), 4),
            "entropy":     round(structural_entropy(sst_sizes), 4),
        })

    return series


def _classify_type(ev):
    added_sst   = [f for f in ev.get("files_added",   []) if f.endswith(".sst")]
    removed_sst = [f for f in ev.get("files_removed", []) if f.endswith(".sst")]
    if removed_sst and added_sst:
        return "compaction"
    if added_sst:
        return "flush"
    grown_wal = [f for f in ev.get("files_grown", {}) if f.endswith(".log")]
    if grown_wal:
        return "wal_growth"
    return "other"


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def print_report(series, wal_result, lineage):
    print("=" * 65)
    print("PHASE 4: MITIGATION & DEFENSE")
    print("=" * 65)

    # --- Temporal profile ------------------------------------------------
    print("\n[1] Temporal L_sv Profile  (σ/μ of SST sizes over time)")
    print(f"    {'snap':>6}  {'type':<12}  {'#SST':>5}  {'L_sv':>8}  {'H_str':>8}")
    print("    " + "-" * 48)
    for pt in series:
        marker = " ◀ SPIKE" if pt["l_sv"] > 0.5 else ""
        print(f"    {pt['snapshot_id']:>6}  {pt['event_type']:<12}  "
              f"{pt['sst_count']:>5}  {pt['l_sv']:>8.4f}  "
              f"{pt['entropy']:>8.4f}{marker}")

    # --- Aggregate stats -------------------------------------------------
    lsv_vals = [pt["l_sv"] for pt in series]
    ent_vals = [pt["entropy"] for pt in series]
    comp_pts = [pt for pt in series if pt["event_type"] == "compaction"]
    flush_pts = [pt for pt in series if pt["event_type"] == "flush"]

    print(f"\n[2] L_sv Summary")
    print(f"    overall  — mean={statistics.mean(lsv_vals):.4f}  "
          f"max={max(lsv_vals):.4f}  min={min(lsv_vals):.4f}")
    if comp_pts:
        c_lsv = [pt["l_sv"] for pt in comp_pts]
        print(f"    during compaction   — mean={statistics.mean(c_lsv):.4f}  "
              f"max={max(c_lsv):.4f}")
    if flush_pts:
        f_lsv = [pt["l_sv"] for pt in flush_pts]
        print(f"    during flush        — mean={statistics.mean(f_lsv):.4f}  "
              f"max={max(f_lsv):.4f}")

    print(f"\n    Interpretation:")
    mean_lsv = statistics.mean(lsv_vals)
    if mean_lsv > 0.4:
        print(f"    ✗ HIGH LEAKAGE — L_sv={mean_lsv:.4f}  "
              "SST size variance is large; attacker can map key-density regions.")
    elif mean_lsv > 0.2:
        print(f"    ~ MODERATE LEAKAGE — L_sv={mean_lsv:.4f}")
    else:
        print(f"    ✓ LOW LEAKAGE — L_sv={mean_lsv:.4f}")

    # --- WAL bimodality --------------------------------------------------
    print(f"\n[3] WAL Delta Distribution  (Leakage Vector 1: value-length leakage)")
    if wal_result:
        print(f"    observations : {wal_result['n_deltas']}")
        print(f"    cluster LOW  : mean = {wal_result['mean_low']} bytes")
        print(f"    cluster HIGH : mean = {wal_result['mean_high']} bytes")
        print(f"    separation   : {wal_result['sep_ratio']}×")
        if wal_result["sep_ratio"] > 5.0:
            print(f"    ✗ STRONG bimodal signal — attacker recovers "
                  "even/odd key value-length pattern from WAL deltas alone.")
        elif wal_result["sep_ratio"] > 2.0:
            print(f"    ~ DETECTABLE bimodal signal.")
        else:
            print(f"    ✓ Clusters overlap — limited length leakage.")
    else:
        print("    (no WAL growth events recorded)")

    # --- Lineage stats ---------------------------------------------------
    compactions = lineage.get("compaction_events", [])
    flushes     = lineage.get("flush_events", [])
    lg          = lineage.get("lineage_graph", {})
    print(f"\n[4] Lineage Graph  (from Phase 2)")
    print(f"    flush events      : {len(flushes)}")
    print(f"    compaction events : {len(compactions)}")
    print(f"    SSTs in graph     : {len(lg)}")
    ratios = [e["overlap_ratio"] for e in compactions
              if e.get("overlap_ratio") is not None]
    if ratios:
        print(f"    overlap ratios    : mean={statistics.mean(ratios):.4f}  "
              f"min={min(ratios):.4f}  max={max(ratios):.4f}")
        print(f"    (ratio < 1.0 indicates key overlap → key-range distribution leaked)")

    # --- OCC ---------------------------------------------------------------
    occ = compute_occ(lineage)
    print(f"\n[5] OCC — Order-Correlation Coefficient (Spearman ρ)")
    if occ is not None:
        print(f"    ρ = {occ:.4f}")
        if occ > 0.8:
            print("    ✗ HIGH — attacker can recover insertion order with high accuracy.")
        elif occ > 0.5:
            print("    ~ MODERATE — partial order recovery possible.")
        else:
            print("    ✓ LOW — insertion order is well obfuscated.")
        print("    (1.0 = perfect recovery; 0.0 = random; negative = inverted order)")
    else:
        print("    (need ≥ 3 flush events to compute OCC)")

    # --- ASR ---------------------------------------------------------------
    asr = compute_asr(series)
    print(f"\n[6] ASR — Attack Success Rate (heavy vs light SST classification)")
    if asr is not None:
        print(f"    ASR = {asr:.4f}  ({asr*100:.1f}% of SST files correctly classified)")
        if asr > 0.8:
            print("    ✗ HIGH — attacker can reliably identify value-size patterns.")
        elif asr > 0.6:
            print("    ~ MODERATE — better than random guessing.")
        else:
            print("    ✓ LOW — near random (0.5 = coin flip baseline).")
    else:
        print("    (need ≥ 4 SST size observations)")

    # --- Metadata fingerprinting -------------------------------------------
    kc_estimates = key_count_estimates(series)
    print(f"\n[7] Metadata Fingerprinting — estimated key counts per SST")
    for kc in kc_estimates:
        spread = kc["spread"]
        marker = "  ◀ HIGH SPREAD" if spread > 100 else ""
        print(f"    snap #{kc['snapshot_id']:04d}  "
              f"min={kc['min']} keys  max={kc['max']} keys  "
              f"spread={spread}{marker}")
    if kc_estimates:
        all_spreads = [kc["spread"] for kc in kc_estimates]
        mean_spread = statistics.mean(all_spreads)
        print(f"    mean spread = {mean_spread:.1f} keys")
        print("    (high spread = attacker can distinguish key density per region)")

    print("\n" + "=" * 65)
    return occ, asr, kc_estimates


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    for path, label in [(EVENT_LOG, "events.jsonl"), (LINEAGE_JSON, "lineage.json")]:
        if not os.path.exists(path):
            print(f"[!] {label} not found at {path}")
            print("    Run watcher.py + leakage_test, then analyzer.py first.")
            return

    events  = load_events()
    lineage = load_lineage()

    print(f"[*] Loaded {len(events)} events\n")

    series     = build_size_series(events)
    wal_events = lineage.get("wal_growth_log", [])
    wal_result = wal_bimodality(wal_events)

    occ, asr, kc_estimates = print_report(series, wal_result, lineage)

    out = os.path.join(SNAPSHOT_BASE_DIR, "phase4_results.json")
    with open(out, "w") as f:
        json.dump({
            "series":              series,
            "wal_analysis":        wal_result,
            "occ":                 occ,
            "asr":                 asr,
            "key_count_estimates": kc_estimates,
        }, f, indent=2)
    print(f"[*] Results saved to {out}")


if __name__ == "__main__":
    main()
