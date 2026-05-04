"""
Phase 2: Structural Inference Engine
Consumes watcher output (events.jsonl + per-snapshot _manifest.json) and builds:
  - A lineage graph: {child_sst: [parent_ssts]}
  - A WAL growth log: [(snapshot_id, filename, delta_bytes)]
  - A compaction event list with size-ratio overlap estimates
"""

import json
import os


SNAPSHOT_BASE_DIR = "./snapshots"
EVENT_LOG = os.path.join(SNAPSHOT_BASE_DIR, "events.jsonl")


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_events(event_log_path=EVENT_LOG):
    """Load the ordered event stream produced by watcher.py."""
    events = []
    with open(event_log_path) as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def load_manifest(snap_dir):
    """Read the _manifest.json sidecar written by watcher.py."""
    path = os.path.join(snap_dir, "_manifest.json")
    if not os.path.exists(path):
        return None
    with open(path) as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# Event classification
# ---------------------------------------------------------------------------

def classify_event(event):
    """
    Distinguish event types based on the diff recorded by the watcher.

    flush:      new .sst files appeared, no .sst files removed
                (MemTable written to L0)
    compaction: some .sst files removed AND new .sst files appeared
                (Lx files merged into Lx+1)
    wal_growth: existing .log file grew in size
                (key-value pair appended — Leakage Vector 1)
    other:      MANIFEST / OPTIONS / CURRENT changes with no SST movement
    """
    added_sst   = [f for f in event.get("files_added", [])   if f.endswith(".sst")]
    removed_sst = [f for f in event.get("files_removed", []) if f.endswith(".sst")]
    grown_wal   = {f: v for f, v in event.get("files_grown", {}).items()
                   if f.endswith(".log")}

    if removed_sst and added_sst:
        return "compaction", added_sst, removed_sst, grown_wal
    elif added_sst and not removed_sst:
        return "flush", added_sst, removed_sst, grown_wal
    elif grown_wal:
        return "wal_growth", added_sst, removed_sst, grown_wal
    else:
        return "other", added_sst, removed_sst, grown_wal


# ---------------------------------------------------------------------------
# Overlap inference
# ---------------------------------------------------------------------------

def size_overlap_ratio(input_sizes, output_sizes):
    """
    Proxy metric for key-range overlap.

    Ratio = total_output_bytes / total_input_bytes.
    - Ratio ≈ 1.0  → little deduplication, inputs had distinct key ranges
    - Ratio < 1.0  → significant key overlap (updates/deletes collapsed)

    For uniform-key research workloads (no overwrites), ratio should be ~1.0.
    Deviations indicate internal RocksDB overhead (metadata, Bloom filters).
    """
    total_in  = sum(input_sizes)
    total_out = sum(output_sizes)
    if total_in == 0:
        return None
    return round(total_out / total_in, 4)


# ---------------------------------------------------------------------------
# Core analysis
# ---------------------------------------------------------------------------

def analyze(events):
    """
    Walk the event stream and build:
      lineage_graph  : {child_sst_name: {"parents": [...], "snapshot_id": int,
                                         "overlap_ratio": float}}
      wal_growth_log : [{"snapshot_id": int, "file": str,
                         "before": int, "after": int, "delta": int}]
      compaction_events / flush_events: summary lists
    """
    lineage_graph   = {}
    wal_growth_log  = []
    compaction_events = []
    flush_events      = []

    for event in events:
        snap_dir     = event.get("snap_dir", "")
        snap_id      = event.get("snapshot_id", -1)
        file_sizes   = event.get("file_sizes", {})
        event_type, added_sst, removed_sst, grown_wal = classify_event(event)

        # --- Compaction: N input SSTables → M output SSTables ---------------
        if event_type == "compaction":
            input_sizes  = [file_sizes.get(f, 0) for f in removed_sst]
            output_sizes = [file_sizes.get(f, 0) for f in added_sst]
            ratio        = size_overlap_ratio(input_sizes, output_sizes)

            for child in added_sst:
                lineage_graph[child] = {
                    "parents":       removed_sst,
                    "snapshot_id":   snap_id,
                    "overlap_ratio": ratio,
                    "input_size_kb":  sum(input_sizes)  // 1024,
                    "output_size_kb": sum(output_sizes) // 1024,
                }

            compaction_events.append({
                "snapshot_id":   snap_id,
                "inputs":        removed_sst,
                "outputs":       added_sst,
                "overlap_ratio": ratio,
            })

            print(f"[C] snap #{snap_id:04d}  COMPACTION  "
                  f"{removed_sst} → {added_sst}  "
                  f"overlap_ratio={ratio}")

        # --- Flush: MemTable → new L0 SSTable --------------------------------
        elif event_type == "flush":
            output_sizes = [file_sizes.get(f, 0) for f in added_sst]

            for child in added_sst:
                lineage_graph[child] = {
                    "parents":       ["<memtable>"],
                    "snapshot_id":   snap_id,
                    "overlap_ratio": None,
                    "output_size_kb": sum(output_sizes) // 1024,
                }

            flush_events.append({
                "snapshot_id": snap_id,
                "outputs":     added_sst,
                "total_kb":    sum(output_sizes) // 1024,
            })

            print(f"[F] snap #{snap_id:04d}  FLUSH       "
                  f"<memtable> → {added_sst}  "
                  f"({sum(output_sizes) // 1024} KB)")

        # --- WAL growth: reveals key-value byte lengths ----------------------
        elif event_type == "wal_growth":
            for fname, sizes in grown_wal.items():
                delta = sizes["after"] - sizes["before"]
                wal_growth_log.append({
                    "snapshot_id": snap_id,
                    "file":        fname,
                    "before":      sizes["before"],
                    "after":       sizes["after"],
                    "delta":       delta,
                })
                print(f"[W] snap #{snap_id:04d}  WAL GROWTH  "
                      f"{fname}: +{delta} bytes  "
                      f"(cumulative {sizes['after']} bytes)")

    return {
        "lineage_graph":      lineage_graph,
        "wal_growth_log":     wal_growth_log,
        "compaction_events":  compaction_events,
        "flush_events":       flush_events,
    }


# ---------------------------------------------------------------------------
# Summary report
# ---------------------------------------------------------------------------

def print_summary(result):
    lg  = result["lineage_graph"]
    wal = result["wal_growth_log"]
    ce  = result["compaction_events"]
    fe  = result["flush_events"]

    print("\n" + "=" * 60)
    print("PHASE 2 SUMMARY")
    print("=" * 60)
    print(f"  Flush events:       {len(fe)}")
    print(f"  Compaction events:  {len(ce)}")
    print(f"  SSTs in lineage:    {len(lg)}")
    print(f"  WAL growth events:  {len(wal)}")

    if wal:
        deltas = [e["delta"] for e in wal]
        print(f"\n  WAL delta bytes — min={min(deltas)}  max={max(deltas)}  "
              f"mean={sum(deltas)/len(deltas):.1f}")
        print("  (non-uniform distribution here = key-length variance leakage)")

    if ce:
        ratios = [e["overlap_ratio"] for e in ce if e["overlap_ratio"] is not None]
        if ratios:
            print(f"\n  Compaction overlap ratios — "
                  f"min={min(ratios)}  max={max(ratios)}  "
                  f"mean={sum(ratios)/len(ratios):.4f}")
            print("  (ratio < 1.0 = key overlap; ratio spread = keyspace skew leakage)")

    print("\n  Lineage graph (child → parents):")
    for child, info in lg.items():
        ratio_str = (f"  overlap={info['overlap_ratio']}"
                     if info.get("overlap_ratio") is not None else "")
        print(f"    {child} ← {info['parents']}{ratio_str}")


def save_results(result, out_path="./snapshots/lineage.json"):
    with open(out_path, "w") as f:
        json.dump(result, f, indent=2)
    print(f"\n[*] Full results saved to {out_path}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    if not os.path.exists(EVENT_LOG):
        print(f"[!] Event log not found: {EVENT_LOG}")
        print("    Run watcher.py alongside leakage_test first.")
        return

    events = load_events()
    print(f"[*] Loaded {len(events)} events from {EVENT_LOG}\n")

    result = analyze(events)
    print_summary(result)
    save_results(result)


if __name__ == "__main__":
    main()
