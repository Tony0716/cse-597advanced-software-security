"""
Phase 2 Analyzer: Structural Inference Engine

Consumes the event log from Phase 2 and reconstructs the SST lineage
graph — the parent-child relationships between SSTable files — without
decrypting any file content.

Outputs:
  - Per-event classification (flush / compaction / WAL growth)
  - Full lineage tree printed in ASCII
  - Compaction size ratios (proxy for key-range overlap)
  - lineage_p2.json saved to snapshots_p2/

Usage: python3 phase2_analyzer.py
"""

import json
import os

SNAPSHOT_DIR = "./snapshots_p2"
EVENT_LOG    = os.path.join(SNAPSHOT_DIR, "events.jsonl")
OUTPUT_JSON  = os.path.join(SNAPSHOT_DIR, "lineage_p2.json")


def load_events():
    events = []
    with open(EVENT_LOG) as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def classify(ev):
    added   = [f for f in ev.get("files_added",   []) if f.endswith(".sst")]
    removed = [f for f in ev.get("files_removed", []) if f.endswith(".sst")]
    grown_wal = {f: v for f, v in ev.get("files_grown", {}).items()
                 if f.endswith(".log")}
    if removed and added:   return "compaction", added, removed, grown_wal
    if added:               return "flush",      added, removed, grown_wal
    if grown_wal:           return "wal_growth", added, removed, grown_wal
    return "other", added, removed, grown_wal


def size_ratio(inputs, outputs, sizes):
    total_in  = sum(sizes.get(f, 0) for f in inputs)
    total_out = sum(sizes.get(f, 0) for f in outputs)
    if total_in == 0:
        return None
    return round(total_out / total_in, 4)


def print_tree(lineage_graph):
    """Print the lineage graph as an indented ASCII tree."""
    children = {}
    roots    = []
    for child, info in lineage_graph.items():
        parents = info["parents"]
        if parents == ["<memtable>"]:
            roots.append(child)
        else:
            for p in parents:
                children.setdefault(p, []).append(child)

    visited = set()

    def walk(node, prefix="", is_last=True):
        if node in visited:
            return
        visited.add(node)
        connector = "└─► " if is_last else "├─► "
        info = lineage_graph.get(node, {})
        size_kb = info.get("output_size_kb", "?")
        ratio   = info.get("overlap_ratio")
        ratio_s = f"  ratio={ratio}" if ratio is not None else ""
        print(f"{prefix}{connector}{node}  ({size_kb} KB){ratio_s}")
        kids = children.get(node, [])
        for i, kid in enumerate(kids):
            ext = "    " if is_last else "│   "
            walk(kid, prefix + ext, i == len(kids) - 1)

    print("\n  SST Lineage Tree (recovered without decryption):")
    print("  " + "-" * 50)
    print("  <memtable>")
    for i, root in enumerate(sorted(roots)):
        walk(root, "  ", i == len(roots) - 1)


def main():
    print("=" * 55)
    print(" PHASE 2 ANALYSIS: Structural Inference Engine")
    print("=" * 55)

    if not os.path.exists(EVENT_LOG):
        print(f"[!] No event log at {EVENT_LOG}")
        print("    Run: python3 watcher.py ./data_p2 ./snapshots_p2")
        print("    alongside: ./phase2_leakage")
        return

    events = load_events()
    print(f"\n[*] Loaded {len(events)} events from {EVENT_LOG}\n")

    lineage_graph     = {}
    compaction_events = []
    flush_events      = []
    wal_events        = []

    for ev in events:
        snap_id  = ev["snapshot_id"]
        sizes    = ev.get("file_sizes", {})
        etype, added, removed, grown_wal = classify(ev)

        if etype == "compaction":
            ratio = size_ratio(removed, added, sizes)
            out_kb = sum(sizes.get(f, 0) for f in added) // 1024
            for child in added:
                lineage_graph[child] = {
                    "parents":       removed,
                    "snapshot_id":   snap_id,
                    "overlap_ratio": ratio,
                    "output_size_kb": sizes.get(child, 0) // 1024,
                }
            compaction_events.append({
                "snapshot_id":   snap_id,
                "inputs":        removed,
                "outputs":       added,
                "overlap_ratio": ratio,
            })
            ratio_s = f"  overlap_ratio={ratio}" if ratio else ""
            print(f"  [COMPACTION] snap #{snap_id:04d}  "
                  f"{removed} -> {added}{ratio_s}")

        elif etype == "flush":
            out_kb = sum(sizes.get(f, 0) for f in added) // 1024
            for child in added:
                lineage_graph[child] = {
                    "parents":        ["<memtable>"],
                    "snapshot_id":    snap_id,
                    "overlap_ratio":  None,
                    "output_size_kb": sizes.get(child, 0) // 1024,
                }
            flush_events.append({
                "snapshot_id": snap_id,
                "outputs":     added,
                "total_kb":    out_kb,
            })
            print(f"  [FLUSH]      snap #{snap_id:04d}  "
                  f"<memtable> -> {added}  ({out_kb} KB)")

        elif etype == "wal_growth":
            for fname, v in grown_wal.items():
                delta = v["after"] - v["before"]
                wal_events.append({
                    "snapshot_id": snap_id,
                    "file": fname,
                    "delta": delta,
                })
                print(f"  [WAL GROWTH] snap #{snap_id:04d}  "
                      f"{fname}  +{delta} bytes")

    print_tree(lineage_graph)

    # Save results
    result = {
        "lineage_graph":      lineage_graph,
        "compaction_events":  compaction_events,
        "flush_events":       flush_events,
        "wal_growth_log":     wal_events,
    }
    with open(OUTPUT_JSON, "w") as f:
        json.dump(result, f, indent=2)

    print(f"\n{'=' * 55}")
    print(" PHASE 2 SUMMARY")
    print(f"{'=' * 55}")
    print(f"  Flush events      : {len(flush_events)}")
    print(f"  Compaction events : {len(compaction_events)}")
    print(f"  SSTs in graph     : {len(lineage_graph)}")
    print(f"  WAL growth events : {len(wal_events)}")

    ratios = [e["overlap_ratio"] for e in compaction_events
              if e.get("overlap_ratio") is not None]
    if ratios:
        import statistics
        print(f"  Overlap ratio     : mean={statistics.mean(ratios):.4f}  "
              f"min={min(ratios):.4f}  max={max(ratios):.4f}")
        print("  (ratio < 1.0 = key overlap detected -> keyspace distribution leaked)")

    print(f"\n  Lineage graph saved to: {OUTPUT_JSON}")
    print(f"\n  Phase 2 COMPLETE — SST lineage recovered from encrypted disk.")
    print("=" * 55)


if __name__ == "__main__":
    main()
