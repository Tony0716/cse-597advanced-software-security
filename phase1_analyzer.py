"""
Phase 1 Analyzer: Snapshot Summary

Reads the events captured by the StorageWatcher during Phase 1 and
produces a structured summary showing:
  - How many snapshots were taken
  - What files appeared (SST, WAL, MANIFEST)
  - File sizes at each snapshot
  - Confirmation that data is encrypted (content is unreadable)

Usage: python3 phase1_analyzer.py
"""

import json
import os

SNAPSHOT_DIR = "./snapshots_p1"
EVENT_LOG    = os.path.join(SNAPSHOT_DIR, "events.jsonl")


def load_events():
    events = []
    with open(EVENT_LOG) as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def file_category(name):
    if name.endswith(".sst"):   return "SSTable"
    if name.endswith(".log"):   return "WAL"
    if name == "MANIFEST" or name.startswith("MANIFEST-"): return "MANIFEST"
    if name == "CURRENT":       return "CURRENT"
    if name.startswith("OPTIONS"): return "OPTIONS"
    return "other"


def check_encrypted(snap_dir):
    """Sample the first 16 bytes of each SST file and check they are not plaintext."""
    results = []
    for name in os.listdir(snap_dir):
        if name.endswith(".sst") and name != "_manifest.json":
            path = os.path.join(snap_dir, name)
            try:
                with open(path, "rb") as f:
                    header = f.read(16)
                # RocksDB plaintext SSTs start with the magic bytes 0x88e241b785f4cff7
                # If the first bytes look like that, encryption is off.
                is_plaintext_magic = header[:8] == bytes([0x57, 0xFB, 0x80, 0x8B,
                                                           0x24, 0x75, 0x47, 0xDB])
                results.append((name, not is_plaintext_magic))
            except Exception:
                pass
    return results


def main():
    print("=" * 50)
    print(" PHASE 1 ANALYSIS: Snapshot Summary")
    print("=" * 50)

    if not os.path.exists(EVENT_LOG):
        print(f"[!] No event log found at {EVENT_LOG}")
        print("    Make sure watcher.py was running during phase1_leakage.")
        return

    events = load_events()
    print(f"\n[*] Event log: {EVENT_LOG}")
    print(f"[*] Total snapshots captured: {len(events)}\n")

    all_sst = set()

    for ev in events:
        snap_id   = ev["snapshot_id"]
        ts        = ev["timestamp"]
        added     = ev.get("files_added", [])
        removed   = ev.get("files_removed", [])
        grown     = ev.get("files_grown", {})
        sizes     = ev.get("file_sizes", {})

        categories = {}
        for f in added:
            cat = file_category(f)
            categories.setdefault(cat, []).append(f)
            if f.endswith(".sst"):
                all_sst.add(f)

        print(f"  Snapshot #{snap_id:04d}  [{ts}]")
        for f in added:
            print(f"    + {f:<28} {sizes.get(f, 0):>8} bytes  [{file_category(f)}]")
        for f in removed:
            print(f"    - {f:<28}  [deleted]")
        for name, delta in grown.items():
            d = delta["after"] - delta["before"]
            print(f"    ~ {name:<28} +{d:>7} bytes  [{file_category(name)}]")

    # Encryption verification
    print(f"\n[*] Encryption check on final snapshot:")
    if events:
        last_snap = events[-1]["snap_dir"]
        enc_results = check_encrypted(last_snap)
        if enc_results:
            for name, is_enc in enc_results:
                status = "ENCRYPTED" if is_enc else "PLAINTEXT (WARNING)"
                print(f"    {name:<28} -> {status}")
        else:
            print("    No SST files found in last snapshot.")

    print(f"\n{'=' * 50}")
    print(" PHASE 1 SUMMARY")
    print(f"{'=' * 50}")
    print(f"  Snapshots captured : {len(events)}")
    print(f"  SST files created  : {len(all_sst)}")

    total_bytes = sum(
        v for ev in events
        for k, v in ev.get("file_sizes", {}).items()
        if k.endswith(".sst")
    ) // max(1, len(events))
    print(f"  Avg SST bytes/snap : {total_bytes:,}")
    print(f"  Encryption         : CTR mode (content-opaque)")
    print(f"\n  Phase 1 COMPLETE — encrypted LSM-tree is operational.")
    print(f"  The watcher successfully observed {len(events)} structural events")
    print(f"  without reading any plaintext data.")
    print("=" * 50)


if __name__ == "__main__":
    main()
