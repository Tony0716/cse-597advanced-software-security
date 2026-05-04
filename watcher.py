"""
StorageWatcher — monitors a RocksDB data directory and saves a snapshot
every time any file is added, removed, or grows in size.

Usage:
    python3 watcher.py <data_dir> <snapshot_dir>

Example (Phase 1):
    python3 watcher.py ./data_p1 ./snapshots_p1
"""

import os
import sys
import shutil
import time
import json
from datetime import datetime

DATA_DIR          = sys.argv[1] if len(sys.argv) > 1 else "./data"
SNAPSHOT_BASE_DIR = sys.argv[2] if len(sys.argv) > 2 else "./snapshots"
EVENT_LOG         = os.path.join(SNAPSHOT_BASE_DIR, "events.jsonl")


def file_state(data_dir):
    """Return {filename: size_bytes} for every regular file in data_dir."""
    state = {}
    if not os.path.exists(data_dir):
        return state
    for name in os.listdir(data_dir):
        path = os.path.join(data_dir, name)
        if os.path.isfile(path):
            state[name] = os.path.getsize(path)
    return state


def make_snapshot(snapshot_id, added, removed, grown, current_state):
    """Copy data_dir and write a _manifest.json sidecar describing the diff."""
    timestamp = datetime.now().strftime("%H-%M-%S-%f")
    snap_dir  = os.path.join(SNAPSHOT_BASE_DIR, f"snap_{snapshot_id:04d}_{timestamp}")
    shutil.copytree(DATA_DIR, snap_dir)

    manifest = {
        "snapshot_id":  snapshot_id,
        "timestamp":    timestamp,
        "files_added":  added,
        "files_removed": removed,
        "files_grown":  grown,   # {name: {before, after}} — key for WAL leakage
        "file_sizes":   current_state,
    }
    with open(os.path.join(snap_dir, "_manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)

    with open(EVENT_LOG, "a") as f:
        f.write(json.dumps({"snap_dir": snap_dir, **manifest}) + "\n")

    return snap_dir


def monitor():
    print(f"[*] StorageWatcher started")
    print(f"    Watching : {DATA_DIR}")
    print(f"    Snapshots: {SNAPSHOT_BASE_DIR}")
    print("[*] Press Ctrl+C to stop\n")

    last_state     = {}
    snapshot_count = 0

    try:
        while True:
            if not os.path.exists(DATA_DIR):
                time.sleep(0.3)
                continue

            current_state = file_state(DATA_DIR)
            last_names    = set(last_state)
            curr_names    = set(current_state)

            added   = list(curr_names - last_names)
            removed = list(last_names - curr_names)
            grown   = {
                name: {"before": last_state[name], "after": current_state[name]}
                for name in curr_names & last_names
                if current_state[name] != last_state[name]
            }

            if added or removed or grown:
                snapshot_count += 1
                path = make_snapshot(snapshot_count, added, removed,
                                     grown, current_state)
                print(f"[+] snap #{snapshot_count:04d} | "
                      f"+{len(added)} files  -{len(removed)} files  "
                      f"~{len(grown)} resized")
                for f in added:
                    size = current_state.get(f, 0)
                    print(f"      ADD  {f:<25}  {size:>8} bytes")
                for f in removed:
                    print(f"      DEL  {f}")
                for name, sizes in grown.items():
                    delta = sizes["after"] - sizes["before"]
                    print(f"      GROW {name:<25}  +{delta} bytes"
                          f"  ({sizes['before']} -> {sizes['after']})")
                last_state = current_state

            time.sleep(0.3)

    except KeyboardInterrupt:
        print(f"\n[*] Watcher stopped.  {snapshot_count} snapshots saved to"
              f" {SNAPSHOT_BASE_DIR}/")


if __name__ == "__main__":
    os.makedirs(SNAPSHOT_BASE_DIR, exist_ok=True)
    monitor()
