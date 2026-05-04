#!/bin/bash
# =============================================================
# run_all.sh — Full reproduction script
#
# Runs all four phases in sequence and produces all results.
# Each phase starts the watcher in the background, runs the
# workload, stops the watcher, and runs the analyzer.
#
# Usage:
#   chmod +x run_all.sh
#   ./run_all.sh
#
# Total runtime: approximately 15–20 minutes.
# Results are saved in snapshots_p1/ through snapshots_p4/.
# =============================================================

set -e  # stop on any error

echo "============================================================"
echo " LSM-tree Structural Leakage — Full Reproduction Script"
echo "============================================================"
echo ""

# ---- Step 0: Build ----
echo "[*] Building all binaries..."
make clean
make all
echo "[+] Build complete."
echo ""

# ---- Phase 1 ----
echo "============================================================"
echo " PHASE 1: Environment & Snapshotter"
echo "============================================================"
python3 watcher.py ./data_p1 ./snapshots_p1 &
WATCHER_PID=$!
echo "[*] Watcher started (PID $WATCHER_PID)"
./phase1_leakage
sleep 1
kill $WATCHER_PID 2>/dev/null
wait $WATCHER_PID 2>/dev/null
echo "[*] Running Phase 1 analyzer..."
python3 phase1_analyzer.py
echo ""

# ---- Phase 2 ----
echo "============================================================"
echo " PHASE 2: Structural Inference Engine"
echo "============================================================"
python3 watcher.py ./data_p2 ./snapshots_p2 &
WATCHER_PID=$!
echo "[*] Watcher started (PID $WATCHER_PID)"
./phase2_leakage
sleep 1
kill $WATCHER_PID 2>/dev/null
wait $WATCHER_PID 2>/dev/null
echo "[*] Running Phase 2 analyzer..."
python3 phase2_analyzer.py
echo ""

# ---- Phase 3 (uniform) ----
echo "============================================================"
echo " PHASE 3: Adversarial Evaluation (uniform workload)"
echo "============================================================"
python3 watcher.py ./data_p3 ./snapshots_p3 &
WATCHER_PID=$!
echo "[*] Watcher started (PID $WATCHER_PID)"
./phase3_leakage uniform
sleep 1
kill $WATCHER_PID 2>/dev/null
wait $WATCHER_PID 2>/dev/null
echo "[*] Running Phase 3 analyzer..."
python3 phase3_analyzer.py
echo ""

# ---- Phase 4 (padding) ----
echo "============================================================"
echo " PHASE 4: Mitigation — Padding Defense"
echo "============================================================"
python3 watcher.py ./data_p4 ./snapshots_p4 &
WATCHER_PID=$!
echo "[*] Watcher started (PID $WATCHER_PID)"
./phase4_leakage padding
sleep 1
kill $WATCHER_PID 2>/dev/null
wait $WATCHER_PID 2>/dev/null
echo "[*] Running Phase 4 analyzer..."
python3 phase4_analyzer.py
echo ""

# ---- Summary ----
echo "============================================================"
echo " ALL PHASES COMPLETE"
echo "============================================================"
echo ""
echo "Result files:"
echo "  snapshots_p1/                       Phase 1 snapshots"
echo "  snapshots_p2/lineage_p2.json        Phase 2 lineage graph"
echo "  snapshots_p3/phase3_results.json    Phase 3 leakage metrics"
echo "  snapshots_p4/phase4_results.json    Phase 4 defense evaluation"
echo ""
echo "To view a specific result:"
echo "  python3 -c \"import json; d=json.load(open('snapshots_p3/phase3_results.json')); print(d['asr'], d['occ'])\""
