# LSM-tree Structural Leakage Research Artifact

This repository contains the full artifact for the paper:
**"Structural Leakage in LSM-tree Based Encrypted Databases"**

The project proves that an attacker who can observe encrypted disk snapshots
of a RocksDB database can infer information about the stored data — such as
value-length distributions and key density — without decrypting anything.
It also evaluates two defenses: fixed-length padding and stochastic compaction.

---

## Reproduce Everything in One Command

After completing the environment setup in Part 1 below, run:

```bash
chmod +x run_all.sh
./run_all.sh
```

This script runs all four phases automatically (build → watcher → workload → analyzer)
and saves all results to `snapshots_p1/` through `snapshots_p4/`.
Total runtime: approximately 15–20 minutes.

---

## Report Claims → Artifact Mapping

| Report Claim | How to Reproduce | Output Location |
|---|---|---|
| SST lineage graph recovered without decryption | `./run_all.sh` or run Phase 2 manually | Printed by `phase2_analyzer.py`; saved to `snapshots_p2/lineage_p2.json` |
| L_sv reaches 0.29–0.32 during compaction events | Run Phase 3 uniform, check analyzer output | `snapshots_p3/phase3_results.json` → `series[*].l_sv` |
| ASR = 62.2% (above 50% random baseline) | Run Phase 3 uniform, check analyzer output | `snapshots_p3/phase3_results.json` → `asr` |
| WAL bimodality separation ratio ~25.5× | Run Phase 3, see WAL section of analyzer | Printed by `phase3_analyzer.py` → section [2] |
| Metadata fingerprint spread of ~462 keys | Run Phase 3, see section [5] of analyzer | Printed by `phase3_analyzer.py` → section [5] |
| Padding eliminates Vector 1 (WAL sep ratio → 1.0×) | Run Phase 4 padding, check comparison table | `snapshots_p4/phase4_results.json` → printed by `phase4_analyzer.py` |
| Padding eliminates Vector 3 (L_sv → ~0.02) | Run Phase 4 padding, check comparison table | `snapshots_p4/phase4_results.json` → `series[*].l_sv` |
| Stochastic compaction reduces OCC | Run Phase 4 stochastic, compare OCC to Phase 3 | `snapshots_p4/phase4_results.json` → `occ` |
| Storage overhead of padding is ~7× | Run Phase 4 padding, see binary output | Printed by `phase4_leakage` at end of run |

---

## Part 1 — Environment Setup

### 1.1 Tested Platform

The experiments were conducted and validated on **Ubuntu 20.04 / 22.04 (SEED VM)**.
All commands below assume this environment.

---

### 1.2 Install System Dependencies

Install the required libraries for RocksDB compilation and the OpenSSL encryption layer:

```bash
sudo apt update
sudo apt install -y build-essential libgflags-dev libsnappy-dev \
                    zlib1g-dev libbz2-dev liblz4-dev libzstd-dev \
                    libssl-dev python3 python3-pip
```

> `libssl-dev` is mandatory. The project uses RocksDB's CTR encryption provider
> which requires OpenSSL at compile time.

---

### 1.3 Install RocksDB

The project is built against **RocksDB v9.1.1**. Follow these steps to compile
the static library from source. This takes approximately 10–20 minutes.

**Step 1 — Clone and check out the correct version:**
```bash
cd ~
git clone https://github.com/facebook/rocksdb.git
cd rocksdb
git checkout v9.1.1
```

**Step 2 — Compile the static library with SSL support:**
```bash
export WITH_SSL=1
make -j$(nproc) static_lib
```

**Step 3 — Verify the library was created:**
```bash
ls ~/rocksdb/librocksdb.a
```
You should see `~/rocksdb/librocksdb.a`. If this file exists, RocksDB is ready.

---

### 1.4 Configure the Project Makefile

Open `Makefile` and check that `ROCKSDB_DIR` points to your RocksDB installation:

```makefile
ROCKSDB_DIR = /home/seed/rocksdb
```

If you cloned RocksDB to a different path, update this line accordingly.

> **Note:** The default Makefile points to `~/rocksdb/build/librocksdb.a`.
> If you compiled with `make static_lib` (as above), the library is at
> `~/rocksdb/librocksdb.a`. Update `LIB_PATH` in the Makefile if needed:
> ```makefile
> LIB_PATH = $(ROCKSDB_DIR)/librocksdb.a
> ```

---

### 1.5 Build the Project

Navigate to the project directory and compile all four phase binaries:

```bash
cd ~/lsm_leak_project
make clean
make all
```

You should see four binaries created:
```
phase1_leakage
phase2_leakage
phase3_leakage
phase4_leakage
```

If the build fails, run `make check` to verify the library path is correct:
```bash
make check
```

---

## Part 2 — How to Run Each Phase

> **Important:** Each phase requires **two terminals open at the same time.**
> Always start **Terminal 1 first**, then open Terminal 2.
> When Terminal 2 finishes, press `Ctrl+C` in Terminal 1 to stop the watcher,
> then run the analyzer script in Terminal 2.

---

### Phase 1 — Environment & Snapshotter

**Goal:** Confirm RocksDB with CTR encryption works and the watcher can
capture encrypted file creation events.

**Terminal 1** — start the watcher:
```bash
python3 watcher.py ./data_p1 ./snapshots_p1
```
Leave this running. You will see `[*] StorageWatcher started` printed.

**Terminal 2** — run the workload:
```bash
./phase1_leakage
```
Wait until it prints `[+] Done.` and exits on its own.

**Terminal 1** — stop the watcher:
```
Press Ctrl+C
```

**Terminal 2** — run the analyzer:
```bash
python3 phase1_analyzer.py
```

**Expected output:** Total snapshots captured, SST file names and sizes,
and a confirmation that the files contain ciphertext (not readable plaintext).

---

### Phase 2 — Structural Inference Engine

**Goal:** Force many flush and compaction events, then recover the full
SST lineage graph without reading any file content.

**Terminal 1** — start the watcher:
```bash
python3 watcher.py ./data_p2 ./snapshots_p2
```

**Terminal 2** — run the workload:
```bash
./phase2_leakage
```
Wait until it prints `[+] Done.` and exits.

**Terminal 1** — stop the watcher:
```
Press Ctrl+C
```

**Terminal 2** — run the analyzer:
```bash
python3 phase2_analyzer.py
```

**Expected output:** A list of `[FLUSH]` and `[COMPACTION]` events, followed
by an ASCII lineage tree showing which SST files evolved from which other files,
and a summary with flush count, compaction count, and total SSTs in the graph.

---

### Phase 3 — Adversarial Evaluation (Uniform Mode)

**Goal:** Measure structural leakage using five metrics on a sequential
write workload with a 10/90 large/small value distribution.

**Terminal 1** — start the watcher:
```bash
python3 watcher.py ./data_p3 ./snapshots_p3
```

**Terminal 2** — run the workload:
```bash
./phase3_leakage uniform
```
Wait until it prints `[+] Done.` and exits.

**Terminal 1** — stop the watcher:
```
Press Ctrl+C
```

**Terminal 2** — run the analyzer:
```bash
python3 phase3_analyzer.py
```

**Expected output:** L_sv table over time, WAL bimodality score (~25.5× expected),
OCC (Spearman ρ ~1.0 for uniform keys), ASR above the 0.50 random baseline,
and metadata fingerprinting key-count spread.

---

### Phase 3 — Adversarial Evaluation (Zipfian Mode)

**Goal:** Same leakage metrics but with a skewed hot-key workload.
Hot keys are rewritten frequently — expected to produce higher L_sv
and lower OCC than uniform mode.

First clean the Phase 3 data from the previous run:
```bash
rm -rf data_p3 snapshots_p3
```

**Terminal 1** — start the watcher:
```bash
python3 watcher.py ./data_p3 ./snapshots_p3
```

**Terminal 2** — run the workload:
```bash
./phase3_leakage zipfian
```
Wait until it prints `[+] Done.` and exits.

**Terminal 1** — stop the watcher:
```
Press Ctrl+C
```

**Terminal 2** — run the analyzer:
```bash
python3 phase3_analyzer.py
```

**Expected output:** Higher mean L_sv and lower OCC compared to uniform mode,
showing that skewed workloads produce stronger leakage signals.

---

### Phase 4 — Mitigation: Padding Defense

**Goal:** Run the same 10/90 workload with fixed-length value padding (1,024 bytes)
and compare leakage metrics against the Phase 3 undefended baseline.

> Run Phase 3 (uniform) **before** this step so that
> `snapshots_p3/phase3_results.json` exists.
> The Phase 4 analyzer loads it as the undefended baseline for comparison.

**Terminal 1** — start the watcher:
```bash
python3 watcher.py ./data_p4 ./snapshots_p4
```

**Terminal 2** — run the workload:
```bash
./phase4_leakage padding
```
Wait until it prints `[+] Done.` and exits.

**Terminal 1** — stop the watcher:
```
Press Ctrl+C
```

**Terminal 2** — run the analyzer:
```bash
python3 phase4_analyzer.py
```

**Expected output:** A before/after comparison table. WAL sep ratio should drop
to ~1.0× (ELIMINATED). Mean L_sv should drop to ~0.02 (ELIMINATED).
Storage overhead is ~7× larger than the undefended baseline.

---

### Phase 4 — Mitigation: Stochastic Compaction Defense

**Goal:** Run the Zipfian workload with random extra flushes injected to
obfuscate the SST key-range structure, partially mitigating Vector 2.

First clean the Phase 4 data:
```bash
rm -rf data_p4 snapshots_p4
```

**Terminal 1** — start the watcher:
```bash
python3 watcher.py ./data_p4 ./snapshots_p4
```

**Terminal 2** — run the workload:
```bash
./phase4_leakage stochastic
```
Wait until it prints `[+] Done.` and exits.

**Terminal 1** — stop the watcher:
```
Press Ctrl+C
```

**Terminal 2** — run the analyzer:
```bash
python3 phase4_analyzer.py
```

**Expected output:** OCC should be lower than the Phase 3 Zipfian baseline
(stochastic flushes disrupt key-range ordering). WAL sep ratio stays high —
stochastic compaction does NOT fix Vector 1 (WAL length leakage).

---

## Project Structure

```
.
├── Makefile                  # Builds all four phase binaries
├── watcher.py                # Shared StorageWatcher (used in every phase)
│
├── phase1_main.cc            # Phase 1: basic RocksDB + encryption setup
├── phase1_analyzer.py        # Phase 1: snapshot summary report
│
├── phase2_main.cc            # Phase 2: stress workload (forces compaction)
├── phase2_analyzer.py        # Phase 2: SST lineage graph recovery
│
├── phase3_main.cc            # Phase 3: attack workload (uniform / zipfian)
├── phase3_analyzer.py        # Phase 3: full leakage metrics (L_sv, OCC, ASR...)
│
├── phase4_main.cc            # Phase 4: defense workload (padding / stochastic)
├── phase4_analyzer.py        # Phase 4: defense evaluation and comparison
│
└── report.md                 # Final project report
```

**Data directories created at runtime** (not in repo):
```
data_p1/   snapshots_p1/      Phase 1 database and snapshots
data_p2/   snapshots_p2/      Phase 2 database and snapshots
data_p3/   snapshots_p3/      Phase 3 database and snapshots
data_p4/   snapshots_p4/      Phase 4 database and snapshots
```

---

## Output Files

| File | Created by | Contents |
|---|---|---|
| `snapshots_pN/events.jsonl` | `watcher.py` | Ordered event log (one JSON per line) |
| `snapshots_pN/snap_NNNN_*/` | `watcher.py` | Full directory copy at each change event |
| `snapshots_pN/snap_NNNN_*/_manifest.json` | `watcher.py` | File diff + sizes for that snapshot |
| `snapshots_p2/lineage_p2.json` | `phase2_analyzer.py` | SST lineage graph |
| `snapshots_p3/phase3_results.json` | `phase3_analyzer.py` | All Phase 3 leakage metrics |
| `snapshots_p4/phase4_results.json` | `phase4_analyzer.py` | Defense comparison results |

---

## Workload Options Reference

| Binary | Option | Description |
|---|---|---|
| `phase3_leakage` | `uniform` | Sequential keys `user_0..user_29999`, 10/90 value distribution |
| `phase3_leakage` | `zipfian` | Zipfian keys (α=1.0, 10k distinct), same value distribution |
| `phase4_leakage` | `padding` | All values padded to 1,024 bytes before encryption |
| `phase4_leakage` | `stochastic` | Zipfian writes + random extra flushes every ~300 writes |

---

## Metric Reference

| Metric | Formula | Interpretation |
|---|---|---|
| **L_sv** | σ(SST sizes) / μ(SST sizes) | Higher = more size variance = more leakage |
| **H_str** | Shannon entropy of binned SST sizes | Lower = more skewed distribution = more leakage |
| **WAL sep ratio** | mean_high_delta / mean_low_delta | >5× = attacker can identify value-length class |
| **OCC** | Spearman ρ (creation order vs key order) | Close to 1.0 = attacker recovers insertion order |
| **ASR** | Correct classifications / total SSTs | >0.5 = better than random (baseline = 0.5) |
