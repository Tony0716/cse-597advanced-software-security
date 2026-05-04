/*
 * Phase 4: Mitigation & Defense
 *
 * Goal: Evaluate two defenses against the Phase 3 leakage vectors.
 *
 *   padding     — All values are padded to a fixed 1,024-byte length before
 *                 being passed to db->Put().  Eliminates WAL size expansion
 *                 (Vector 1) and SST density variance (Vector 3).
 *                 Storage overhead: ~7x.
 *
 *   stochastic  — Zipfian writes with random extra flushes injected every
 *                 ~300 writes.  The extra flushes create "noise" L0 SST files
 *                 that trigger compactions at unpredictable times, partially
 *                 obfuscating the key-range layout (Vector 2).
 *                 Storage overhead: minimal.
 *
 * Usage:
 *   ./phase4_leakage padding      (fixed-length padding defense)
 *   ./phase4_leakage stochastic   (stochastic compaction defense)
 *
 * Run alongside:  python3 watcher.py ./data_p4 ./snapshots_p4
 */

#include <iostream>
#include <string>
#include <memory>
#include <vector>
#include <cmath>
#include <random>
#include <algorithm>
#include <unistd.h>

#include "rocksdb/db.h"
#include "rocksdb/options.h"
#include "rocksdb/env.h"
#include "rocksdb/env_encryption.h"

using namespace std;
using namespace rocksdb;

class XORCipher : public BlockCipher {
public:
    const char* Name() const override { return "XORCipher"; }
    size_t BlockSize() override { return 16; }
    Status Encrypt(char* data) override {
        for (int i = 0; i < 16; i++) data[i] ^= 0x55;
        return Status::OK();
    }
    Status Decrypt(char* data) override {
        for (int i = 0; i < 16; i++) data[i] ^= 0x55;
        return Status::OK();
    }
};

class ZipfianGenerator {
    vector<double> cdf_;
    mt19937 rng_;
    uniform_real_distribution<double> dist_{0.0, 1.0};
public:
    ZipfianGenerator(int n, double alpha = 1.0, unsigned seed = 42)
        : rng_(seed) {
        double total = 0.0;
        for (int i = 1; i <= n; i++) total += 1.0 / pow((double)i, alpha);
        cdf_.resize(n);
        double cum = 0.0;
        for (int i = 0; i < n; i++) {
            cum += (1.0 / pow((double)(i + 1), alpha)) / total;
            cdf_[i] = cum;
        }
    }
    int next() {
        double r = dist_(rng_);
        return (int)(lower_bound(cdf_.begin(), cdf_.end(), r) - cdf_.begin());
    }
};

int main(int argc, char* argv[]) {
    string mode = (argc > 1) ? argv[1] : "padding";
    if (mode != "padding" && mode != "stochastic") {
        cerr << "Usage: " << argv[0] << " [padding|stochastic]" << endl;
        return 1;
    }

    cout << "============================================" << endl;
    cout << " PHASE 4: Mitigation & Defense             " << endl;
    cout << " Defense mode: " << mode                     << endl;
    cout << "============================================" << endl;

    if (mode == "padding") {
        cout << "[i] Strategy: pad all values to 1,024 bytes before writing." << endl;
        cout << "    This eliminates WAL size expansion (Vector 1) and" << endl;
        cout << "    SST density variance (Vector 3)." << endl;
        cout << "    Storage cost: ~7x larger than unpadded." << endl;
    } else {
        cout << "[i] Strategy: Zipfian writes + random extra flushes (~1/300)." << endl;
        cout << "    Extra flushes inject noise into the SST layout, partially" << endl;
        cout << "    obfuscating key-range boundaries (Vector 2)." << endl;
    }

    Options options;
    options.create_if_missing              = true;
    options.write_buffer_size              = 64 * 1024;
    options.target_file_size_base          = 64 * 1024;
    options.level0_file_num_compaction_trigger = 2;

    auto provider = EncryptionProvider::NewCTRProvider(make_shared<XORCipher>());
    options.env = NewEncryptedEnv(Env::Default(), provider);

    cout << "\n[*] Opening database at ./data_p4 ..." << endl;
    DB* db;
    Status s = DB::Open(options, "./data_p4", &db);
    if (!s.ok()) {
        cerr << "[!] Open failed: " << s.ToString() << endl;
        return 1;
    }
    cout << "[+] Database opened." << endl;

    const int N_WRITES = 30000;
    const int N_KEYS   = 10000;
    const int PAD_SIZE = 1024;

    ZipfianGenerator zipf(N_KEYS, 1.0);
    mt19937 rng_noise(99);
    uniform_int_distribution<int> coin(0, 299);

    cout << "[*] Writing " << N_WRITES << " records ..." << endl;

    int noise_flushes = 0;
    for (int i = 0; i < N_WRITES; i++) {
        string key;
        if (mode == "padding") {
            key = "user_" + to_string(i);  // sequential (same as Phase 3 uniform)
        } else {
            key = "user_" + to_string(zipf.next());  // Zipfian hot keys
        }

        string raw_val = (i % 10 == 0) ? string(1000, 'X') : string(20, 'Y');

        string val = raw_val;
        if (mode == "padding" && val.size() < PAD_SIZE) {
            val.append(PAD_SIZE - val.size(), '\0');  // zero-pad to 1024B
        }

        db->Put(WriteOptions(), key, val);

        if ((i + 1) % 10000 == 0)
            cout << "    Progress: " << (i + 1) << " / " << N_WRITES << endl;

        if (mode == "stochastic" && coin(rng_noise) == 0) {
            db->Flush(FlushOptions());
            noise_flushes++;
        }

        usleep(100);
    }

    cout << "[*] Final flush ..." << endl;
    db->Flush(FlushOptions());
    delete db;

    cout << "[+] Done." << endl;
    if (mode == "padding") {
        long long total_bytes = (long long)N_WRITES * PAD_SIZE;
        cout << "    Padded value size     : " << PAD_SIZE << " bytes (fixed)" << endl;
        cout << "    Approx disk usage     : " << total_bytes / (1024*1024) << " MB" << endl;
    } else {
        cout << "    Noise flushes injected: " << noise_flushes << endl;
    }
    cout << "[*] Stop the watcher (Ctrl+C), then run:" << endl;
    cout << "      python3 phase4_analyzer.py" << endl;
    return 0;
}
