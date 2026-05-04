/*
 * Phase 3: Adversarial Evaluation — Attack Workload
 *
 * Goal: Produce the workload that the attacker's leakage metrics are
 *       evaluated against.  Two modes are supported:
 *
 *   uniform  — 30,000 sequential writes (user_0 .. user_29999).
 *              10% of records carry 1,000-byte values ("large attachment"),
 *              90% carry 20-byte values ("short message").
 *              All keys are distinct, inserted in order.
 *
 *   zipfian  — Same value distribution, but keys follow a Zipfian
 *              distribution over 10,000 distinct keys (alpha = 1.0).
 *              Hot keys are rewritten many times; cold keys rarely appear.
 *              This simulates a real-world skewed access pattern.
 *
 * Usage:
 *   ./phase3_leakage uniform   (default)
 *   ./phase3_leakage zipfian
 *
 * Run alongside:  python3 watcher.py ./data_p3 ./snapshots_p3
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

// Zipfian generator: builds a CDF table once, samples in O(log N).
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
    string mode = (argc > 1) ? argv[1] : "uniform";
    if (mode != "uniform" && mode != "zipfian") {
        cerr << "Usage: " << argv[0] << " [uniform|zipfian]" << endl;
        return 1;
    }

    cout << "============================================" << endl;
    cout << " PHASE 3: Adversarial Evaluation           " << endl;
    cout << " Workload mode: " << mode                    << endl;
    cout << "============================================" << endl;

    Options options;
    options.create_if_missing              = true;
    options.write_buffer_size              = 64 * 1024;
    options.target_file_size_base          = 64 * 1024;
    options.level0_file_num_compaction_trigger = 2;

    auto provider = EncryptionProvider::NewCTRProvider(make_shared<XORCipher>());
    options.env = NewEncryptedEnv(Env::Default(), provider);

    cout << "[*] Opening database at ./data_p3 ..." << endl;
    DB* db;
    Status s = DB::Open(options, "./data_p3", &db);
    if (!s.ok()) {
        cerr << "[!] Open failed: " << s.ToString() << endl;
        return 1;
    }
    cout << "[+] Database opened." << endl;

    const int N_WRITES = 30000;
    const int N_KEYS   = 10000;

    ZipfianGenerator zipf(N_KEYS, 1.0);

    cout << "[*] Writing " << N_WRITES << " records ..." << endl;
    cout << "    Value distribution: 10% x 1000B  +  90% x 20B" << endl;

    int large_count = 0;
    for (int i = 0; i < N_WRITES; i++) {
        string key = (mode == "uniform")
            ? "user_" + to_string(i)
            : "user_" + to_string(zipf.next());

        string val = (i % 10 == 0) ? string(1000, 'X') : string(20, 'Y');
        if (i % 10 == 0) large_count++;

        db->Put(WriteOptions(), key, val);

        if ((i + 1) % 10000 == 0)
            cout << "    Progress: " << (i + 1) << " / " << N_WRITES << endl;

        usleep(100);
    }

    cout << "[*] Final flush ..." << endl;
    db->Flush(FlushOptions());
    delete db;

    cout << "[+] Done." << endl;
    cout << "    Large records written : " << large_count
         << " (" << (large_count * 100 / N_WRITES) << "%)" << endl;
    cout << "    Small records written : " << (N_WRITES - large_count)
         << " (" << ((N_WRITES - large_count) * 100 / N_WRITES) << "%)" << endl;
    cout << "[*] Stop the watcher (Ctrl+C), then run:" << endl;
    cout << "      python3 phase3_analyzer.py" << endl;
    return 0;
}
