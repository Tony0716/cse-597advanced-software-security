#include <iostream>
#include <string>
#include <vector>
#include <memory>
#include <unistd.h>
#include <cmath>
#include <random>
#include <algorithm>
#include <cstring>

#include "rocksdb/db.h"
#include "rocksdb/options.h"
#include "rocksdb/env.h"
#include "rocksdb/env_encryption.h"

using namespace std;
using namespace rocksdb;

// --- Custom XOR cipher (satisfies BlockCipher API; content opacity is all we need) ---
class MyXORCipher : public BlockCipher {
public:
    const char* Name() const override { return "MyXORCipher"; }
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

// ---------------------------------------------------------------------------
// Zipfian generator
// Builds a CDF table once, then samples in O(log N) via binary search.
// alpha=1.0 gives standard Zipf; higher alpha = more skewed.
// ---------------------------------------------------------------------------
class ZipfianGenerator {
    int n_;
    vector<double> cdf_;
    mt19937 rng_;
    uniform_real_distribution<double> dist_;
public:
    ZipfianGenerator(int n, double alpha = 1.0, unsigned seed = 42)
        : n_(n), rng_(seed), dist_(0.0, 1.0) {
        double total = 0.0;
        for (int i = 1; i <= n; i++) total += 1.0 / pow((double)i, alpha);
        cdf_.resize(n);
        double cumsum = 0.0;
        for (int i = 0; i < n; i++) {
            cumsum += (1.0 / pow((double)(i + 1), alpha)) / total;
            cdf_[i] = cumsum;
        }
    }
    // Returns index in [0, n-1]; index 0 is the "hottest" key.
    int next() {
        double r = dist_(rng_);
        return (int)(lower_bound(cdf_.begin(), cdf_.end(), r) - cdf_.begin());
    }
};

// ---------------------------------------------------------------------------
// main
// Usage: ./leakage_test [uniform|zipfian|stochastic]
//   uniform     – sequential writes, alternating 1000B / 20B values (default)
//   zipfian     – Zipfian key selection, same value distribution
//   stochastic  – Zipfian writes + random extra flushes to obfuscate structure
// ---------------------------------------------------------------------------
int main(int argc, char* argv[]) {
    string mode = "uniform";
    if (argc > 1) mode = argv[1];

    if (mode != "uniform" && mode != "zipfian" && mode != "stochastic") {
        cerr << "Usage: " << argv[0] << " [uniform|zipfian|stochastic]" << endl;
        return 1;
    }

    cout << "[*] Workload mode: " << mode << endl;

    // --- RocksDB setup ---
    DB* db;
    Options options;
    options.create_if_missing = true;
    options.write_buffer_size              = 64 * 1024;  // 64KB → frequent L0 flushes
    options.target_file_size_base          = 64 * 1024;  // cap each SST at ~64KB
    options.level0_file_num_compaction_trigger = 2;      // compact on 2 L0 files

    auto provider = EncryptionProvider::NewCTRProvider(make_shared<MyXORCipher>());
    options.env = NewEncryptedEnv(Env::Default(), provider);

    Status s = DB::Open(options, "./data", &db);
    if (!s.ok()) {
        cerr << "Open failed: " << s.ToString() << endl;
        return 1;
    }

    cout << "[*] Database opened. Writing 30,000 records..." << endl;

    const int N_KEYS   = 30000;
    const int N_UNIQUE = 10000;  // Zipfian draws from this many distinct keys

    ZipfianGenerator zipf(N_UNIQUE, /*alpha=*/1.0);
    mt19937 rng_stochastic(99);

    for (int i = 0; i < N_KEYS; i++) {
        string key;
        if (mode == "uniform") {
            // Sequential keys: user_0, user_1, ..., user_29999
            key = "user_" + to_string(i);
        } else {
            // Zipfian: user_0 is hottest (~ln(N) times more likely than user_N)
            key = "user_" + to_string(zipf.next());
        }

        // 10% large (1000B), 90% small (20B) — simulates large-file vs short-message
        string val = (i % 10 == 0) ? string(1000, 'X') : string(20, 'Y');

        db->Put(WriteOptions(), key, val);
        usleep(100);

        // Stochastic compaction: random extra flushes every ~300 writes
        // This injects "noisy" L0 files to obfuscate the true key-range layout.
        if (mode == "stochastic") {
            uniform_int_distribution<int> coin(0, 299);
            if (coin(rng_stochastic) == 0) {
                db->Flush(FlushOptions());
                cout << "  [stochastic] injected noise flush at write " << i << endl;
            }
        }
    }

    db->Flush(FlushOptions());
    delete db;

    cout << "[*] Done. Check ./data for SST files." << endl;
    return 0;
}
