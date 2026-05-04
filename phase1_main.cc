/*
 * Phase 1: Environment & Snapshotter
 *
 * Goal: Demonstrate that RocksDB with CTR encryption works and that
 *       the StorageWatcher can observe encrypted file creation.
 *
 * Workload: 5,000 sequential writes with small uniform values.
 *           No aggressive compaction settings — just a clean baseline.
 *
 * Run alongside:  python3 watcher.py ./data_p1 ./snapshots_p1
 */

#include <iostream>
#include <string>
#include <memory>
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

int main() {
    cout << "============================================" << endl;
    cout << " PHASE 1: Environment & Snapshotter        " << endl;
    cout << "============================================" << endl;

    Options options;
    options.create_if_missing = true;

    auto provider = EncryptionProvider::NewCTRProvider(make_shared<XORCipher>());
    options.env = NewEncryptedEnv(Env::Default(), provider);

    cout << "[*] Opening RocksDB with CTR encryption at ./data_p1 ..." << endl;

    DB* db;
    Status s = DB::Open(options, "./data_p1", &db);
    if (!s.ok()) {
        cerr << "[!] Open failed: " << s.ToString() << endl;
        return 1;
    }
    cout << "[+] Database opened successfully." << endl;
    cout << "[*] Writing 5,000 records (uniform keys, 50-byte values) ..." << endl;

    const int N = 5000;
    for (int i = 0; i < N; i++) {
        string key = "key_" + to_string(i);
        string val = string(50, 'A' + (i % 26));
        db->Put(WriteOptions(), key, val);

        if ((i + 1) % 1000 == 0)
            cout << "    Progress: " << (i + 1) << " / " << N << endl;

        usleep(200);
    }

    cout << "[*] Flushing MemTable to disk ..." << endl;
    db->Flush(FlushOptions());
    delete db;

    cout << "[+] Done. Encrypted SST files are in ./data_p1/" << endl;
    cout << "[*] Stop the watcher (Ctrl+C), then run:" << endl;
    cout << "      python3 phase1_analyzer.py" << endl;
    return 0;
}
