/*
 * Phase 2: Structural Inference Engine — Data Generator
 *
 * Goal: Force a high volume of flush and compaction events so the
 *       inference engine has a rich SST lineage graph to recover.
 *
 * Settings chosen to stress the compaction pipeline:
 *   write_buffer_size = 64KB  (default is 64MB)
 *   target_file_size_base = 64KB
 *   level0_file_num_compaction_trigger = 2
 *
 * Workload: 20,000 writes, alternating 500-byte / 50-byte values.
 *           Variable value lengths produce measurable SST size variance.
 *
 * Run alongside:  python3 watcher.py ./data_p2 ./snapshots_p2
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
    cout << " PHASE 2: Structural Inference Engine      " << endl;
    cout << "============================================" << endl;

    Options options;
    options.create_if_missing          = true;
    options.write_buffer_size          = 64 * 1024;  // 64KB: flush very frequently
    options.target_file_size_base      = 64 * 1024;  // 64KB per SST
    options.level0_file_num_compaction_trigger = 2;  // compact on 2 L0 files

    auto provider = EncryptionProvider::NewCTRProvider(make_shared<XORCipher>());
    options.env = NewEncryptedEnv(Env::Default(), provider);

    cout << "[*] Opening RocksDB at ./data_p2 ..." << endl;
    cout << "    write_buffer_size = 64KB  (forces frequent flushes)" << endl;
    cout << "    l0_compaction_trigger = 2 (compacts aggressively)" << endl;

    DB* db;
    Status s = DB::Open(options, "./data_p2", &db);
    if (!s.ok()) {
        cerr << "[!] Open failed: " << s.ToString() << endl;
        return 1;
    }
    cout << "[+] Database opened." << endl;
    cout << "[*] Writing 20,000 records (alternating 500B / 50B values) ..." << endl;

    const int N = 20000;
    for (int i = 0; i < N; i++) {
        string key = "record_" + to_string(i);
        // Alternating large/small values — creates SST size variance
        string val = (i % 2 == 0) ? string(500, 'X') : string(50, 'Y');
        db->Put(WriteOptions(), key, val);

        if ((i + 1) % 5000 == 0)
            cout << "    Progress: " << (i + 1) << " / " << N << endl;

        usleep(100);
    }

    cout << "[*] Final flush ..." << endl;
    db->Flush(FlushOptions());
    delete db;

    cout << "[+] Done. SST files written to ./data_p2/" << endl;
    cout << "[*] Stop the watcher (Ctrl+C), then run:" << endl;
    cout << "      python3 phase2_analyzer.py" << endl;
    return 0;
}
