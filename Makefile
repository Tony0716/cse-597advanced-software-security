# ==========================================
# LSM-tree Structural Leakage Research
# ==========================================

ROCKSDB_DIR  = /home/seed/rocksdb
INCLUDE_PATH = $(ROCKSDB_DIR)/include
LIB_PATH     = $(ROCKSDB_DIR)/build/librocksdb.a

CXX      = g++
CXXFLAGS = -std=c++17 -I$(INCLUDE_PATH) -O2 -g -Wall

LDFLAGS  = $(LIB_PATH) \
           -lpthread -ldl \
           -lz -lsnappy -llz4 -lzstd -lbz2 \
           -lssl -lcrypto

# Build all four phases
all: phase1_leakage phase2_leakage phase3_leakage phase4_leakage

phase1_leakage: phase1_main.cc
	$(CXX) $(CXXFLAGS) phase1_main.cc -o phase1_leakage $(LDFLAGS)

phase2_leakage: phase2_main.cc
	$(CXX) $(CXXFLAGS) phase2_main.cc -o phase2_leakage $(LDFLAGS)

phase3_leakage: phase3_main.cc
	$(CXX) $(CXXFLAGS) phase3_main.cc -o phase3_leakage $(LDFLAGS)

phase4_leakage: phase4_main.cc
	$(CXX) $(CXXFLAGS) phase4_main.cc -o phase4_leakage $(LDFLAGS)

# Remove binaries and all experiment data
clean:
	rm -f phase1_leakage phase2_leakage phase3_leakage phase4_leakage
	rm -rf data_p1 data_p2 data_p3 data_p4
	rm -rf snapshots_p1 snapshots_p2 snapshots_p3 snapshots_p4

# Show configured paths
check:
	@echo "RocksDB dir : $(ROCKSDB_DIR)"
	@echo "Static lib  : $(LIB_PATH)"
