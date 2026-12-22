# Build the Nobreak SQLite probe against SQLite 3.54.0 (same version as libsqlite3 on iOS 27.3).
#
#   make AMAL=/path/to/sqlite-amalgamation-3540000
#
# The SQLITE_FLAGS mirror the options of Apple's libsqlite3 (see lab/sqlite-prim/RAPPORT.md);
# the extra flags are needed by the FTS5 test case.

CC ?= cc
AMAL ?= /tmp/nobreak/sqlite-amalgamation-3540000
CFLAGS ?= -O1 -g
SQLITE_FLAGS ?= -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS \
	-DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE \
	-DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA \
	-DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS \
	-DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY \
	-DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0

.PHONY: probe asan clean

probe: check-amal
	$(CC) $(CFLAGS) $(SQLITE_FLAGS) -I"$(AMAL)" -o vacuum_probe vacuum_probe.c "$(AMAL)/sqlite3.c" -lpthread -ldl -lm

asan: check-amal
	$(CC) $(CFLAGS) -fsanitize=address -fno-omit-frame-pointer $(SQLITE_FLAGS) -I"$(AMAL)" -o vacuum_probe_asan vacuum_probe.c "$(AMAL)/sqlite3.c" -lpthread -ldl -lm

check-amal:
	@test -f "$(AMAL)/sqlite3.c" || { echo "SQLite amalgamation not found in $(AMAL)."; echo "Run sh tests/run_local_smuggling.sh to download it, or pass AMAL=..."; exit 1; }

clean:
	rm -f vacuum_probe vacuum_probe_asan
