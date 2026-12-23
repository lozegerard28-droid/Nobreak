#ifndef NB_SIM_H
#define NB_SIM_H
/*
 * nb_sim.h - simulated libmalloc-like bucket allocator + tracing for the
 * neighbour-object study of CVE-2026-154740 (SQLite 3.54.0 VACUUM chain).
 *
 * Used only by the lab build in agents/neighbor-target/ (Linux x86_64).
 * The real iOS allocator lives in libsystem_malloc; this model reproduces the
 * documented size classes (tiny 16-byte quantum <= 1008, small 512-byte
 * quantum <= 15360, large 16 KiB pages above) with exact-size requests (no
 * SQLite 8-byte header: on iOS SQLITE_MALLOCSIZE is defined, see
 * agents/ios-sqlite/RAPPORT.md §2.4).
 */
#include <stddef.h>
#include <stdio.h>

void *nb_malloc(size_t n);
void *nb_realloc(void *p, size_t n);
void nb_free(void *p);
size_t nb_size(void *p);

int nb_trace_enabled(void);
void nb_report_overflow(void *ptr, size_t out_n, size_t nspace,
                        const unsigned char *src, size_t len, long long rowid);
void nb_report_neighbors(const char *tag, void *ptr, size_t nspace, size_t used);

#define NB_TR(...) do { if( nb_trace_enabled() ) fprintf(stderr, __VA_ARGS__); } while(0)

#endif
