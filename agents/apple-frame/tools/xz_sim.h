#ifndef XZ_SIM_H
#define XZ_SIM_H
/*
 * xz_sim.h - XZone (libmalloc iOS 27.3) lab model for SQLite 3.54.0.
 *
 * Model derived from agents/allocator-273/RAPPORT.md and the public
 * apple-oss-distributions/libmalloc source (xzone_malloc.c):
 *   - bins: 40 exact sizes 16..32768, >32768 rounded to 16 KiB;
 *   - tiny chunks (block <= 4096): 16 KiB, blocks contiguous, fresh blocks
 *     bump ascending, freed blocks on a LIFO chain with inline cookie
 *     (zone_cookie ^ addr) + 16-byte linkage; first 16 bytes zeroed on
 *     alloc; free zeroes the block only if block_size <= 1024;
 *   - small chunks (4096 < block <= 32768): 64 KiB, blocks contiguous,
 *     out-of-band free bitmap (lowest free block first), no inline meta,
 *     no zeroing;
 *   - large (> 32768): multiples of 16 KiB slices.
 *
 * Lab only: one thread, no magazines/guards, approx. chunk selection.
 * All SQLite allocations go through nb_malloc/nb_free/nb_realloc/nb_size.
 */
#include <stddef.h>
#include <stdio.h>
#include <execinfo.h>

void *nb_malloc(size_t n);
void *nb_realloc(void *p, size_t n);
void nb_free(void *p);
size_t nb_size(void *p);
size_t nb_blocksize(void *p);   /* XZone class/block size (Apple malloc_size) */
extern void *nb_apple_aop;      /* forged block target set on overflow */

int nb_trace_enabled(void);
void nb_report_overflow(void *ptr, size_t out_n, size_t nspace,
                        const unsigned char *src, size_t len, long long rowid);
void nb_report_neighbors(const char *tag, void *ptr, size_t nspace, size_t used);
void nb_report_after_merge(void *ptr, size_t out_n, size_t nspace, int merge_no);

#define NB_TR(...) do { if( nb_trace_enabled() ) fprintf(stderr, __VA_ARGS__); } while(0)

#endif
