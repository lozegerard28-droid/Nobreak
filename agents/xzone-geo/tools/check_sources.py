#!/usr/bin/env python3
"""check_sources.py - verify the libmalloc excerpts kept in data/ (wave 33).

Reads data/libmalloc_excerpts.txt (extracts of apple-oss-distributions/libmalloc
main, downloaded 2027-01-01; sha256 of the files is recorded in the excerpt)
and checks the facts used by the xzone-geo report.  Offline, deterministic.
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(HERE, "data", "libmalloc_excerpts.txt")

text = open(EX, encoding="utf-8", errors="replace").read()
tabs = "\t"
fails = 0


def ok(cond, msg):
    global fails
    print(("ok   " + msg) if cond else ("FAIL " + msg))
    if not cond:
        fails += 1


ok("#define XZM_ZERO_ON_FREE_THRESHOLD" + tabs + tabs + "1024" in text,
   "xzone_malloc.h : zero-on-free <= 1024 octets")
ok("#define XZM_THREAD_CACHE_THRESHOLD" + tabs + tabs + "256" in text,
   "xzone_malloc.h : cache par thread seulement pour bloc <= 256 octets")
ok("#define XZM_FREE_NULL" + tabs + tabs + tabs + "0x400" in text,
   "xzone_malloc.h : sentinelle XZM_FREE_NULL = 0x400 (= XZM_FREE_LIMIT)")
ok("uint32_t thread_cache_activation_period = 16384;" in text,
   "activation du cache thread : 16384 allocations par xzone/thread")
ok("uint32_t thread_cache_activation_contentions = 256;" in text,
   "activation du cache thread : 256 contentions")
ok("uint64_t thread_cache_activation_time_ns = 1000 * nsec_per_msec;" in text,
   "fenetre d'activation du cache thread : 1000 ms")
ok("thread_caching = true;" in text and "MallocXzoneThreadCaching" in text,
   "thread_caching = nano_config (NANO_V2), surcharge MallocXzoneThreadCaching")
ok("if (block_size <= XZM_ZERO_ON_FREE_THRESHOLD) {" in text and
   "bzero(block, block_size);" in text,
   "free tiny : bzero(block, block_size) puis cookie + lien")
ok("if (block_size > XZM_THREAD_CACHE_THRESHOLD ||" in text and
   "!zone->xzz_thread_cache_enabled" in text,
   "free : hors cache thread si bloc > 256 ou cache desactive")
ok(".xca_alloc_head = XZM_FREE_NULL," in text and
   ".xca_free_count = xz->xz_chunk_capacity - 1," in text,
   "chunk tiny neuf : tete vide, free_count = capacite - 1 (bloc 0 servi)")
ok("((capacity - old_meta.xca_free_count) *" in text,
   "allocation d'un bloc frais : index croissant (capacity - free_count)")
ok("new_meta.xca_alloc_head = block_ref;" in text,
   "free chunk tiny : nouveau bloc en tete de liste (LIFO)")
ok("xztcam_head = block_ref" in text or ".xztcam_head = block_ref" in text,
   "free cache thread : bloc en tete (LIFO)")
ok("xca_alloc_head" in text and "xzbl_next_offset = old_meta.xca_alloc_head" in text,
   "chunk tiny : lien vers l'ancienne tete (pile)")

print()
if fails:
    print("== %d FAIL" % fails)
    sys.exit(1)
print("== ALL OK")
