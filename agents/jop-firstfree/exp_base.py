#!/usr/bin/env python3
import common, sys
pay = common.gen_dyn_fce5.placeholder_payload(301, 'write')
p = common.run_db('base', pay, env_extra={'NB_JOP_MEMTRACE': '1'})
print('exit', p.returncode)
keys = ('NBJOP_ARMED', 'NBFF_', 'NBJOP_FREE', 'NBJOP_FINALIZE', 'NBJOP_FMEM', 'NBJOP_FOP',
        'NBJOP_VDBEFIN', 'NBJOP_SQL', 'NBJOP_CALL', 'NBJOP_TARGET', 'NBJOP_SUMMARY', 'NBSEGV ',
        'NBSETCOOKIE', 'NBREADY', 'NBEXEC', 'VACUUM main INTO')
for l in (p.stdout + p.stderr).splitlines():
    if any(k in l for k in keys):
        print(' ', l[:230])
