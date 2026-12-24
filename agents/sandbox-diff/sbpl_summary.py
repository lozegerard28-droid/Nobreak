#!/usr/bin/env python3
"""Résumé compact des changements de chaînes/symboles par profil (ignore les jetons de structure).
Usage : sbpl_summary.py A.json B.json"""
import json, sys, re, collections
from sbpl_diff import parse, canon, flat
A = {x['name']: x for x in json.load(open(sys.argv[1]))}
B = {x['name']: x for x in json.load(open(sys.argv[2]))}
TOK = re.compile(r'"(?:[^"\\]|\\.)*"|#"(?:[^"\\]|\\.)*"|[^\s()]+')
STRUCT = {'require-all','require-any','require-not','require-entitlement','allow','deny','with','no-report','report','global-name','local-name','xpc-service-name','extension','extension-class','subpath','literal','prefix','regex','file-read*','file-read-data','file-read-metadata','file-read-xattr','file-write*','file-write-data','file-write-create','file-write-unlink','file-issue-extension','mach-lookup','mach-issue-extension','mach-derive-port','syscall-unix','syscall-mach','syscall-number','sysctl-name','sysctl-read','iokit-open-user-client','iokit-open-service','iokit-get-properties','iokit-registry-entry-class','iokit-user-client-class','ioctl-command','socket-domain','network*','network-outbound','process-exec*','process-exec','posix-shm*','ipc-posix-shm-read-data','ipc-posix-shm-write-create','ipc-posix-name','machtrap-number','vnode-type','state-flag','profile-flag','%entitlement-is-bool-true','entitlement','entitlement-is-bool-true','file-clone','file-map-executable','file-write-mode','user-preference-read','managed-preference-read','system-attribute','system-fcntl','device*','device-camera','device-microphone'}
def atoms(sbpl):
    c = collections.Counter()
    for f in parse(sbpl):
        for t in TOK.findall(flat(canon(f))):
            if t not in STRUCT: c[t] += 1
    return c
for n in sorted(A):
    if A[n]['sbpl'] == B.get(n, {}).get('sbpl'): continue
    ca, cb = atoms(A[n]['sbpl']), atoms(B[n]['sbpl'])
    da = sorted(k for k, v in ca.items() if v - cb.get(k, 0) > 0)
    db = sorted(k for k, v in cb.items() if v - ca.get(k, 0) > 0)
    if not da and not db: continue
    print(f'{n}:')
    if da: print('  - ' + ' '.join(da)[:900])
    if db: print('  + ' + ' '.join(db)[:900])
