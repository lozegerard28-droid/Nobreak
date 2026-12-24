import subprocess, os, sys, re, json
from concurrent.futures import ThreadPoolExecutor
cases=[]
cur=None
for line in open('cases.sql'):
    line=line.rstrip('\n')
    m=re.match(r"SELECT '### (.*)';$",line)
    if m: cur=m.group(1); continue
    if cur is not None and line.strip():
        cases.append((cur,line)); cur=None
env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=0:abort_on_error=0')
def run(c):
    cid,sql=c
    try:
        p=subprocess.run(['./sqlite3_354_open_rec','test_cases.db'],input=sql+'\n',capture_output=True,text=True,timeout=10,env=env)
        return cid,sql,p.returncode,p.stdout,p.stderr
    except subprocess.TimeoutExpired:
        return cid,sql,'TIMEOUT','',''
with ThreadPoolExecutor(max_workers=2) as ex:
    res=list(ex.map(run,cases))
out=open('cases_results.tsv','w')
sig={}
for cid,sql,rc,so,se in res:
    kind='ok'; detail=''
    if rc=='TIMEOUT': kind='TIMEOUT'
    elif 'AddressSanitizer' in se:
        m=re.search(r'ERROR: AddressSanitizer: (\w[\w-]*).*?(?:on unknown address.*|READ of size \d+.*|WRITE of size \d+.*|.*)',se)
        f=re.search(r'#0 0x[0-9a-f]+ in (\S+) (\S+)',se)
        fr=(f.group(1)+' '+f.group(2)) if f else '?'
        kind='ASAN:'+(m.group(1) if m else '?')+' @ '+fr
    elif rc<0 or rc>=128:
        kind=f'SIG{(-rc) if rc<0 else rc-128}'
    detail=(so.strip().split('\n')[0][:120] if so.strip() else '')
    errline=''
    for l in se.split('\n'):
        if l.startswith('Error:') or l.startswith('Runtime error'):
            errline=l[:140]; break
    out.write(f"{cid}\t{kind}\t{rc}\t{detail}\t{errline}\t{sql}\n")
    sig.setdefault(kind,[]).append(cid)
out.close()
for k,v in sorted(sig.items(), key=lambda kv:-len(kv[1])):
    print(f"{len(v):4d}  {k}   ex: {v[:3]}")
