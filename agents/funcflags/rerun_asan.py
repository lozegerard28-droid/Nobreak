import subprocess, os, re, sys, collections
from concurrent.futures import ThreadPoolExecutor
binp=sys.argv[1]; out=sys.argv[2]
cases=[l.rstrip('\n').split('\t',1) for l in open('fails.txt')]
env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0:halt_on_error=1:abort_on_error=0:symbolize=1')
def run(c):
    cid,sql=c
    try:
        p=subprocess.run([binp,'zz.db'],input=sql+'\n',capture_output=True,text=True,timeout=6,env=env)
        return cid,sql,p.returncode,p.stdout,p.stderr
    except subprocess.TimeoutExpired:
        return cid,sql,'TIMEOUT','',''
with ThreadPoolExecutor(max_workers=4) as ex:
    res=list(ex.map(run,cases))
f=open(out,'w'); by=collections.Counter()
for cid,sql,rc,so,se in res:
    kind='ok'
    m=re.search(r'ERROR: AddressSanitizer: ([\w-]+)',se)
    if rc=='TIMEOUT': kind='TIMEOUT'
    elif m:
        kind='ASAN:'+m.group(1)
        w=re.search(r'(READ|WRITE) of size (\d+)',se)
        if w: kind+=':'+w.group(1)+w.group(2)
        loc=re.search(r'#0 0x[0-9a-f]+ in (\S+)',se)
        if loc: kind+='@'+loc.group(1)
    elif rc!=0: kind=('SIG'+str(-rc)) if rc<0 else ('rc'+str(rc))
    by[kind]+=1
    f.write(f"{cid}\t{kind}\t{rc}\t{sql}\n")
    if 'WRITE' in kind or 'WRITE of size' in se:
        g=open(out+'.write_details','a'); g.write('### '+cid+'\n'+se[:1500]+'\n'); g.close()
f.close()
print(binp)
for k,v in sorted(by.items(), key=lambda kv:-kv[1]): print(f"{v:4d} {k}")
