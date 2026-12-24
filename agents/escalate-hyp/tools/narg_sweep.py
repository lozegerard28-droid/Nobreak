import subprocess, os, re, sys
plain='./narg_plain'; asan='./narg_asan'
db='/tmp/escalate-hyp/nd.db'
pass
# (name, orig nArg) 1-arg and 2-arg and 3-arg and aggregates
F1="abs length hex quote upper lower typeof unicode sign soundex randomblob zeroblob trim ltrim rtrim sin cos tan exp sqrt ceil floor acos asin atan sinh cosh tanh acosh asinh atanh trunc degrees radians json_type json_valid json_array_length json_error_position".split()
F2="instr glob mod atan2 pow json_patch timediff".split()
F3="replace substr printf char unhex concat".split()
AGG="sum avg total group_concat min max".split()
tests=[]
for f in F1:
    tests.append((f,1,f+"()", "0args")); tests.append((f,1,f+"(1)", "1arg")); tests.append((f,1,f+"(1,2)", "2args"))
for f in F2:
    tests.append((f,2,f+"(1)", "few1")); tests.append((f,2,f+"()", "0args")); tests.append((f,2,f+"(1,2,3)", "extra"))
for f in F3:
    tests.append((f,3,f+"(1,2)", "few1")); tests.append((f,3,f+"(1)", "few2")); tests.append((f,3,f+"(1,2,3,4)", "extra"))
for f in AGG:
    tests.append((f,1,f+"()", "0args")); tests.append((f,1,f+"(1)", "1arg")); tests.append((f,1,f+"(1,2)", "extra"))
for f in ["coalesce","ifnull","nullif"]:
    pass
for f,n,expr,tag in tests:
    sql="SELECT "+expr
    try:
        p=subprocess.run([plain,db,f,str(n),sql,"ro"],capture_output=True,text=True,timeout=5)
        out=p.stdout.strip().replace("\n"," | "); rc=p.returncode
    except subprocess.TimeoutExpired:
        out="TIMEOUT"; rc=-999
    status="OK"
    if rc<0 or rc>=128: status="CRASH rc=%d"%rc
    elif "ROW" in out or "rc=0" in out: status="ROW" if "ROW" in out else "OK"
    elif "NORW" in out: status="NOTFOUND"
    print("%-10s %-8s %-22s -> %-10s %s" % (f,tag,expr,status,out[:220]))
    sys.stdout.flush()
