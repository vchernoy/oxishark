#!/usr/bin/env python3
"""cmp.py [-a 'args'] files... : compare unmarked lines"""
import subprocess,sys,os,shlex,re,collections
from concurrent.futures import ThreadPoolExecutor
OX=os.environ["OX"]
env=dict(os.environ,OXISHARK_COMPAT=os.environ["CV"],TZ="UTC")
MARK=b"[oxishark] "
def run(exe,args):
    p=subprocess.run([exe,'-r','-',*args[2:]],input=open(args[1],'rb').read(),capture_output=True,env=env)
    return p.stdout.split(b"\n"),p.returncode,p.stderr
def cmp(f,args):
    a=["-r",f,*args]
    w,wc,we=run("tshark",a); g,gc,ge=run(OX,a)
    out=[]
    n=len(g)-1; m=sum(MARK in x for x in g)
    if "psml" in args:
        rs=lambda ls:re.sub(rb'creator="[^"]*"',b'',b"\n".join(ls)).split(b"</packet>")
        w,g=rs(w),rs(g)
    if len(w)!=len(g): out.append((f"COUNT {len(w)} {len(g)} {wc} {gc} {we[-200:]} {ge[-200:]}",b"",b""))
    elif wc!=gc: out.append((f"CODE {wc} {gc} {we[-200:]} {ge[-200:]}",b"",b""))
    out+=[("",x,y) for x,y in zip(w,g) if x!=y and MARK not in y]
    if b"panic" in ge: out.append(("PANIC",ge,b""))
    return f,args,n,m,out
def main():
    argv=sys.argv[1:]; sets=[]; show=6
    while argv and argv[0] in("-a","-n"):
        if argv[0]=="-a": sets.append(shlex.split(argv[1]))
        else: show=int(argv[1])
        argv=argv[2:]
    sets=sets or [["-n"]]
    jobs=[(f,s) for f in argv for s in sets]
    tot=[0,0,0]
    with ThreadPoolExecutor(3) as p:
        for f,s,n,m,o in p.map(lambda j:cmp(*j),jobs):
            tot[0]+=n;tot[1]+=m;tot[2]+=len(o)
            if o:
                print(f"## {f} {' '.join(s)}: {len(o)} differ of {n} ({m} marked)")
                for t,x,y in o[:show]: print("  ",t,"\n   T",x.decode(errors='replace')[:400],"\n   O",y.decode(errors='replace')[:400])
    print("total lines %d marked %d differ %d"%tuple(tot))
main()
