from lib import *
def big(fr,lab,args=('-nr','-'),lt=1,ex=1,compat=os.environ['CV'],**k):
    data=pcap(fr,lt,**k);env=dict(ENV,OXISHARK_COMPAT=compat)
    a=run('tshark',data,args,env);b=run(C,data,args,env)
    A=a.stdout.split(b'\n');B=b.stdout.split(b'\n');bad=0;m=0;seen={}
    if len(A)!=len(B) or b.returncode: print(len(A),len(B),b.returncode,b.stderr[-200:])
    for i,(x,y) in enumerate(zip(A,B)):
        m+=b'[oxishark] ' in y
        if x!=y and b'[oxishark] ' not in y:
            bad+=1
            k=' '.join(str(lab[i]).split()[:2]) if i<len(lab) else '?';seen[k]=seen.get(k,0)+1
            if seen[k]>ex:continue
            print('##',i+1,lab[i] if i<len(lab) else '');print('  T',x.decode('utf8','replace')[:360]);print('  O',y.decode('utf8','replace')[:360])
    print('lines',len(A)-1,'marked',m,'BAD',bad,dict(list(seen.items())[:30]))
