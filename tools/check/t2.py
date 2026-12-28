from lib import *
from t1 import *
import random,sys
seed=int(sys.argv[1]);R=random.Random(seed)
KINDS=['web','tls','dnstcp','raw']
def msgs():
    m=[]
    for i in range(R.randint(1,4)):
        k=R.random()
        b=body[:R.choice([0,1,5,50,900,1460,3000,5000])]
        ct=R.choice(['text/html','application/json','text/plain','application/octet-stream','image/svg+xml'])
        if 'json' in ct:b=b'{"a":"'+b.replace(b'\n',b' ')+b'"}'
        if 'xml' in ct:b=b'<?xml version="1.0"?><a>'+b+b'</a>'
        if k<.3: m.append(('c',b'POST /p%d HTTP/1.1\r\nHost: h\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n'%(i,ct.encode(),len(b))+b))
        else: m.append(('c',req('/%d'%i)))
        r=R.random()
        if r<.4:m.append(('s',resp(b,ct)))
        elif r<.7:m.append(('s',chunks(b,R.choice([10,500,2000]),ct)))
        elif r<.8:m.append(('s',resp(b,ct,cl=False)))
        elif r<.9:m.append(('s',b'HTTP/1.1 304 Not Modified\r\nETag: x\r\n\r\n'))
        else:m.append(('s',resp(gzip.compress(b or b"zz",mtime=0),ct,e='Content-Encoding: gzip\r\n')))
    return m
def make():
    frames=[]
    for cn in range(6):
        c=Conn(R.choice([80,80,8080,8000]),41234+cn,v6=R.random()<.3).hs(*( (b'\x02\x04\x05\xb4\x01\x03\x03'+bytes([R.randint(0,8)]),)*2 if R.random()<.5 else (b'',b'')))
        q=[]
        for w,d in msgs():
            n=R.choice([1460,1460,1000,300,37,5000])
            if len(d)/n>60:n=1000
            for x in split(d,n):
                c.raw(w=='s',R.choice([0x10,0x18]),x)
                if R.random()<.3:c.raw(w!='s',0x10)
        if R.random()<.5:c.raw(0,0x11)
        if R.random()<.5:c.raw(1,0x11)
        if R.random()<.2:c.raw(1,4)
        f=c.f
        # perturb
        mode=R.choice(['none','drop','dup','swap','snap','all','drop','dup','swap'])
        g=[]
        for i,x in enumerate(f):
            if mode in('drop','all') and R.random()<.08: continue
            g.append(x)
            if mode in('dup','all') and R.random()<.08: g.append(f[max(0,i-R.randint(0,4))])
        if mode in('swap','all'):
            for i in range(len(g)-3):
                if R.random()<.08:
                    j=i+R.randint(1,3);g[i],g[j]=g[j],g[i]
        if mode=='snap': g=[(x[:R.choice([60,100,300,1500])],len(x)) if R.random()<.2 else x for x in g]
        frames+=g
    t=0;ts=[]
    for _ in frames:t+=R.choice([10,1000,5000,250000]);ts.append(t)
    return pcap(frames,times=ts)
for it in range(int(sys.argv[2])):
    d=make()
    if cmp(f's{seed}i{it}',d,show=2): open(f'fail_{seed}_{it}.pcap','wb').write(d)
done()
