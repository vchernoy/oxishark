import sys; sys.argv=['x','7','0']
from tls import *
R.seed(3)
def base(): 
    return [('c',rec(22,ch(),0x301)),('s',rec(22,sh(False)+hsm(14,b'')))]
print('--- encrypted finished whose first bytes look like a handshake header')
fr=[];lab=[]
for t in range(0,30):
    for l in (0,1,20,36,100,0x1333,0x3fff,0x10000,0x20000,0xffffff):
        c=Conn(443,41234+len(fr)%9000).hs()
        for w,d in base(): c.raw(w=='s',0x18,d)
        c.c(rec(22,hsm(16,b'\x20'+R.randbytes(32)))+CCS+rec(22,bytes([t])+l.to_bytes(3,'big')+R.randbytes(36)))
        c.s(CCS+rec(22,bytes([t])+l.to_bytes(3,'big')+R.randbytes(36)))
        fr+=c.f;lab+=[f't{t} l{l}']*len(c.f)
big(fr,lab,ex=1)
print('--- retransmission'); fr=[];lab=[]
for n in (1460,1000,1448):
  for recs in ([4000]*3,[16000,16000],[1000]*6,[1400,1500,1600,8000],[16384]):
    fl=b''.join(app(x) for x in recs); segs=split(fl,n)
    for k in range(len(segs)):
      for j in (0,1,2,3,99):
        c=Conn(443,41234+len(lab)%9000).hs()
        for w,d in base(): c.raw(w=='s',0x18,d)
        c.c(rec(22,hsm(16,b'\x20'+R.randbytes(32)))+CCS+rec(22,b'\0'*40));c.s(CCS+rec(22,b'\0'*40)); 
        st=c.at[1]
        for i,x in enumerate(segs):
            c.raw(1,0x10,x)
            if i==min(k+j,len(segs)-1): c.raw(1,0x10,segs[k],seq=st+n*k)
        fr+=c.f;lab+=[f'n{n} {recs} k{k} j{j}']*len(c.f)
import itertools
ts=[i*200000 for i in range(len(fr))]
big(fr,lab,ex=1,times=ts)
print('--- lost then retransmitted'); fr=[];lab=[]
for n in (1460,1000):
  for recs in ([4000]*3,[16000,16000],[1000]*6,[1400,1500,1600,8000],[16384]):
    fl=b''.join(app(x) for x in recs); segs=split(fl,n)
    for k in range(len(segs)):
      for j in (1,2,3,99,100):
        c=Conn(443,41234+len(lab)%9000).hs()
        for w,d in base(): c.raw(w=='s',0x18,d)
        c.c(rec(22,hsm(16,b'\x20'+R.randbytes(32)))+CCS+rec(22,b'\0'*40));c.s(CCS+rec(22,b'\0'*40)); 
        st=c.at[1]
        for i,x in enumerate(segs):
            if i==k: c.at[1]+=len(x)
            else: c.raw(1,0x10,x)
            if j<100 and i==min(k+j,len(segs)-1): c.raw(1,0x10,segs[k],seq=st+n*k)
        c.raw(1,0x18,app(100)); fr+=c.f;lab+=[f'n{n} {recs} k{k} j{j}']*len(c.f)
big(fr,lab,ex=1,times=[i*200000 for i in range(len(fr))]); big(fr,lab,ex=1)
print('--- big client hello / server hello split'); fr=[];lab=[]
for cs in (1000,1400,2000,3000,5000):
  for n in (1460,1400,600):
    for tail in (b'',CCS,CCS+app(100),app(500)):
      for rv in (0x301,0x303):
        c=Conn(443,41234+len(lab)%9000).hs()
        for x in split(rec(22,ch(extra=ext(51,bytes(cs))),rv)+tail,n): c.c(x)
        for x in split(rec(22,sh()[:-0 or None])+CCS+app(30)+app(3500)+app(281)+app(53),n): c.s(x)
        c.c(CCS+app(53)); c.c(app(200)); c.s(app(255));c.s(app(3000)[:1460]); c.raw(0,0x11)
        fr+=c.f;lab+=[f'ch{cs} n{n} tail{len(tail)} {rv:x}']*len(c.f)
big(fr,lab,ex=1)
