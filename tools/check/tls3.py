import sys; sys.argv=['x','7','0']
from tls import *
from tls2 import base
from t1 import req,resp,body,chunks
import io
def start(port=443):
    c=Conn(port,41234).hs()
    for w,d in base(): c.raw(w=='s',0x18,d)
    c.c(rec(22,hsm(16,b'\x20'+R.randbytes(32)))+CCS+rec(22,b'\0'*40));c.s(CCS+rec(22,b'\0'*40)); return c
print('=== retransmitted last segment of a record')
for nm,fl2 in (('app1',app(1)),('app500',app(500)),('app2000',app(2000)),('none',b'')):
  for sz in (4000,2000,1000):
    c=start(); st=c.at[1]; segs=split(app(sz),1460)
    for x in segs: c.s(x)
    for x in split(fl2,1460): 
        if x:c.s(x)
    for k in range(len(segs)): c.raw(1,0x18,segs[k],seq=st+1460*k)
    c.ak(); big(c.f,[f'{nm} {sz}']*50,times=[i*200000 for i in range(len(c.f))],ex=3)
open('tls_retrans.pcap','wb').write(pcap(c.f,times=[i*200000 for i in range(len(c.f))]))
print('=== http same')
for nm,fl2 in (('b1',resp(b'x')),('b2000',resp(body[:2000]))):
  for mk in (lambda:resp(body[:4000]),lambda:chunks(body[:4000],1000)):
    c=Conn(80,41234).hs();c.c(req()+req('/2')); st=c.at[1]; segs=split(mk(),1460)
    for x in segs: c.s(x)
    for x in split(fl2,1460): c.s(x)
    for k in range(len(segs)): c.raw(1,0x18,segs[k],seq=st+1460*k)
    c.ak(); big(c.f,[f'http {nm}']*50,times=[i*200000 for i in range(len(c.f))],ex=3)
print('=== dns over tcp')
print('=== fragmented certificate')
for split_at in (100,1000,16000):
  for sep in (0,1):
    c=Conn(443,41234).hs(); c.c(rec(22,ch(),0x301))
    cert=hsm(11,(20000).to_bytes(3,'big')+(19997).to_bytes(3,'big')+b'\x30\x82\x4e\x19'+bytes(19993))
    A=rec(22,sh(False))+rec(22,cert[:split_at]); B=rec(22,cert[split_at:split_at+16000]) ; D=rec(22,cert[split_at+16000:]) if len(cert)>split_at+16000 else b''
    if sep:
        for part in (A,B,D):
            for x in split(part,1460): c.s(x)
    else:
        for x in split(A+B+D+rec(22,hsm(14,b'')),1460): c.s(x)
    big(c.f,[f'cert {split_at} {sep}']*90,ex=4)
