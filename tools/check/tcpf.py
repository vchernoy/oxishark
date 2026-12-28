from cmpl import *
import random,sys
R=random.Random(int(sys.argv[1]));N=int(sys.argv[2]);fr=[];lab=[]
def opts():
    o=b''
    for _ in range(R.randint(0,4)):
        o+=R.choice([b'\1',b'\1\1',b'\2\4\5\xb4',b'\3\3\7',b'\3\3\0',b'\3\3\x0e',b'\3\3\x0f',b'\4\2',b'\x08\x0a'+R.randbytes(8),b'\5\x0a'+struct.pack('!II',5000+R.randint(0,3000),6000+R.randint(0,3000)),b'\5\x12'+R.randbytes(16),b'\0',b'\2\4\0\0',b'\x1e\4\0\1',b'\x13\x12'+bytes(16),b'\x22\2',b'\x22\x0a'+bytes(8),b'\xfd\4ab',b'\2\3x',b'\x08\x02',b'\3\0',b'\x0b\6abcd',b'\x1c\4\0\1',b'\x45\4ab'])
    o=o[:40]
    return o+bytes((-len(o))%4)
port=50500
for cn in range(N):
    c=Conn(R.choice([53400,53401,5555+0*1,53402,80,49153]),41234+cn%8000,v6=R.random()<.2)
    simple=R.random()<.6
    if R.random()<.9: 
        w=bytes([1,3,3,R.randint(0,14)]) if R.random()<.5 else b''
        c.hs(w if simple else opts(),(w if R.random()<.8 else b'') if simple else opts())
    for i in range(R.randint(1,14)):
        s=R.randint(0,1);r=R.random()
        d=b'' if R.random()<.35 else bytes([R.choice([0x71,0x99,0xb7,0x5f])])*R.choice([1,2,5,13,100,500,1000,1460])
        k={}
        if r<.12:k['seq']=c.at[s]-R.choice([1,1,len(d),len(d),100,1460])
        elif r<.2:k['seq']=c.at[s]+R.choice([1,100,1460])
        if R.random()<.08:k['ack']=c.at[not s]+R.choice([1,500,-1,-500])
        if R.random()<.12:k['win']=R.choice([0,1,100,500,8192,65535])
        if R.random()<.05:k['urg']=R.randint(1,99)
        fl=R.choice([0x10,0x10,0x18,0x18,0x18,0x11,0x14,4,0x10,0x30,0,1,0x29,0x50,0xc2,0x90,0x110,0x210,0x810]) if not simple or R.random()<.05 else R.choice([0x10,0x18])
        c.raw(s,fl,d,opts=b'' if simple or R.random()<.6 else opts(),**k)
        if R.random()<.1 and c.f: c.f.append(c.f[-1])
        if R.random()<.06 and c.f: c.f.pop()
        if R.random()<.05: c.f.append(R.choice(c.f)) if c.f else 0
    if R.random()<.2: c.raw(0,2,seq=R.randint(0,2**32-1))
    if R.random()<.05: c.hs()
    fr+=c.f;lab+=['tcp c%d'%cn]*len(c.f)
ts=[];t=0
for _ in fr:t+=R.choice([1,100,3000,3000,20000,250000]);ts.append(t)
open(f'tcpf{sys.argv[1]}.pcap','wb').write(pcap(fr,times=ts))
big(fr,['tcp']*len(fr),ex=12,times=ts)
