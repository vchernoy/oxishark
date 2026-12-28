from cmpl import *
import random,sys,os
R=random.Random(int(sys.argv[1]))
rec=lambda t,d,v=0x303: struct.pack('!BHH',t,v,len(d))+d
hsm=lambda t,d: bytes([t])+len(d).to_bytes(3,'big')+d
ext=lambda t,d: struct.pack('!HH',t,len(d))+d
def ch(sni='example.com',vers=(0x304,0x303),v=0x303,extra=b'',grease=False):
    e=b''
    if sni is not None:
        s=sni if isinstance(sni,bytes) else sni.encode(); e+=ext(0,struct.pack('!HBH',len(s)+3,0,len(s))+s)
    vs=([0x3a3a] if grease else [])+list(vers)
    if vs: e+=ext(43,bytes([2*len(vs)])+b''.join(struct.pack('!H',x) for x in vs))
    e+=ext(10,b'\0\2\0\x1d')+ext(13,b'\0\2\4\3')+ext(16,b'\0\x0c\2h2\x08http/1.1')+extra
    return hsm(1,struct.pack('!H',v)+R.randbytes(32)+b'\x20'+R.randbytes(32)+b'\0\4\x13\1\xc0\x2f'+b'\1\0'+struct.pack('!H',len(e))+e)
HRR=bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
def sh(v13=True,v=0x303,rnd=None,cs=0x1301):
    e=ext(43,b'\3\4')+ext(51,b'\0\x1d\0\x20'+R.randbytes(32)) if v13 else ext(0xff01,b'\0')
    return hsm(2,struct.pack('!H',v)+(rnd or R.randbytes(32))+b'\x20'+R.randbytes(32)+struct.pack('!HB',cs,0)+struct.pack('!H',len(e))+e)
app=lambda n: rec(23,R.randbytes(n))
CCS=rec(20,b'\1')
split=lambda d,n:[d[i:i+n] for i in range(0,len(d),n)]
def sess():
    k=R.choice(['13','13hrr','12','12resume','10','11','0rtt','alert','frag','odd','ssl2','mid'])
    v={'10':0x301,'11':0x302}.get(k,0x303); m=[]
    sni=R.choice(['example.com','a.b',None,'x'*200,'bad host','q"x','\x1b[2J','ü.de','UPPER.com',''])
    if k in('13','13hrr','0rtt','alert','frag','odd'):
        g=R.random()<.5; vers=R.choice([(0x304,0x303),(0x304,),(0x303,0x304),(0x7f1c,0x304),(0x304,0x303,0x302,0x301)])
        c=rec(22,ch(sni,vers,grease=g),R.choice([0x301,0x303]))
        if k=='0rtt': c+=CCS+app(100)
        m.append(('c',c))
        if k=='13hrr': m.append(('s',rec(22,sh(rnd=HRR))+CCS)); m.append(('c',CCS+rec(22,ch(sni))))
        if k=='alert': m.append(('s',rec(21,bytes([R.choice([1,2,3]),R.choice([0,10,20,40,42,46,48,70,80,90,100,109,110,112,113,114,115,116,120,121,41,60])])))); return m
        if k=='odd': m.append(('s',R.choice([rec(21,b'\2\x28\2\x28'),rec(22,b''),rec(20,b'\1\1'),rec(24,b'\1\0\3abc'+bytes(16)),rec(24,b'\2\0\3abc'+bytes(16)),rec(25,b'abc'),rec(22,hsm(99,b'abc')),rec(21,R.randbytes(26)),rec(23,b''),b'\x16\3\3',rec(22,sh())[:-20],b'garbage data',b'\x80\x2e\1\3\1'+bytes(40)])))
        m.append(('s',rec(22,sh())+(CCS if R.random()<.7 else b'')+app(R.choice([30,900,3000]))+app(280)+app(69)))
        m.append(('c',CCS+app(69))); 
    elif k in('12','12resume','10','11','mid'):
        if k!='mid':
            m.append(('c',rec(22,ch(sni,() ,v),0x301)))
            if k=='12resume': m.append(('s',rec(22,sh(False,v),v)+rec(20,b'\1',v)+rec(22,R.randbytes(40),v)))
            else:
                cert=hsm(11,b'\0\0\x05\0\0\2\x30\0'); ske=hsm(12,b'\3\0\x1d\x20'+R.randbytes(32)+b'\4\3\0\4abcd')
                shd=hsm(14,b''); 
                m.append(('s',R.choice([rec(22,sh(False,v),v)+rec(22,ske,v)+rec(22,shd,v),rec(22,sh(False,v)+ske+shd,v),rec(22,sh(False,v)+shd,v),rec(22,sh(False,v)+hsm(13,b'\1\1\0\2\4\3\0\0')+shd,v)])))
                m.append(('c',rec(22,hsm(16,b'\x20'+R.randbytes(32)),v)+rec(20,b'\1',v)+rec(22,R.randbytes(40),v)))
                m.append(('s',(rec(22,hsm(4,bytes(4)+b'\0\x10'+bytes(16)),v) if R.random()<.5 else b'')+rec(20,b'\1',v)+rec(22,R.randbytes(40),v)))
    elif k=='ssl2': m.append(('c',b'\x80\x2e\1\0\2\0\x15\0\0\0\x10'+R.randbytes(37)))
    ap=lambda n: rec(23,R.randbytes(n),v)
    for _ in range(R.randint(0,5)): m.append((R.choice('cs'),b''.join(ap(R.choice([1,30,500,2000,4000])) for _ in range(R.randint(1,3)))))
    if R.random()<.4: m.append((R.choice('cs'),R.choice([rec(21,b'\1\0',v),rec(21,R.randbytes(26),v),rec(23,b'x'*19,v)])))
    return m
fr=[]
for cn in range(int(sys.argv[2])):
    c=Conn(R.choice([443,443,8443,9443,12443,993,636,465,853,5061,4443]),41234+cn%8000,v6=R.random()<.2)
    if R.random()<.95:c.hs()
    n=R.choice([1460,1460,1460,600,5000,100,3])
    for w,d in sess():
        if n==3: 
            c.raw(w=='s',0x18,d[:3]);c.raw(w=='s',0x18,d[3:]) if d[3:] else 0; continue
        for x in split(d,n if len(d)/n<40 else 1460): c.raw(w=='s',R.choice([0x10,0x18]),x); 
    if R.random()<.5:c.raw(0,0x11);c.raw(1,0x11)
    f=c.f
    if R.random()<.2 and len(f)>4: del f[R.randrange(3,len(f))]
    if R.random()<.2: i=R.randrange(len(f));f.insert(min(len(f),i+2),f[i])
    if R.random()<.15 and len(f)>5: i=R.randrange(3,len(f)-1);f[i],f[i+1]=f[i+1],f[i]
    fr+=f
open(f'tls{sys.argv[1]}.pcap','wb').write(pcap(fr)); big(fr,['tls']*len(fr),ex=8)
if len(sys.argv)>3: big(fr,['tls']*len(fr),ex=1,args=('-nr','-','-Y','tls'))
