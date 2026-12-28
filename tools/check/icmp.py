from lib import *
import sys
fr=[];lab=[]
def add(n,f): fr.append(f);lab.append(n)
q4=ip4(17,udp(1000,53,b'\x12\x34\1\0\0\1\0\0\0\0\0\0\1a\0\0\1\0\1')); qt=ip4(6,struct.pack('!HHIIBBHHH',1000,80,1,0,0x50,2,100,0,0))
def ic(t,c,rest): 
    b=struct.pack('!BBH',t,c,0)+rest; return b[:2]+struct.pack('!H',cks(b))+b[4:]
for t in range(256):
    for c in ((0,1,2,3,4,13,15,16,17,255) if t<48 or t in(253,254) else (0,1)):
        for nm,r in (('q4',bytes(4)+q4),('qt',bytes(4)+qt[:28]),('id',b'\0\1\0\2'+b'abcdefgh'*4),('short',b''),('4',bytes(4))):
            if nm in('q4','qt') and t not in (3,4,5,11,12): continue
            for v in (0,1): add(f'icmp t{t} c{c} {nm} v{v}',eth(0x800,ip4(1,ic(t,c,r)),vlan=((0x8100,5),) if v else ()))
q6=ip6(17,udp6(1000,53,b'\x12\x34\1\0\0\1\0\0\0\0\0\0\1a\0\0\1\0\1'))
tgt=bytes.fromhex('fe800000000000000000000000000009')
def L(t,m=b'\2\0\0\0\0\x09'): return bytes([t,(len(m)+9)//8])+m
for t in range(256):
    for c in ((0,1,2,3,4,5,6,7,8) if t<8 or 126<t<162 else (0,)):
        rs=[('id',b'\0\1\0\2'+b'abcdefgh'*4),('short',b''),('4',bytes(4))]
        if t<8: rs.append(('q6',bytes(4)+q6))
        if t in(133,134,135,136,137):
            for fl in (0,0x20,0x40,0x60,0x80,0xa0,0xc0,0xe0):
                base={133:bytes(4),134:b'\x40\0\0\0'+bytes(8),135:bytes(4)+tgt,136:bytes([fl,0,0,0])+tgt,137:bytes(4)+tgt+tgt}[t]
                if t!=136 and fl:break
                for on,o in (('none',b''),('src',L(1)),('tgt',L(2)),('both',L(1)+L(2)),('two',L(1)+L(1,b'\2\0\0\0\0\x0a')),('two2',L(2)+L(2,b'\2\0\0\0\0\x0a')),('mtu',b'\5\1\0\0\0\0\5\xdc'),('pfx',b'\3\4\x40\xc0'+bytes(12)+tgt),('nonce',b'\x0e\1abcdef'),('zero',b'\1\0'),('cut',b'\1\1\2'),('unk',b'\xc8\1abcdef'),('eui',b'\1\2'+b'12345678'+bytes(6)),('rdnss',b'\x19\3\0\0\0\0\0\1'+tgt)):
                    rs.append((f'fl{fl} {on}',base+o))
        if t in(130,131,132): rs.append(('mld',bytes(4)+tgt)); rs.append(('mld2',bytes(4)+tgt+b'\2\x7d\0\0')); rs.append(('mld2s',bytes(4)+tgt+b'\2\x7d\0\1'+tgt));rs.append(('mld0',bytes(4)+bytes(16)))
        if t==143: 
            for ty in range(1,8): rs.append((f'mldr{ty}',b'\0\0\0\1'+bytes([ty,0,0,0])+tgt))
            rs.append(('mldr0',b'\0\0\0\0'))
        for nm,r in rs: add(f'icmp6 t{t} c{c} {nm}',eth(0x86dd,ip6(58,ic(t,c,r),hl=255)))
# echo sizes & times
for n in range(0,70):
    add(f'echo len {n}',eth(0x800,ip4(1,ic(8,0,b'\0\1'+struct.pack('!H',n)+bytes(range(n))))))
    add(f'echo6 len {n}',eth(0x86dd,ip6(58,ic(128,0,b'\0\1'+struct.pack('!H',n)+bytes(range(n))))))
import itertools
for ts in (1700000000,1600000000,0,1,2**31,1<<33):
    for us in (0,5,123456,999999,1000000):
        for f in ('<QQ','>QQ','<II','>II','<Q','>Q','>QI','<QI'):
            try: b=struct.pack(f,*(ts,us)[:len(f)-1])
            except struct.error: continue
            for t in (8,0,128,129):
                for tail in (0,8,16,40,48):
                    d=b+bytes(range(0x10,0x10+tail)); r=ic(t,0,b'\0\1\0\x01'+d)
                    add(f'echo ts {ts} {us} {f} t{t} tail{tail}',eth(0x800,ip4(1,r)) if t<9 else eth(0x86dd,ip6(58,r)))
R=__import__('random').Random(int(sys.argv[1]) if len(sys.argv)>1 else 1)
for i in range(6000):
    d=R.randbytes(R.choice([1,4,8,12,16,20,24,32,40,48,56,64,100]))
    r=ic(R.choice([8,0,13,14,15,17]),0,struct.pack('!HH',i,1)+d)
    add(f'echo rnd {len(d)}',eth(0x800,ip4(1,r)))
# error messages: quoted variants
for t,c in ((3,3),(3,4),(11,0),(5,1),(12,0),(3,0)):
    for inner in (q4,qt,qt[:28],q4[:28],ip4(1,ic(8,0,b'\0\1\0\1abc')),ip4(1,ic(3,3,bytes(4)+q4)),ip4(6,b'ab'),ip4(17,b'abcd'),ip4(50,bytes(8)),ip4(17,udp(1,2,b'x'*600))[:548],b'',b'\x45',b'junkjunkjunk',ip4(17,udp(5000,443,b'\xc3\0\0\0\1'+bytes(60)))[:100],ip4(6,struct.pack('!HHIIBBHHH',1000,80,1,0,0x50,0x18,100,0,0)+b'GET / HTTP/1.1\r\n\r\n'),ip4(6,struct.pack('!HHIIBBHHH',1000,443,1,0,0x50,0x18,100,0,0)+b'\x16\3\1\0\5abcde')):
        for u in (bytes(4),b'\0\0\5\xdc'):
            add(f'err {t}/{c} inner{len(inner)}',eth(0x800,ip4(1,ic(t,c,u+inner))))
            if t==3: add(f'err ext {t}/{c}',eth(0x800,ip4(1,ic(t,c,b'\0\x20\0\0'+(inner+bytes(128))[:128]+b'\x20\0\0\0\0\x08\1\1\0\0\1\1'))))
data=pcap(fr)
for lt in ('4.2.2',):
    a=run('tshark',data,('-nr','-'));b=run(C,data,('-nr','-'))
    A=a.stdout.split(b'\n');B=b.stdout.split(b'\n');print(len(A),len(B),b.returncode,b.stderr[-200:]);bad=0;m=0;seen={}
    for i,(x,y) in enumerate(zip(A,B)):
        m+=b'[oxishark] ' in y
        if x!=y and b'[oxishark] ' not in y:
            bad+=1
            k=' '.join(lab[i].split()[:2]);seen[k]=seen.get(k,0)+1
            if seen[k]>1:continue
            print('##',i+1,lab[i]);print('  T',x.decode('utf8','replace')[:360]);print('  O',y.decode('utf8','replace')[:360])
    print('marked',m,'BAD',bad,seen)
