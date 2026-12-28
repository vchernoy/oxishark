from lib import *
def nm(s):
    if isinstance(s,bytes):return s
    return b''.join(bytes([len(l)])+l.encode('latin1') for l in s.split('.') if l)+b'\0'
def q(n,t=1,c=1): return nm(n)+struct.pack('!HH',t,c)
def rr(n,t,d,c=1,ttl=60): return nm(n)+struct.pack('!HHIH',t,c,ttl,len(d))+d
def msg(fl,qs=(),an=(),ns=(),ar=(),id=0x1234): return struct.pack('!6H',id,fl,len(qs),len(an),len(ns),len(ar))+b''.join(qs)+b''.join(an)+b''.join(ns)+b''.join(ar)
S=lambda s:bytes([len(s)])+s
RD={1:b'\1\2\3\4',2:nm('ns.x'),5:nm('c.x'),6:nm('m.x')+nm('r.x')+struct.pack('!5I',1,2,3,4,5),12:nm('p.x'),13:S(b'cpu')+S(b'os'),14:nm('a.x')+nm('b.x'),15:b'\0\x0a'+nm('mx.x'),16:S(b'hello')+S(b'world'),17:nm('a.x')+nm('b.x'),18:b'\0\1'+nm('a.x'),24:bytes(18)+nm('x')+b'abcd',25:b'\0\0\3\5'+b'k'*8,28:b' \1\r\xb8'+bytes(11)+b'\1',29:bytes(16),33:struct.pack('!3H',1,2,443)+nm('t.x'),35:struct.pack('!HH',1,2)+S(b'u')+S(b'E2U+sip')+S(b'!^.*$!x!')+nm('.'),39:nm('d.x'),41:b'',43:struct.pack('!HBB',1,8,2)+b'x'*32,44:b'\1\1'+b'f'*20,46:struct.pack('!HBBIIIH',1,8,2,60,1700000000,1600000000,7)+nm('x')+b's'*16,47:nm('n.x')+b'\0\1\x40',48:struct.pack('!HBB',257,3,8)+b'k'*32,50:b'\1\0\0\1\1a\4hhhh\0\1\x40',51:b'\1\0\0\1\1a',52:b'\3\1\1'+b'x'*32,53:b'\3\1\1'+b'x'*32,59:struct.pack('!HBB',1,8,2)+b'x'*32,60:struct.pack('!HBB',257,3,8)+b'k'*32,61:b'pgp',62:struct.pack('!IH',1,1)+b'\0\1\x40',64:b'\0\1'+nm('s.x'),65:b'\0\1'+nm('.')+b'\0\1\0\3\2h2',99:S(b'v=spf1'),256:struct.pack('!HH',1,2)+b'http://x',257:b'\0'+S(b'issue')+b'ca',249:nm('a')+bytes(16),250:nm('hmac')+bytes(16),255:b'',10:b'xx',32769:struct.pack('!HBB',1,8,2)+b'x'*32,65534:b'x',108:bytes(6),109:bytes(8)}
P=[]
def u(n,m,p=53,**k): P.append((n,m,p))
if __name__=='__main__':
  for t,d in RD.items():
    for c in (1,3,255,254,0x8001,4):
        u(f'rr t{t} c{c}',msg(0x8180,[q('a.x',t,c)],[rr(b'\xc0\x0c',t,d,c)]))
        u(f'rr2 t{t} c{c}',msg(0x8180,[q('a.x',t)],[rr('b.x',t,d,c),rr('b.x',1,RD[1])],[rr('.',t,d)],[rr('.',41,b'',4096)]))
    for cut in (1,2,5):
        if len(d)>cut: u(f'rr short t{t} -{cut}',msg(0x8180,[q('a.x',t)],[rr('a.x',t,d[:-cut])]))
    u(f'rr long t{t}',msg(0x8180,[q('a.x',t)],[rr('a.x',t,d+b'zz'),rr('a.x',1,RD[1])]))
    u(f'rr empty t{t}',msg(0x8180,[q('a.x',t)],[rr('a.x',t,b''),rr('a.x',1,RD[1])]))
  for f in range(0,65536,0x0100*8+1): u(f'flags {f:04x}',msg(f,[q('a.x')]))
  for op in range(16):
    for r in range(16): u(f'op{op} r{r}',msg(0x8000|op<<11|r,[q('a.x',6)],[rr('a.x',1,RD[1])])) 
    u(f'q op{op}',msg(op<<11,[q('a.x',6)],[rr('a.x',255,b'',255,0)],[rr('a.x',1,RD[1])]))
    u(f'q op{op} empty',msg(op<<11))
  for n in ('','a','A.B.c','a b.x','a\\b.x','"q".x',"it's.x",'a\x01b.x','\x1b[31m.x','caf\xc3\xa9.x','xn--caf-dma.x','\xff.x','_dns-sd._udp.x','a'*63+'.'+'b'*63+'.'+'c'*63+'.'+'d'*61,'*.x','a..b','x'*63,'a,b.x','a\x7f.x','1.2.3.4.in-addr.arpa','a@b.x','a:b.x','-.x','<Root>','a%b.x',"a(b).x",'\x00.x','a\tb.x'):
    for t in (1,28,12,255,65,16): u(f'name {n[:12]!r} {t}',msg(0x100,[q(n,t)]))
    u(f'name ans {n[:12]!r}',msg(0x8180,[q('a.x',5)],[rr('a.x',5,nm(n)),rr('a.x',2,nm(n)),rr('a.x',15,b'\0\1'+nm(n)),rr('a.x',33,b'\0\1\0\1\0\1'+nm(n)),rr('a.x',12,nm(n)),rr('a.x',6,nm(n)+nm(n)+bytes(20)),rr('a.x',47,nm(n)+b'\0\1\x40')]))
  for lab in (b'\x03a.b\1x\0',b'\xc0\x0c',b'\xc0\xff',b'\x40ab\0',b'\x41\3abc\0',b'\x80a\0',b'\3ab',b'\1a'*127+b'\0',b'\1a'*140+b'\0'):
    u(f'lab {lab[:6]}',msg(0x100,[q(lab)])); u(f'lab2 {lab[:6]}',msg(0x8180,[q('a.x')],[rr(lab,1,RD[1]),rr('a.x',5,lab)]))
  for k in (13,): 
    for a in (S(b'')+S(b''),S(b'a b')+S(b'x\x01y'),S(b'\\')+S(b'"'),S(b'\xc3\xa9')+S(b'z')): u(f'hinfo {a}',msg(0x8180,[q('a.x',13)],[rr('a.x',13,a)]))
  for fl in (b'',b'U',b's',b'\\',b'aa'): u(f'naptr {fl}',msg(0x8180,[q('a.x',35)],[rr('a.x',35,b'\0\1\0\2'+S(fl)+S(b'svc')+S(b're')+nm('t.x'))]))
  u('trail',msg(0x100,[q('a.x')])+b'xxxx'); u('cut',msg(0x100,[q('a.x'),q('b.x')])[:-3]); u('hdr',msg(0x100)[:11]);u('hdr12',msg(0x100)); u('noans',msg(0x8180)); u('2q',msg(0x100,[q('a.x'),q('b.x',28)])); u('10q',msg(0x100,[q(f'n{i}.x') for i in range(10)])); u('edns do',msg(0x100,[q('a.x')],(),(),[rr('.',41,b'\0\x0a\0\x08'+b'c'*8,1232,0x8000)])); u('ext rcode',msg(0x8180,[q('a.x')],(),(),[rr('.',41,b'',1232,0x01000000)])); u('ext rcode2',msg(0x8186,[q('a.x')],(),(),[rr('.',41,b'',1232,0x01000000)]))
  for t in list(range(1,70))+[99,100,103,104,105,108,109,249,250,251,252,253,254,255,256,257,258,259,260,261,32768,32769,65280,65535]: u(f'qtype {t}',msg(0x100,[q('a.x',t)]))
  base=list(P)
  for port in (53,5353,5355):
    fr=[];
    for i,(n,m,_) in enumerate(base):
        fr.append(eth(0x800,ip4(17,udp(33000+i%20000 if port!=5353 else 5353,port,m))))
        fr.append(eth(0x86dd,ip6(17,udp6(port,33000+i%20000,m))))
    data=pcap(fr)
    a=run('tshark',data,('-nr','-'));b=run(C,data,('-nr','-'))
    A=a.stdout.split(b'\n');B=b.stdout.split(b'\n');print(port,len(A),len(B),b.returncode,b.stderr[-200:]); bad=0;m=0;seen=set()
    for i,(x,y) in enumerate(zip(A,B)):
        m+=b'[oxishark] ' in y
        if x!=y and b'[oxishark] ' not in y:
            bad+=1
            k=' '.join(base[i//2][0].split()[:2]) if i//2<len(base) else ''
            if k in seen:continue
            seen.add(k);print('##',port,base[i//2][0]);print('  T',x.decode('utf8','replace')[60:360]);print('  O',y.decode('utf8','replace')[60:360])
    print('port',port,'marked',m,'BAD',bad)
    if port==53:
        mk={}
        for i,y in enumerate(B[:-1]):
            k=base[i//2][0]
            mk.setdefault(k,[]).append(b'[oxishark] ' in y)
        print([k for k,v in mk.items() if all(v) and k.startswith(('rr t','name'))][:80])
        print([k for k,v in mk.items() if any(v) and not all(v)][:40])
