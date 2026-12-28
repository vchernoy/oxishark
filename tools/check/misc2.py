from cmpl import *
from t1 import req,resp,body,split,chunks
from dns import msg,q,rr,RD
import random
R=random.Random(4)
def T(n,f,lt=1,args=('-nr','-'),ex=3,**k): print('>>',n);big(f,[n]*len(f),lt=lt,args=args,ex=ex,**k)
web=[('c',req()),('s',resp(b'hi')),('c',req('/2'))]+[('s',x) for x in split(resp(body),1000)]
# link types
for l in ('raw','null','sll'): 
    for v in (0,1):T(f'link {l} v6={v}',conv(80,web,link=l,v6=v),lt=LINK[l])
dn=eth(0x800,ip4(17,udp(33000,53,msg(0x100,[q('a.x')]))))
for lt,h in ((101,b''),(12,b''),(228,b''),(108,struct.pack('>I',2)),(113,struct.pack('!HHH8sH',0,1,6,bytes(8),0x800)),(276,struct.pack('!HHIHBB8s',0x800,0,2,1,0,6,bytes(8))),(9,b'\xff\3\0\x21'),(50,b'\xff\3\0\x21'),(51,b'\x11\0\0\1\0\x20\0\x21'),(104,b'\x0f\0\x08\0'),(107,b'\x18\x41\3\xcc'),(105,b'\x08\1\0\0'+bytes(18)+b'\0\0'+b'\xaa\xaa\3\0\0\0\x08\0'),(127,b'\0\0\x08\0\0\0\0\0\x08\1\0\0'+bytes(20)+b'\xaa\xaa\3\0\0\0\x08\0'),(147,b''),(192,b'\0\0\x08\0\1\0\0\0'+dn[:14]),(195,b'\x41\x88'),(239,b''),(249,bytes(40)),(229,b'')):
    T(f'lt {lt}',[h+dn[14:]],lt=lt)
# ethertypes/tunnels
inner=dn[14:]; tc=conv(80,web)
T('gre',[eth(0x800,ip4(47,b'\0\0\x08\0'+x[14:])) for x in tc])
T('ipip',[eth(0x800,ip4(4,x[14:],src=b'\1\1\1\1')) for x in tc])
T('6in4',[eth(0x800,ip4(41,x[14:],src=b'\1\1\1\1')) for x in conv(80,web,v6=1)])
T('4in6',[eth(0x86dd,ip6(4,x[14:])) for x in tc])
T('mpls',[eth(0x8847,b'\0\1\x01\x40'+x[14:]) for x in tc])
T('pppoe',[eth(0x8864,b'\x11\0\0\1'+struct.pack('!H',len(x)-12)+b'\0\x21'+x[14:]) for x in tc])
T('vxlan',[eth(0x800,ip4(17,udp(50000,4789,b'\x08\0\0\0\0\0\1\0'+x))) for x in tc])
T('geneve',[eth(0x800,ip4(17,udp(50000,6081,b'\0\0\x65\x58\0\0\1\0'+x))) for x in tc])
T('vlan3',[eth(0x800,x[14:],vlan=((0x8100,1),(0x8100,2),(0x8100,3))) for x in tc])
T('vlan9100',[eth(0x800,x[14:],vlan=((0x9100,1),)) for x in tc])
T('ah',[eth(0x800,ip4(51,b'\6\4\0\0'+bytes(20)+x[34:])) for x in tc])
# IPv6 ext headers
for nm,eh in (('hbh',b'\6\0\1\4\0\0\0\0'),('dst',b'\6\0\1\4\0\0\0\0')):
    T('ip6 '+nm,[eth(0x86dd,ip6(0 if nm=='hbh' else 60,eh+x[54:])) for x in conv(80,web,v6=1)])
T('ip opts',[eth(0x800,ip4(6,x[34:],opts=b'\x94\4\0\0')) for x in tc])
T('ip tos',[x[:15]+b'\xb8'+x[16:] for x in tc]); T('ip rf',[x[:20]+b'\x80\0'+x[22:] for x in tc]);T('df',[x[:20]+b'\x40\0'+x[22:] for x in tc])
# fragments
u=udp(50300,50400,b'\x99'*3000)
def frag(p,proto,n=1480,id=7): return [eth(0x800,ip4(proto,p[i:i+n],ident=id,flags=(0x2000 if i+n<len(p) else 0)|i//8)) for i in range(0,len(p),n)]
T('frag udp',frag(u,17)); T('frag tcp',frag(struct.pack('!HHIIBBHHH',41234,80,1,1,0x50,0x18,100,0,0)+req(e='X: '+'a'*2000+'\r\n'),6)); T('frag icmp',frag(b'\x08\0\0\0\0\1\0\1'+b'z'*3000,1)); T('frag dns',frag(udp(33000,53,msg(0x8180,[q('a.x')],[rr('a.x',16,b'\xff'+b'x'*255)]*8)),17))
T('frag dns nodefrag',frag(udp(33000,53,msg(0x8180,[q('a.x')],[rr('a.x',16,b'\xff'+b'x'*255)]*8)),17),args=('-nr','-','-o','ip.defragment:FALSE'))
T('frag tcp nodefrag',frag(struct.pack('!HHIIBBHHH',41234,80,1,1,0x50,0x18,100,0,0)+req(e='X: '+'a'*2000+'\r\n'),6),args=('-nr','-','-o','ip.defragment:FALSE'))
# snaplen
for s in (54,60,66,68,80,96,128,200,256):
    for v in (0,1): T(f'snap {s} v{v}',conv(80,web,v6=v)+[dn,eth(0x86dd,ip6(17,udp6(33000,53,msg(0x8180,[q('a.x')],[rr('b.x',1,RD[1])]*5))))]+[eth(0x800,ip4(1,b'\x08\0\0\0\0\1\0\1'+b'z'*300))],snap=s)
# padding
T('eth pad',[x+bytes(max(0,60-len(x))) for x in tc]);T('eth pad4',[x+bytes(4) for x in tc]);T('eth pad64',[x+bytes(max(0,64-len(x))) for x in tc]);T('eth trailer',[x+b'\xde\xad\xbe\xef' for x in tc])
# ip total len weird
T('iplen0',[x[:16]+b'\0\0'+x[18:] for x in tc]);T('iplen short',[x[:16]+b'\0\x20'+x[18:] for x in tc]);T('iplen long',[x[:16]+b'\x0f\xff'+x[18:] for x in tc]);T('ver5',[x[:14]+b'\x55'+x[15:] for x in tc]);T('ihl4',[x[:14]+b'\x44'+x[15:] for x in tc])
T('udp len',[eth(0x800,ip4(17,udp(50300,50400,b'\x99'*20,ln=l))) for l in (0,7,8,9,20,28,29,100)]); T('udp len dns',[eth(0x800,ip4(17,udp(33000,53,msg(0x100,[q('a.x')]),ln=l))) for l in (0,7,8,9,20,28,29,100)])
T('udp port0',[eth(0x800,ip4(17,udp(0,50400,b'\x99'*20)))]);T('udp6 ck0',[eth(0x86dd,ip6(17,udp(50300,50400,b'\x99'*20))),eth(0x86dd,ip6(17,udp(33000,53,msg(0x100,[q('a.x')])))),eth(0x86dd,ip6(17,udp(50300,50400,b'')))])
T('tcp hl',[eth(0x800,ip4(6,struct.pack('!HHIIBBHHH',41234,51000,1,1,h<<4,0x18,100,0,0)+b'\x99'*30)) for h in range(16)])
T('ntp',[eth(0x800,ip4(17,udp(123,123,bytes([b])+R.randbytes(47)))) for b in range(256)]+[eth(0x800,ip4(17,udp(123,123,b'\x23'+R.randbytes(n)))) for n in range(0,80)])
T('ntp2',[eth(0x800,ip4(17,udp(50300,123,bytes([b])+R.randbytes(67)))) for b in range(256)])
T('ssdp',[eth(0x800,ip4(17,udp(50300,1900,x))) for x in (b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n',b'NOTIFY * HTTP/1.1\r\nHOST: x\r\n\r\n',b'HTTP/1.1 200 OK\r\nST: x\r\n\r\n',b'M-SEARCH * HTTP/1.1\r\n',b'M-SEARCH * HTTP/1.1\r\nHOST: x\r\n\r\nbody',b'M-SEARCH * HTTP/1.1\n\n',b'NOTIFY  * HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc',b'NOTIFY * HTTP/1.1\r\nContent-Type: text/xml\r\nContent-Length: 4\r\n\r\n<a/>')])
def dhcp(ty,op=1,cookie=b'\x63\x82\x53\x63',extra=b''): return struct.pack('!BBBBIHH',op,1,6,0,0x3903f326,0,0)+bytes(16)+b'\2\0\0\0\0\1'+bytes(10)+bytes(192)+cookie+b'\x35\1'+bytes([ty])+extra+b'\xff'
T('dhcp',[eth(0x800,ip4(17,udp(68,67,dhcp(t,o)))) for t in range(0,20) for o in (1,2,3)]+[eth(0x800,ip4(17,udp(68,67,dhcp(1)[:240]))),eth(0x800,ip4(17,udp(68,67,dhcp(1,cookie=b'abcd')))),eth(0x800,ip4(17,udp(68,67,dhcp(1)+bytes(60)))),eth(0x800,ip4(17,udp(68,67,dhcp(1,extra=b'\x0c\x05he')))),eth(0x800,ip4(17,udp(68,67,dhcp(1,extra=b'\x35\1\2'))))])
T('ethertypes',[eth(t,R.randbytes(50)) for t in (0x88cc,0x888e,0x8863,0x86dd,0x800,0x806,0x8035,0x88e5,0x89f7,0x9000,0x1234,0x05dc,0x0026,0x0600,0x88f7,0x8892,0x22f0,0x4305,0)])
T('protos',[eth(0x800,ip4(p,R.randbytes(40))) for p in range(256)]+[eth(0x86dd,ip6(p,R.randbytes(40))) for p in range(256)]+[eth(0x800,ip4(p,b'')) for p in range(256)])
T('empty ip',[eth(0x800,ip4(17,b'')),eth(0x800,ip4(6,b'')),eth(0x800,ip4(1,b'')),eth(0x86dd,ip6(6,b'')),eth(0x86dd,ip6(17,b'')),eth(0x86dd,ip6(58,b'')),eth(0x86dd,ip6(59,b''))]); T('short frames',[eth(0x800,b'')[:n] for n in range(0,15)])
