from cmpl import *
import random,sys
R=random.Random(5);fr=[];lab=[]
def arp(op,sm,si,tm,ti,hw=1,pt=0x800,hl=6,pl=4): return struct.pack('!HHBBH',hw,pt,hl,pl,op)+sm+si+tm+ti
macs=[bytes([2,0,0,0,0,i]) for i in range(5)]+[b'\xff'*6,bytes(6),bytes.fromhex('01005e000001')]
ips=[bytes([10,0,0,i]) for i in range(5)]+[bytes(4),b'\xff'*4,bytes([224,0,0,1]),bytes([169,254,1,1])]
def add(n,f):fr.append(f);lab.append(n)
for i in range(6000):
    a=arp(R.choice([1,1,1,2,2,2,3,4,8,9,10,23,25,0,65535]) if R.random()<.3 else R.choice([1,2]),R.choice(macs),R.choice(ips),R.choice(macs),R.choice(ips))
    vl=R.choice([(),(),((0x8100,5),),((0x88a8,5),),((0x8100,5),(0x8100,6)),((0x9100,1),)])
    p=R.choice([0,0,18,18,14,4,20])
    pad=R.choice([bytes(p),bytes(p),bytes(p),b'\x55'*p])
    dst=R.choice([b'\xff'*6,macs[1]])
    f=dst+R.choice(macs[:5])+b''.join(struct.pack('!HH',*v) for v in vl)+b'\x08\x06'+a+pad
    add(f'arp vl{len(vl)} pad{p}',f)
for hw,pt,hl,pl in ((6,0x800,6,4),(1,0x86dd,6,16),(1,0x800,8,4),(1,0x800,0,4),(1,0x800,6,0),(0,0x800,6,4),(15,0x800,6,4)):
    for op in(1,2): add(f'arp hw{hw} {pt} {hl} {pl}',eth(0x806,arp(op,b'\1'*hl,b'\2'*pl,b'\3'*hl,b'\4'*pl,hw,pt,hl,pl)))
a=arp(1,macs[0],ips[0],bytes(6),ips[1])
for n in range(28): add('arp cut',eth(0x806,a[:n]))
big(fr,lab);big(fr,lab,('-r','-'))
for lt,h in ((113,struct.pack('!HHH8sH',0,1,6,macs[0]+b'\0\0',0x806)),(276,struct.pack('!HHIHBB8s',0x806,0,2,1,0,6,macs[0]+b'\0\0'))):
    big([h+a,h+a+bytes(18)],['a','b'],lt=lt)
