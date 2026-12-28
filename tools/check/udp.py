from cmpl import *
import random,sys
R=random.Random(int(sys.argv[1]) if len(sys.argv)>1 else 5);fr=[];lab=[]
def add(n,f):fr.append(f);lab.append(n)
pay=lambda:R.choice([R.randbytes(R.choice([1,2,4,5,8,12,16,20,24,28,32,40,48,60,100,172,300,1000])),bytes(R.randint(1,60)),bytes([R.randint(0,255)])*R.randint(1,60),(b'hello world '*9)[:R.randint(1,90)],bytes(R.choice([0,0,0,1,2,3,4,0xff,R.randint(0,255)]) for _ in range(R.randint(1,80)))])
for port in range(1,65536,1):
    p=pay()
    add(f'udp port{port}',eth(0x800,ip4(17,udp(50000+R.randint(200,3000),port,p)) ) if R.random()<.7 else eth(0x86dd,ip6(17,udp6(50000+R.randint(200,3000),port,p))))
for i in range(40000):
    p=pay(); add(f'udp rnd',eth(0x800,ip4(17,udp(50200+R.randint(0,3000),50200+R.randint(0,3000),p))))
big(fr,lab,ex=1)
for i in (6221,29608,41636,48576,60125,61688): print(lab[i],fr[i][54:].hex()[:80])
ps=[]
from collections import Counter
# search what triggers
fr2=[];lab2=[]
for i in range(30000):
    p=R.randbytes(R.choice([8,12,20])); fr2.append(eth(0x86dd,ip6(17,udp6(R.randint(50200,53200),R.randint(50200,53200),p))));lab2.append('six '+p.hex())
a=run('tshark',pcap(fr2),('-nr','-')).stdout.decode().split('\n')
for x,l,f in zip(a,lab2,fr2):
    if 'DNP' in x: print(x[40:],l,f[54:62].hex())
