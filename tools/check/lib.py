import struct,subprocess,os,sys
CLI=os.path.abspath(os.environ['OX'])
import shutil
C=CLI

ENV=dict(os.environ,OXISHARK_COMPAT=os.environ['CV'])
def cks(d):
    if len(d)%2:d+=b'\0'
    t=sum(struct.unpack('!%dH'%(len(d)//2),d))
    while t>>16:t=(t&0xffff)+(t>>16)
    return ~t&0xffff
def ip4(proto,p,back=False,src=b'\x0a\0\0\1',dst=b'\x0a\0\0\2',ttl=64,opts=b'',ident=1,flags=0,tot=None):
    if back:src,dst=dst,src
    h=struct.pack('!BBHHHBBH',0x45+len(opts)//4,0,tot or 20+len(opts)+len(p),ident,flags,ttl,proto,0)+src+dst+opts
    return h[:10]+struct.pack('!H',cks(h))+h[12:]+p
def ip6(proto,p,back=False,hl=64):
    a=bytes.fromhex('20010db8000000000000000000000001');b=bytes.fromhex('20010db8000000000000000000000002')
    if back:a,b=b,a
    return struct.pack('!IHBB',0x60000000,len(p),proto,hl)+a+b+p
def udp(s,d,p,ln=None,ck=0): return struct.pack('!4H',s,d,ln if ln is not None else 8+len(p),ck)+p
def udp6(s,d,p): return udp(s,d,p,ck=0x1234)
E1=bytes.fromhex('020000000002020000000001'); E2=bytes.fromhex('020000000001020000000002')
def eth(ty,p,back=False,vlan=()):
    t=b''.join(struct.pack('!HH',*v) for v in vlan)
    return (E2 if back else E1)+t+struct.pack('!H',ty)+p
def pcap(frames,lt=1,snap=65535,times=None):
    o=bytearray(struct.pack('<IHHiIII',0xa1b2c3d4,2,4,0,0,max(snap,65535),lt))
    for i,f in enumerate(frames):
        orig=len(f)
        if isinstance(f,tuple): f,orig=f
        us=(times[i] if times else i*1000)
        g=f[:snap]
        o+=struct.pack('<4I',1700000000+us//1000000,us%1000000,len(g),orig)+g
    return bytes(o)
class Conn:
    def __init__(s,port,client=41234,v6=False,vlan=(),opts=False,win=8192,link='eth'):
        s.p=port;s.cl=client;s.at=[1000,5000];s.f=[];s.v6=v6;s.vlan=vlan;s.win=win;s.link=link
    def raw(s,server,flags,data=b'',seq=None,ack=None,win=None,opts=b'',urg=0,adv=True):
        ports=(s.p,s.cl) if server else (s.cl,s.p)
        sq=s.at[server] if seq is None else seq
        ak=(s.at[not server] if ack is None else ack) if flags&0x10 else 0
        h=struct.pack('!HHIIBBHHH',*ports,sq&0xffffffff,ak&0xffffffff,(5+len(opts)//4)<<4|(flags>>8&15),flags&255,s.win if win is None else win,0,urg)+opts+data
        s.emit(6,h,server)
        if seq is None and adv: s.at[server]+=len(data)+(flags&3!=0)
    def emit(s,proto,h,server):
        p=(ip6 if s.v6 else ip4)(proto,h,server)
        if s.link=='eth': s.f.append(eth(0x86dd if s.v6 else 0x800,p,server,s.vlan))
        elif s.link=='raw': s.f.append(p)
        elif s.link=='null': s.f.append(struct.pack('<I',30 if s.v6 else 2)+p)
        elif s.link=='sll': s.f.append(struct.pack('!HHH8sH',0,1,6,E1[6:12]+b'\0\0',0x86dd if s.v6 else 0x800)+p)
    def hs(s,o1=b'',o2=b''):
        s.raw(0,2,opts=o1);s.raw(1,0x12,opts=o2);s.raw(0,0x10);return s
    def c(s,d,fl=0x18): s.raw(0,fl,d);return s
    def s(s,d,fl=0x18): s.raw(1,fl,d);return s
    def ak(s,server=0): s.raw(server,0x10);return s
def conv(port,msgs,**k):
    c=Conn(port,**k).hs()
    for w,d in msgs: c.raw(w=='s',0x18,d)
    c.raw(0,0x11);c.raw(1,0x11);c.raw(0,0x10)
    return c.f
def run(exe,data,args,env=ENV):
    r=subprocess.run([exe,*args],input=data,env=env,capture_output=True,timeout=120)
    return r
LINK={'eth':1,'raw':101,'null':0,'sll':113}
stat={}
def cmp(name,data,args=('-nr','-'),show=4,compat=os.environ['CV']):
    env=dict(ENV,OXISHARK_COMPAT=compat)
    a=run('tshark',data,args,env);b=run(C,data,args,env)
    A=a.stdout.split(b'\n');B=b.stdout.split(b'\n')
    bad=0;m=sum(b'[oxishark] ' in x for x in B)
    if len(A)!=len(B): print('##',name,args,'LINES',len(A),len(B),a.returncode,b.returncode,a.stderr[-200:],b.stderr[-200:])
    if b.returncode!=a.returncode: print('##',name,args,'EXIT',a.returncode,b.returncode,b.stderr[-300:])
    for x,y in zip(A,B):
        if x!=y and b'[oxishark] ' not in y:
            bad+=1
            if bad<=show: print('##',name,args);print('  T',x.decode('utf8','replace')[:300]);print('  O',y.decode('utf8','replace')[:300])
    stat[name]=(len(B)-1,m,bad)
    return bad
def done():
    n=sum(v[0] for v in stat.values());m=sum(v[1] for v in stat.values());b=sum(v[2] for v in stat.values())
    print('total',n,'marked',m,'BAD',b)
