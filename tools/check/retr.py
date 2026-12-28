from t1 import *
def go(name,first,ci,when,save=None):
    c=Conn(80,41234).hs(); c.c(req('/1')); segs=split(first,1000); st=c.at[1]
    for i,x in enumerate(segs):
        c.raw(1,0x10,x)
        if i==when: c.raw(1,0x10,segs[ci],seq=st+1000*ci)
    for k in range(3): c.ak(); c.c(req('/n%d'%k)); c.s(resp(b'<p>%d</p>'%k))
    d=pcap(c.f,times=[i*200000 for i in range(len(c.f))])
    if save: open(save,'wb').write(d)
    cmp(name,d,show=4)
go('chunked retrans seg1',chunks(body[:4500],1000),1,2,'chunk_retrans.pcap')
go('chunked retrans last-but',chunks(body[:4500],1000),3,3)
go('chunked retrans 0',chunks(body[:4500],1000),0,1)
go('CL retrans seg1',resp(body[:4500]),1,2)
go('CL retrans same',resp(body[:4500]),3,3)
