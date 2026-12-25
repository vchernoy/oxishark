import os,select,socket,time
P=select
names={n:getattr(select,n) for n in dir(select) if n.startswith('POLL')}
def show(m): return "|".join(n for n,v in names.items() if m&v and n in("POLLIN","POLLOUT","POLLERR","POLLHUP","POLLNVAL","POLLRDBAND","POLLPRI","POLLWRBAND")) or hex(m)
def look(fd,ev,t):
    p=select.poll(); p.register(fd,ev); a=time.time(); r=p.poll(t); return [show(m) for _,m in r],round(time.time()-a,2)
import threading
for ev in ("POLLRDBAND","POLLPRI","POLLIN","POLLOUT","POLLWRBAND"):
    e=names[ev]
    r,w=os.pipe(); a=look(w,e,100); threading.Timer(.3,os.close,[r]).start(); b=look(w,e,1500); c=look(w,e,100); print(ev,"pipe quiet",a,"closing",b,"closed",c)
    r,w=os.pipe(); os.write(w,b'x'*10); a=look(w,e,100); threading.Timer(.3,os.close,[r]).start(); b=look(w,e,1500); c=look(w,e,100); print(ev,"pipe unread data",a,"closing",b,"closed",c)
    x,y=socket.socketpair(); a=look(y.fileno(),e,100); threading.Timer(.3,x.close).start(); b=look(y.fileno(),e,1500); c=look(y.fileno(),e,100); print(ev,"socket quiet",a,"closing",b,"closed",c)
    x,y=socket.socketpair(); x.send(b"thanks"); a=look(y.fileno(),e,100); threading.Timer(.3,x.close).start(); b=look(y.fileno(),e,1500); c=look(y.fileno(),e,100); print(ev,"socket with data",a,"closing",b,"closed",c)
