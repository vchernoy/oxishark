from cmpl import *
sdp=b'v=0\r\no=a 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 16384 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n'
sdp2=sdp.replace(b'10.0.0.1',b'10.0.0.2').replace(b'16384',b'17000')
inv=b'INVITE sip:b@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKx\r\nFrom: <sip:a@x>;tag=1\r\nTo: <sip:b@x>\r\nCall-ID: 1@x\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n'%len(sdp)+sdp
ok=b'SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKx\r\nFrom: <sip:a@x>;tag=1\r\nTo: <sip:b@x>;tag=2\r\nCall-ID: 1@x\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n'%len(sdp2)+sdp2
rtp=lambda i:struct.pack('!BBHII',0x80,8,4711+i,0x5a3b1234+160*i,0x7f3e91aa)+b'\xd5'*160
f=[eth(0x800,ip4(17,udp(5060,5060,inv))),eth(0x800,ip4(17,udp(5060,5060,ok),True))]
for i in range(3): f+=[eth(0x800,ip4(17,udp(16384,17000,rtp(i)))),eth(0x800,ip4(17,udp(17000,16384,rtp(i)),True))]
open('voip8.pcap','wb').write(pcap(f)); big(f,['voip']*9,ex=2)
c=Conn(21,41234).hs()
c.s(b'220 ftp\r\n').c(b'USER a\r\n').s(b'331 x\r\n').c(b'PASV\r\n').s(b'227 Entering Passive Mode (10,0,0,2,200,10).\r\n').c(b'RETR f\r\n')
d=Conn(51210,41300).hs(); d.s(b'hello world, some file contents\n'*3);d.s(b'abc');d.raw(1,0x11)
open('ftp.pcap','wb').write(pcap(c.f+d.f)); big(c.f+d.f,['ftp']*30,ex=3)
c=Conn(21,41234).hs(); c.c(b'EPSV\r\n').s(b'229 Entering Extended Passive Mode (|||51210|)\r\n'); d=Conn(51210,41300).hs(); d.s(b'hello world\n')
big(c.f+d.f,['ftp epsv']*30,ex=3)
c=Conn(21,41234).hs(); c.c(b'PORT 10,0,0,1,200,10\r\n').s(b'200 ok\r\n'); d=Conn(20,51210).hs(); 
fr=[]
d=Conn(51210,20); 
# server 10.0.0.2:20 -> client 10.0.0.1:51210
x=Conn(20,51210);x.raw(1,2);x.raw(0,0x12);x.raw(1,0x10);x.s(b'hello world\n')
big(c.f+x.f,['ftp port']*30,ex=3)
# websocket upgrade then data, h2c
