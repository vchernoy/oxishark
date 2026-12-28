from cmpl import *
# QUIC then short header, different streams; TFTP
f=[];
tf=lambda s,d,p,b=False: eth(0x800,ip4(17,udp(s,d,p),b))
f=[tf(50300,69,b'\0\1file.txt\0octet\0'),tf(51000,50300,b'\0\3\0\1'+b'hello world'*10,True),tf(50300,51000,b'\0\4\0\1'),tf(51000,50300,b'\0\5\0\1not found\0',True)]
big(f,['tftp']*9)
# STUN then other peers; RTSP setup
rt=Conn(554,41234).hs()
rt.c(b'SETUP rtsp://x/1 RTSP/1.0\r\nCSeq: 1\r\nTransport: RTP/AVP;unicast;client_port=52000-52001\r\n\r\n').s(b'RTSP/1.0 200 OK\r\nCSeq: 1\r\nTransport: RTP/AVP;unicast;client_port=52000-52001;server_port=53000-53001\r\nSession: 1\r\n\r\n')
rtp=lambda i:struct.pack('!BBHII',0x80,96,4711+i,0x5a3b1234+160*i,0x7f3e91aa)+b'\xd5'*160
big(rt.f+[tf(53000,52000,rtp(i),True) for i in range(3)]+[tf(53001,52001,b'\x80\xc8\0\6'+b'x'*24,True)],['rtsp']*20)
# SIP over TCP setup, H.323 ignore; WebRTC; SAP
# HTTP upgrade
c=Conn(80,41234).hs(); c.c(b'GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: x\r\n\r\n').s(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n').c(b'\x81\x85abcd12345').s(b'\x81\x05hello').s(b'\x82\x7e\x01\x00'+b'a'*256).s(b'\x88\0')
big(c.f,['ws']*20,ex=3)
c=Conn(80,41234).hs(); c.c(b'GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\n\r\n').s(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n').c(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n').s(b'\0\0\0\4\0\0\0\0\0')
big(c.f,['h2c']*20,ex=3)
