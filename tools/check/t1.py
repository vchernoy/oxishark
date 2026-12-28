from lib import *
import gzip
req=lambda p='/x',m='GET',e='': (f'{m} {p} HTTP/1.1\r\nHost: h\r\n{e}\r\n').encode()
def resp(b,ct='text/html',e='',line='HTTP/1.1 200 OK',cl=True): return (f'{line}\r\nContent-Type: {ct}\r\n{e}'+(f'Content-Length: {len(b)}\r\n' if cl else '')+'\r\n').encode()+b
def chunks(b,n,ct='text/html'):
    o=f'HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nTransfer-Encoding: chunked\r\n\r\n'.encode()
    for i in range(0,len(b),n): o+=b'%x\r\n%s\r\n'%(len(b[i:i+n]),b[i:i+n])
    return o+b'0\r\n\r\n'
def split(d,n): return [d[i:i+n] for i in range(0,len(d),n)]
P=[]
def add(n,f,lt=1,**k): P.append((n,pcap(f,lt,**k)))
body=b'hello world, this is text\n'*200
for v6 in (0,1):
  for vlan in ((),((0x8100,5),),((0x88a8,5),(0x8100,6))):
    add(f'web v6={v6} vlan={vlan}',conv(80,[('c',req()),('s',resp(b'hi'))]+[('c',req('/2'))]+[('s',x) for x in split(resp(body),1000)],v6=v6,vlan=vlan))
for port in (8080,8000,3128,81,8888,1080,8008,8081,3132,5985,11371,1900,2869,2710,8443,443,9443,12345,8088,591):
    add(f'http port {port}',conv(port,[('c',req()),('s',resp(b'hi')),('c',req('/2'))]+[('s',x) for x in split(resp(body),1000)]+[('c',req('/3'))]+[('s',x) for x in split(chunks(body,700),900)]))
    add(f'http port {port} connect',conv(port,[('c',b'CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n'),('s',b'HTTP/1.1 200 Connection established\r\n\r\n'),('c',b'\x16\x03\x01\0\x05aaaaa'),('s',b'zzz'),('c',b'hello')]))
for n in (100,512,1000,1460):
  for cn in (1,7,100,1000,4096):
    if cn==1 and n<500: continue
    add(f'chunks seg{n} chunk{cn}',conv(80,[('c',req())]+[('s',x) for x in split(chunks(body,cn),n)]+[('c',req('/z')),('s',resp(b'q'))]))
add('pipelined',conv(80,[('c',req('/1')+req('/2')+req('/3')),('s',resp(b'a')+resp(b'b')+resp(b'c'))]))
two=resp(body)+resp(body)+resp(b'x')
for n in (333,1460,5000,5400): add(f'pipelined seg{n}',conv(80,[('c',req('/1')+req('/2')+req('/3'))]+[('s',x) for x in split(two,n)]))
for i in (1,5,10,16,17,18,30,40,45): 
    r=req('/abc',e='Accept: */*\r\n'); add(f'split req {i}',conv(80,[('c',r[:i]),('c',r[i:]),('s',resp(b'ok'))]))
add('post100',conv(80,[('c',b'POST /p HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n'),('s',b'HTTP/1.1 100 Continue\r\n\r\n'),('c',b'{"a":1}'),('s',resp(b'{}','application/json',line='HTTP/1.1 201 Created'))]))
for st in ('204 No Content','304 Not Modified','404 Not Found','101 Switching Protocols','500 ','302 Found','200','999 Weird'):
    add('status '+st,conv(80,[('c',req()),('s',(f'HTTP/1.1 {st}\r\nContent-Type: text/html\r\n\r\n').encode()),('c',req()),('s',resp(b'<html>',line='HTTP/1.1 '+st)),('c',req('/4'))]))
for m in 'GET POST PUT DELETE HEAD OPTIONS PATCH TRACE PROPFIND MKCOL REPORT M-SEARCH NOTIFY SUBSCRIBE FOO get LOCK CCM_POST RPC_IN_DATA BREW PURGE'.split():
    add('method '+m,conv(80,[('c',req(m=m)),('s',resp(b'<html>')),('c',req(m=m,e='Content-Length: 3\r\n')+b'abc')]))
for u in ('/a b','/a\\b','/"q"','/%41%00','/\x7f','/\t','/é','/a\x1b[31m','*','http://h/x','','/a'+'b'*300,"/a'b",'/a&b<c>'):
    add('uri '+repr(u[:20]),conv(80,[('c',f'GET {u} HTTP/1.1\r\nHost: h\r\n\r\n'.encode()),('s',resp(b'<html>'))]))
for l in ('HTTP/1.0 200 OK','HTTP/1.1 200 OK ','HTTP/2 200','HTTP/1.1  200 OK','HTTP/1.1 200 \\n','HTTP/1.1 200 OK\tx','HTTP/0.9 200 OK','ICY 200 OK'):
    add('line '+repr(l),conv(80,[('c',req()),('s',resp(b'<html>',line=l)),('s',b'more data')]))
add('lf only',conv(80,[('c',b'GET / HTTP/1.1\nHost: h\n\n'),('s',b'HTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 2\n\nhi')]))
add('no cl',conv(80,[('c',req()),('s',resp(b'hi',cl=False)),('s',b'more'),('s',b'and more')]))
add('no cl no ct',conv(80,[('c',req()),('s',b'HTTP/1.0 200 OK\r\n\r\nabcdef'),('s',b'more'),('s',b'and more')]))
add('09',conv(80,[('c',b'GET /\r\n'),('s',b'<html>hi</html>')]))
add('ws',conv(80,[('c',req(e='Upgrade: websocket\r\nConnection: Upgrade\r\n')),('s',b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n'),('c',b'\x81\x85abcd12345'),('s',b'\x81\x02hi')]))
for ct in ('text/html; charset=utf-8','TEXT/html','multipart/byteranges; boundary=a','image/jpeg','image/gif','','application/x-unknown','text/x-foo','application/vnd.a+json','application/hal+json','application/geo+json','application/xhtml+xml','application/dash+xml','application/rdf+xml','application/grpc','video/quicktime','audio/mpeg','message/http','application/json;','application/jsonp','text/json','text/x-json','*/*','html','application/vnd.a+xml','application/sdp','application/x-amf','application/sparql-query','application/cbor','application/ocsp-request','application/x-pem-file','application/pkix-cert','application/vnd.ms-excel','application/vnd.ms-fontobject','application/opensearchdescription+xml','text/vcard','text/calendar','text/xsl','application/x-www-form-urlencoded; charset=x','image/jpg','application/x-java-serialized-object','application/x-ns-proxy-autoconfig','application/reports+json','application/x-woff','video/x-flv','application/rtf','application/msword','application/x-rar-compressed','application/activity+json','application/vnd.oci.image.manifest.v1+json','application/problem+xml','application/samlmetadata+xml','application/x-7z-compressed','application/x-bzip2','application/octetstream','application/unknown','application/binary','application/force-download','audio/wav','audio/aac','application/vnd.android.package-archive','application/x-chrome-extension','application/x-msdownload','application/x-executable','application/x-ndjson'):
    b=b'{"a":1}' if 'json' in ct else b'<?xml version="1.0"?><a>b</a>' if 'xml' in ct else b'a=b&c=d'
    add('ct '+ct,conv(80,[('c',req()),('s',resp(b,ct)),('c',b'POST / HTTP/1.1\r\nContent-Type: '+ct.encode()+b'\r\nContent-Length: %d\r\n\r\n'%len(b)+b)]+[('s',x) for x in split(resp(b*200,ct),700)]))
if __name__=='__main__':
    for n,d in P: cmp(n,d,show=3)
    done()
