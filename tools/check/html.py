from t1 import *
import zlib
from subprocess import run as _r
PNG=bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c6360000002000100e221bc330000000049454e44ae426082")
bs={'xhtml':b'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "x">\n<html><body>hi</body></html>','ws xml':b'\n  <?xml version="1.0"?><a/>','html':b'<!DOCTYPE html>\n<html></html>','?php':b'<?php echo 1 ?>','xmlonly':b'<?xml version="1.0"?>','plain a':b'<a>b</a>','png':PNG,'gif':b'GIF89a\1\0\1\0\0\0\0;','jpg':b'\xff\xd8\xff\xe0\0\x10JFIF\0\1\1\0\0\1\0\1\0\0\xff\xd9','json':b'{"a":1}','jsonarr':b'[1,2,3]','zip':b'PK\3\4'+b'\0'*40,'pdf':b'%PDF-1.4\n','elf':b'\x7fELF\2\1\1'+b'\0'*60,'riff':b'RIFF\x10\0\0\0WEBPVP8 ','mp4':b'\0\0\0\x18ftypmp42\0\0\0\0mp42isom','der':bytes.fromhex('3003020101'),'ocsp':bytes.fromhex('30030a0101'),'pb':b'\x08\x96\x01','ndjson':b'{"a":1}\n{"b":2}\n','mp3':b'\xff\xfb\x90\x64'+b'\0'*413,'id3':b'ID3\3\0\0\0\0\0\0','ts':b'\x47\x40\0\x10'+b'\0'*184,'fcgi':b'\1\1\0\1\0\x08\0\0','http':b'GET / HTTP/1.1\r\n\r\n','resp':b'HTTP/1.1 200 OK\r\n\r\n','tls':b'\x16\x03\x01\0\x02\1\0','sip':b'INVITE sip:a@b SIP/2.0\r\n\r\n','pem':b'-----BEGIN CERTIFICATE-----\nMIIB\n','bplist':b'bplist00','pcap':pcap([]),'form':b'a=b&c=%20d','bin':bytes(range(256))}
types='text/html text/plain text/css text/csv text/javascript application/javascript application/octet-stream binary/octet-stream application/x-www-form-urlencoded application/json application/zip application/pdf application/x-binary text text/event-stream application/gzip video/mp4 image/webp application/x-shockwave-flash application/ld+json'.split()+[None]
for n,b in bs.items():
  for ct in types:
    r=resp(b,ct) if ct else b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n'%len(b)+b
    p=(b'POST / HTTP/1.1\r\nHost: h\r\n'+(b'Content-Type: '+ct.encode()+b'\r\n' if ct else b'')+b'Content-Length: %d\r\n\r\n'%len(b)+b)
    f=conv(80,[('c',req()),('s',r),('c',p),('s',r[:-3]),('s',r[-3:])])
    cmp(f'{n} | {ct}',pcap(f),show=1)
done()
