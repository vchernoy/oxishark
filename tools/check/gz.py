from t1 import *
for nm,b in (('empty gz',gzip.compress(b'',mtime=0)),('empty gz trunc',gzip.compress(b'',mtime=0)[:10]),('gz 1',gzip.compress(b'a',mtime=0)),('gz magic garbage',b'\x1f\x8b\x08\x00garbagegarbagegarbage'),('gz cut',gzip.compress(body,mtime=0)[:40]),('gz bad crc',gzip.compress(body,mtime=0)[:-8]+b'x'*8),('gz + trailing',gzip.compress(body,mtime=0)+b'trail'),('deflate',__import__('zlib').compress(body)),('gz FHCRC',b'\x1f\x8b\x08\x02')):
  for ct in ('text/html','application/json','application/xml','text/plain'):
    for e in ('gzip','deflate','GZIP','x-gzip','identity'):
      cmp(f'{nm} {ct} {e}',pcap(conv(80,[('c',req()),('s',resp(b,ct,e=f'Content-Encoding: {e}\r\n'))])),show=1)
done()
