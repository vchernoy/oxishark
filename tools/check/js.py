from t1 import *
for b in (b'x',b'not json',b'',b' ',b'{',b'[1,2',b'"a"',b'\xff\xfe',b'{"a":1}garbage',b'null',b'\0'*20,b'{}\r\n',b'\xef\xbb\xbf{}'):
  for ct in ('application/json','application/problem+json','application/xml','text/xml','image/svg+xml','application/xhtml+xml','text/html','application/x-www-form-urlencoded','text/plain','application/octet-stream','application/zip','application/pdf','application/font-woff','video/mp4','image/webp','application/gzip','application/msgpack','application/wasm','application/javascript','text/css','image/bmp','audio/ogg','application/x-tar','text/event-stream','text/csv','text/markdown','image/avif','text/vnd.graphviz','application/graphql','application/x-gzip','application/ld+json','image/vnd.microsoft.icon','application/x-mpegurl'):
    c=pcap(conv(80,[('c',req()),('s',resp(b,ct)),('c',req()),('s',chunks(b or b'.',5,ct))]))
    cmp(f'{b} {ct}',c,show=2)
for x in (b'<a>',b'<',b'<!DOCTYPE html><html><body>hi & b</body></html>',b'<?xml version="1.0" encoding="UTF-16"?><a/>',b'<a>\xff</a>',b'<?xml',b'<a b="c',b'<a><b></a>',b'<rss><channel><title>&amp;</title></channel></rss>',b'<!-- x --><a/>',b'<a/>'*5000,b'<![CDATA[x]]>',b'<%x%>',b'<soap:Envelope xmlns:soap="x"><soap:Body/></soap:Envelope>'):
  for ct in ('application/xml','text/xml','image/svg+xml','application/soap+xml','application/xhtml+xml','application/rss+xml','application/atom+xml','text/html'):
    cmp(f'xml {x[:30]} {ct}',pcap(conv(80,[('c',req()),('s',resp(x[:1300],ct)),('c',req())]+[('s',s) for s in split(resp(x,ct),1000)])),show=2)
done()
