from lib import *
import sys,glob
ROOT='/root/work/oxishark/'
files=['voip.pcap','ftp.pcap',ROOT+'web/examples/reassembly.pcap',ROOT+'web/examples/tls.pcap',ROOT+'corpus/synthetic/tcp_http.pcap',ROOT+'corpus/synthetic/arp_icmp.pcap']
OPT=[]
for o in ('tcp.relative_sequence_numbers:FALSE','tcp.analyze_sequence_numbers:FALSE','tcp.desegment_tcp_streams:FALSE','tcp.check_checksum:TRUE','ip.defragment:FALSE','http.desegment_body:FALSE','http.desegment_headers:FALSE','http.dechunk_body:FALSE','http.decompress_body:FALSE','tcp.reassemble_out_of_order:TRUE','tcp.track_bytes_in_flight:FALSE','tls.desegment_ssl_records:FALSE','udp.check_checksum:TRUE','http.tcp.port:12345','tcp.summary_in_tree:FALSE','tcp.try_heuristic_first:TRUE','ip.check_checksum:TRUE','tcp.no_subdissector_on_error:FALSE','tcp.calculate_timestamps:FALSE','tcp.default_window_scaling:7','nameres.network_name:TRUE','gui.column.format:"a","%i"'): OPT.append(['-o',o])
OPT+=[['-d','tcp.port==53401,http'],['-d','tcp.port==80,http'],['-d','tcp.port==80,data'],['-d','tcp.port==443,data'],['-d','udp.port==5060,dns'],['-d','tcp.port==80,tls'],['--disable-protocol','http'],['--disable-protocol','tcp'],['--disable-protocol','dns'],['--enable-protocol','http'],['-N','m'],['-N','n'],['-N','t'],['-N','mt'],['-N','d'],['-Y','tcp'],['-Y','http'],['-Y','tcp.stream==3'],['-Y','frame.number>5','-c','3'],['-c','3'],['-c','0'],['-2'],['-2','-Y','tcp'],['-2','-R','tcp'],['-R','tcp'],['-Y','http','-t','d'],['-Y','http','-t','dd'],['-t','a'],['-t','ad'],['-t','adoy'],['-t','ud'],['-t','u'],['-t','udoy'],['-t','e'],['-t','r'],['-t','d.3'],['-t','r.0'],['-t','e.9'],['-t','.6'],['-t','bogus'],['-u','hms'],['-u','s'],['-u','bogus'],['-T','tabs'],['-T','text'],['-T','psml'],['-T','tabs','-t','ad'],['-P'],['-l'],['-S','==='],['-n'],['-q'],['-Q'],['-x'],['-P','-x'],['-V'],['-P','-V'],['-O','tcp'],['-M','2'],['-M','1'],['-q','-P'],['-T','fields'],['-e','ip.src'],['-T','text','-e','ip.src'],['-T','tabs','-e','frame.number'],['-E','header=y'],['-z','io,phs'],['-z','io,phs','-q'],['-z','conv,tcp'],['-z','expert'],['-w','/tmp/review1/o.pcap'],['-w','/tmp/review1/o.pcap','-P'],['-w','-'],['-w','-','-P'],['-w','/tmp/review1/o.pcap','-P','-T','tabs'],['-w','/tmp/review1/o.pcap','-x'],['-w','/tmp/review1/o.pcap','-P','-x'],['-w','/nonexistent/x','-P'],['-a','packets:3'],['-c','abc'],['-C','x'],['-F','pcap'],['-H','x'],['-W','n'],['-j','ip'],['-J','ip'],['--color'],['-g'],['-k'],['-Y','bad bad'],['-Y',''],['-s','60'],['-f','tcp'],['--no-duplicate-keys'],['-T','psml','-x'],['-T','tabs','-P','-x'],['--export-objects','http,/tmp/review1/eo'],['-K','x'],['--print'],['--selected-frame','3'],['--read-filter','tcp','-2'],['--display-filter','tcp'],['extra'],['tcp']]
OPT=OPT[OPT.index(['-M','2'])+2:]
for O in OPT:
    out=[]
    for f in files:
        d=open(f,'rb').read()
        base=['-nr','-'] if O[0] not in('-N',) else ['-r','-']
        a=run('tshark',d,base+O);b=run(C,d,base+O)
        A=a.stdout.split(b'\n');B=b.stdout.split(b'\n')
        bad=[(x,y) for x,y in zip(A,B) if x!=y and b'[oxishark] ' not in y]
        out.append((a.returncode,b.returncode,len(A),len(B),len(bad),bad[:1],(b.stderr.decode('utf8','replace').strip().split('\n') or [''])[-1][:110],a.stderr.decode('utf8','replace').strip().split('\n')[-1][:110]))
    ok=all(o[0]==o[1] and o[2]==o[3] and o[4]==0 for o in out)
    if not ok:
        o=next(o for o in out if not(o[0]==o[1] and o[2]==o[3] and o[4]==0)); n=sum(not(o[0]==o[1] and o[2]==o[3] and o[4]==0) for o in out)
        print(O,f'{n} files; exit {o[0]}/{o[1]} lines {o[2]}/{o[3]} bad {o[4]}'); 
        for x,y in o[5]: print('   T',x[:170]);print('   O',y[:170])
        if o[0]!=o[1]: print('   Oerr',o[6]); print('   Terr',o[7])
