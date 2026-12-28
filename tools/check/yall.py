from lib import *
import glob
R=os.environ['REPO']+'/'
for f in sorted(glob.glob(R+'corpus/*/*.pcap*')+glob.glob(R+'web/examples/*.pcap')+glob.glob(R+'docs/samples/*.pcap*')):
    d=open(f,'rb').read()
    cmp(f.replace(R,''),d,args=('-nr','-','-Y','frame'),show=2)
done()
