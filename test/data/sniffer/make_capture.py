"""Write the capture of test/data/sniffer: split, out of order and retransmitted
segments, a packet of another host, an unknown id, FIN, RST and a new connection.

Run it with the project venv: venv/bin/python test/data/sniffer/make_capture.py test/data/sniffer/reassembly.pcap
"""
import sys
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap
out = sys.argv[1]  # test/data/sniffer/reassembly.pcap
srv, cli = '10.0.0.1', '10.0.0.2'
def seg(src, sp, dst, dp, seq, data=b'', flags='PA'):
    p = Ether()/IP(src=src, dst=dst)/TCP(sport=sp, dport=dp, seq=seq, flags=flags)
    return p/Raw(data) if data else p
host = b''.join(b'\x80\x00' + bytes([i, 0, 0, 0]) for i in range(1, 7))  # 6 packets of 6 bytes
node = b'\x7d\x00' * 3
pk = [
    seg(cli, 40000, srv, 5122, 999, flags='S'),
    seg(srv, 5122, cli, 40000, 4999, flags='SA'),
    seg(cli, 40000, srv, 5122, 1000, node),
    seg(srv, 5122, cli, 40000, 5000, host[:4]),           # split packet
    seg(srv, 5122, cli, 40000, 5010, host[10:20]),        # out of order
    seg(srv, 5122, cli, 40000, 5004, host[4:10]),         # fills the gap
    seg(srv, 5122, cli, 40000, 5004, host[4:10]),         # retransmit
    seg(srv, 5122, cli, 40000, 5020, host[20:]),
    Ether()/IP(src='9.9.9.9', dst=cli)/TCP(sport=5122, dport=1, flags='PA')/Raw(b'\x80\x00\x01\x02\x03\x04'),  # other host
    seg(srv, 5122, cli, 40000, 5036, b'\xff\xff\x01'),    # unknown id -> error
    seg(srv, 5122, cli, 40000, 5039, flags='FA'),
    seg(cli, 40000, srv, 5122, 1006, flags='R'),
    seg(cli, 40001, srv, 5122, 7, flags='S'),             # new connection
    seg(cli, 40001, srv, 5122, 8, b'\x7d\x00'),
]
wrpcap(out, pk)
