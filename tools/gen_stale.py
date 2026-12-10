#!/usr/bin/env python3
"""Write src/test/resources/stale.pcap: four connections whose last request gets no answer.
1. reused after 5 s idle, the server closes with FIN as the request arrives (stale)
2. reused after 8 s idle, the server resets just after the request (stale)
3. reused after 5 s idle, the server closes only 20 s later (not stale: it had the request)
4. a new connection reset at once (not stale: nothing was reused)
Uses the frame helpers of pcap-analyzer-py's tools/gen_samples.py. Usage: gen_stale.py PATH_TO_pcap-analyzer-py OUT.pcap"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]) / "tools"))
import gen_samples as g  # noqa: E402

w = g.PcapWriter(Path(sys.argv[2]))


def conn(port, t, reuse_after):
    c = g.Conn(w, "10.1.0.10", port, "10.2.0.20", 8080)
    t = c.handshake(t)
    if reuse_after:
        t = c.send(t, True, g.req("GET", "/api/first")) + 0.02
        t = c.send(t, False, g.resp(200, b"ok")) + reuse_after
    return c, c.send(t, True, g.req("POST", "/api/last", body=b"{}"))


c, t = conn(52100, g.T0, 5)
c.close(t + 0.001, from_c=False)
c, t = conn(52101, g.T0 + 0.1, 8)
c.rst(t + 0.002, False)
c, t = conn(52102, g.T0 + 0.2, 5)
c.close(t + 20, from_c=False)
c, t = conn(52103, g.T0 + 0.3, 0)
c.rst(t + 0.002, False)
w.close()
print(sys.argv[2])
