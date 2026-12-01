#!/usr/bin/env python3
"""A Router service for `await grpc.decide(…)`: carrier selection with
failover.

The routing script asks "inbound" for a new call, and "failover <code>"
after the carrier it was sent to failed (see docs/fsr.md, "failover"):

    let d = await grpc.decide("inbound")
    ...
    let res = await txn.relay(msg, timeout: 5s)
    ... on failure:
    let next = await grpc.decide("failover {code}")

Each call walks the carriers in order: the first try goes to the first
one, each failover to the next, and when none is left the call is
rejected. Premium-rate numbers are refused outright.

    ./router.py --listen 127.0.0.1:50052 \
        --carrier carrier-a=sip:10.0.0.5:5060 --carrier carrier-b=sip:10.0.0.6:5060
"""

import argparse
import threading
import time
from concurrent import futures

import grpc

from ferrosip.v1 import ferrosip_pb2 as pb
from ferrosip.v1 import ferrosip_pb2_grpc as rpc

CARRIERS = [
    ("carrier-a", "sip:10.0.0.5:5060"),
    ("carrier-b", "sip:10.0.0.6:5060"),
]


class Router(rpc.RouterServicer):
    """Remembers, per Call-ID, which carrier each call is on (the request it
    is asked about is the one the script got: headers the router added
    earlier aren't on it)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.tries = {}  # Call-ID -> (index of the carrier tried last, when)

    def next_carrier(self, call_id, failover):
        with self.lock:
            now = time.monotonic()
            # Forget calls that ended long ago.
            for k in [k for k, (_, t) in self.tries.items() if now - t > 300]:
                del self.tries[k]
            last = self.tries.get(call_id, (-1, now))[0] if failover else -1
            self.tries[call_id] = (last + 1, now)
            return last + 1

    def Decide(self, req, ctx):
        if "sip:+1900" in req.request_uri:
            return pb.RouteDecision(action=pb.RouteDecision.ACTION_REJECT, code=403, reason="Premium numbers barred")
        i = self.next_carrier(req.call_id, req.context.startswith("failover"))
        if i >= len(CARRIERS):
            return pb.RouteDecision(action=pb.RouteDecision.ACTION_REJECT, code=503, reason="No carrier left")
        name, uri = CARRIERS[i]
        return pb.RouteDecision(
            action=pb.RouteDecision.ACTION_RELAY,
            destination=uri,
            add_headers=[pb.Header(name="X-Carrier", value=name)],
        )


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--listen", default="127.0.0.1:50052")
    p.add_argument("--carrier", action="append", metavar="NAME=URI", help="a carrier, in order of preference (repeat)")
    a = p.parse_args()
    if a.carrier:
        CARRIERS[:] = [tuple(c.split("=", 1)) for c in a.carrier]
    server = grpc.server(futures.ThreadPoolExecutor(8))
    rpc.add_RouterServicer_to_server(Router(), server)
    server.add_insecure_port(a.listen)
    server.start()
    print(f"router listening on {a.listen}", flush=True)
    server.wait_for_termination()


if __name__ == "__main__":
    main()
