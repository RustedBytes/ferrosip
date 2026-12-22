"""Shared helpers for the e2e suites."""
import re
import select
import socket
import time


def wait_listening(p, timeout=10.0):
    """Block until the proxy `p` (stderr piped, text mode) has logged
    "listening on" once per `-l` listener, or has exited, instead of a fixed
    sleep (flaky on loaded CI runners). Returns the lines read; they are no
    longer in `p.stderr`, so they are also kept in `p.early_log`."""
    want = max(1, sum(1 for a in p.args if a == "-l"))
    seen, lines = 0, []
    end = time.time() + timeout
    while seen < want and time.time() < end and p.poll() is None:
        r, _, _ = select.select([p.stderr], [], [], max(0.0, end - time.time()))
        if not r:
            break
        line = p.stderr.readline()
        if not line:
            break
        lines.append(line)
        if "listening on" in line:
            seen += 1
    p.early_log = "".join(lines)
    return lines


def ack_for(reply):
    """The ACK a caller owes a refusal of its INVITE (RFC 3261 §17.1.1.3),
    or None: `reply` is something else."""
    head = reply.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    if not re.match(r"SIP/2\.0 [3-6]\d\d ", head[0]):
        return None
    get = lambda name: next((l.split(":", 1)[1].strip() for l in head[1:] if l.split(":", 1)[0].strip().lower() == name), "")
    num, _, method = get("cseq").partition(" ")
    if method.strip() != "INVITE":
        return None
    uri = re.search(r"<([^>]*)>", get("to"))
    return (f"ACK {uri.group(1) if uri else 'sip:x@127.0.0.1'} SIP/2.0\r\nVia: {get('via').split(',')[0]}\r\nMax-Forwards: 70\r\n"
            f"From: {get('from')}\r\nTo: {get('to')}\r\nCall-ID: {get('call-id')}\r\nCSeq: {num} ACK\r\nContent-Length: 0\r\n\r\n").encode("latin-1")


def call_id(m):
    got = re.search(rb"(?im)^Call-ID:[ \t]*([^\r\n]*)", m)
    return got.group(1).strip() if got else None


class UaSocket(socket.socket):
    """A UDP socket that ACKs every refusal of an INVITE it sent, as a
    phone does: without the ACK the proxy sends the refusal again (timer G),
    and the copies turn up in later checks."""

    def __init__(self):
        super().__init__(socket.AF_INET, socket.SOCK_DGRAM)
        self.invites = set()  # Call-IDs

    def sendto(self, data, *a):
        if data.startswith(b"INVITE "):
            self.invites.add(call_id(data))
        return super().sendto(data, *a)

    def recvfrom(self, *a):
        d, addr = super().recvfrom(*a)
        ack = ack_for(d) if call_id(d) in self.invites else None
        if ack:
            self.sendto(ack, addr)
        return d, addr

    def recv(self, *a):
        return self.recvfrom(*a)[0]
