"""Length-prefixed messages over TCP.

Each message: 4-byte header length | JSON header | 8-byte body length | body bytes
"""
import json
import struct
import time


class CountingSocket:
    """Wraps a socket and counts bytes sent and received at the application layer."""

    def __init__(self, sock, link_mbps=None):
        self.sock = sock
        self.sent = 0
        self.recv = 0
        # optional upload throttle to emulate a slower LAN link (token-bucket style pacing)
        self.rate = link_mbps * 1e6 / 8 if link_mbps else None
        self._t_free = time.perf_counter()

    def sendall(self, data):
        if self.rate:
            now = time.perf_counter()
            start = max(now, self._t_free)
            self._t_free = start + len(data) / self.rate
            delay = self._t_free - now
            if delay > 0:
                time.sleep(delay)
        self.sock.sendall(data)
        self.sent += len(data)

    def recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            part = self.sock.recv(min(n - len(buf), 1 << 20))
            if not part:
                raise ConnectionError("connection closed")
            buf += part
        self.recv += n
        return bytes(buf)

    def close(self):
        self.sock.close()


def send_msg(cs: CountingSocket, header: dict, body: bytes = b""):
    h = json.dumps(header, separators=(",", ":")).encode()
    cs.sendall(struct.pack("!I", len(h)) + h + struct.pack("!Q", len(body)) + body)


def recv_msg(cs: CountingSocket):
    (hlen,) = struct.unpack("!I", cs.recv_exact(4))
    header = json.loads(cs.recv_exact(hlen))
    (blen,) = struct.unpack("!Q", cs.recv_exact(8))
    body = cs.recv_exact(blen) if blen else b""
    return header, body
