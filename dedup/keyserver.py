"""OPRF key server with per-client and optional global token-bucket rate limits.

Operations
  PUBKEY {}                         -> {n, e}
  SIGN   {client, blinded: [hex]}   -> {sigs: [hex]} or {error: rate_limited, retry_after}
  STATS  {}                         -> {served, denied}
"""
import os
import socket
import socketserver
import threading
import time

from Crypto.PublicKey import RSA

from .protocol import CountingSocket, recv_msg, send_msg


class TokenBucket:
    def __init__(self, rate, burst):
        self.rate, self.burst = rate, burst
        self.tokens, self.t = burst, time.monotonic()

    def take(self, n):
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if n <= self.tokens:
            self.tokens -= n
            return True, 0.0
        return False, (n - self.tokens) / self.rate


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        ks = self.server.ks
        cs = CountingSocket(self.request)
        while True:
            try:
                h, _ = recv_msg(cs)
            except (ConnectionError, OSError):
                return
            send_msg(cs, ks.dispatch(h))


class KeyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr=("127.0.0.1", 0), rate=None, burst=None, global_rate=None,
                 rsa_key=None, bits=2048):
        super().__init__(addr, _Handler)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.ks = self
        self.key = rsa_key or RSA.generate(bits)
        k = self.key  # CRT parameters for ~4x faster signing
        self._p, self._q, self._u = int(k.p), int(k.q), int(k.u)
        self._dp, self._dq = int(k.d) % (self._p - 1), int(k.d) % (self._q - 1)
        self.rate = rate                       # None = no per-client limit
        # burst must be >= the client's batch size (32), or a batch can never be granted
        self.burst = burst if burst is not None else max(rate or 0, 64)
        self.global_limiter = TokenBucket(global_rate, max(global_rate, 64)) if global_rate else None
        self.limiters, self.served, self.denied = {}, {}, 0
        self.lock = threading.Lock()

    def dispatch(self, h):
        op = h.get("op")
        if op == "PUBKEY":
            return {"n": hex(self.key.n), "e": self.key.e}
        if op == "SIGN":
            client, blinded = h["client"], [int(b, 16) for b in h["blinded"]]
            with self.lock:
                ok, wait = True, 0.0
                if self.rate:
                    lim = self.limiters.setdefault(client, TokenBucket(self.rate, self.burst))
                    ok, wait = lim.take(len(blinded))
                if ok and self.global_limiter:
                    ok, wait = self.global_limiter.take(len(blinded))
                if not ok:
                    self.denied += 1
                    self._log(f"{client:8s} asked for {len(blinded)} keys -> RATE LIMITED "
                              f"(retry in {wait:.1f}s)")
                    return {"error": "rate_limited", "retry_after": wait}
                self.served[client] = self.served.get(client, 0) + len(blinded)
                total = self.served[client]
            n = len(blinded)
            self._log(f"{client:8s} got {n} key{'s' if n != 1 else ''} (total {total}); "
                      f"request was blinded, so the key server cannot see the file")
            return {"sigs": [hex(self._sign(b)) for b in blinded]}
        if op == "STATS":
            with self.lock:
                return {"served": sum(self.served.values()), "clients": len(self.served),
                        "denied": self.denied}
        return {"error": "bad op"}

    verbose = False

    def _log(self, msg):
        if self.verbose:
            print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

    def _sign(self, m):
        m1, m2 = pow(m, self._dp, self._p), pow(m, self._dq, self._q)
        return m1 + self._p * (((m2 - m1) * self._u) % self._q)

    def start_background(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self.server_address

    def stop(self):
        self.shutdown()
        self.server_close()


def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 to accept other machines on the LAN")
    p.add_argument("--port", type=int, default=9001)
    p.add_argument("--rate", type=float, default=100.0, help="keys per second per user")
    p.add_argument("--global-rate", type=float, default=None, help="keys per second for everyone together")
    p.add_argument("--key", default="keyserver_rsa.pem", help="RSA key file (created if missing)")
    a = p.parse_args()
    # keep the same RSA key across restarts, or files uploaded earlier would get different keys
    if os.path.exists(a.key):
        rsa_key = RSA.import_key(open(a.key, "rb").read())
    else:
        print("Generating 2048-bit RSA key (first run only)...", flush=True)
        rsa_key = RSA.generate(2048)
        with open(a.key, "wb") as f:
            f.write(rsa_key.export_key())
    ks = KeyServer((a.host, a.port), rate=a.rate, global_rate=a.global_rate, rsa_key=rsa_key)
    ks.verbose = True
    print(f"Key server listening on {a.host}:{a.port}  limit: {a.rate:g} keys/s per user"
          + (f", {a.global_rate:g} keys/s total" if a.global_rate else ""))
    print("Waiting for key requests... (Ctrl+C to stop)", flush=True)
    try:
        ks.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
