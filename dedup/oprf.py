"""Client side of the DupLESS-style OPRF (RSA blind signature over a full-domain hash).

key = SHA-256( FDH(H(chunk))^d mod N )

The client blinds x = FDH(H(chunk)) with a random r (sends x * r^e mod N), the key
server raises it to d, and the client unblinds and verifies. The key server never
sees H(chunk), but every key still costs one request it can rate-limit.
Ported from the Oct 20 version of this project.
"""
import hashlib
import os


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def fdh(data: bytes, n: int) -> int:
    k = (n.bit_length() + 7) // 8
    out, ctr = b"", 0
    while len(out) < k + 8:
        out += sha256(ctr.to_bytes(4, "big") + data)
        ctr += 1
    return int.from_bytes(out, "big") % n


class OPRFClient:
    def __init__(self, n: int, e: int):
        self.n, self.e = n, e
        self.klen = (n.bit_length() + 7) // 8

    def blind(self, chunk_hash: bytes):
        x = fdh(chunk_hash, self.n)
        while True:
            r = int.from_bytes(os.urandom(self.klen), "big") % self.n
            try:
                r_inv = pow(r, -1, self.n)
                break
            except ValueError:
                continue
        return (x * pow(r, self.e, self.n)) % self.n, r_inv, x

    def finalize(self, blind_sig: int, r_inv: int, x: int) -> bytes:
        s = (blind_sig * r_inv) % self.n
        if pow(s, self.e, self.n) != x:
            raise ValueError("key server returned an invalid signature")
        return sha256(s.to_bytes(self.klen, "big"))
