"""Client: uploads files in plain mode (no encryption, no dedup), CE mode, or
server-aided (SA, DupLESS-style) mode, with fixed-size or content-defined chunking."""
import hashlib
import socket
import time

from .ce import decrypt_chunk, encrypt_chunk
from .chunker import CHUNK_SIZE, chunk, chunk_bytes
from .oprf import OPRFClient
from .protocol import CountingSocket, recv_msg, send_msg


def _connect(addr, link_mbps):
    s = socket.create_connection(addr)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return CountingSocket(s, link_mbps)


class Client:
    def __init__(self, addr, owner="user", link_mbps=None, key_addr=None, oprf_batch=32):
        self.cs = _connect(addr, link_mbps)
        self.owner = owner
        self.link_mbps = link_mbps
        self.keys = {}  # file_id -> list of (chunk key, tag) (kept client-side for download)
        self.timing = {"chunk": 0.0, "crypto": 0.0, "keyserver": 0.0, "network": 0.0}
        self.race = {"pending_seen": 0, "polls": 0}
        self.ks = self.oprf = None
        self.oprf_batch = oprf_batch
        if key_addr:
            self.ks = _connect(key_addr, link_mbps)
            send_msg(self.ks, {"op": "PUBKEY"})
            h, _ = recv_msg(self.ks)
            self.oprf = OPRFClient(int(h["n"], 16), h["e"])
        self._rpc({"op": "HELLO", "user": owner})

    def close(self):
        self.cs.close()
        if self.ks:
            self.ks.close()

    def _rpc(self, header, body=b""):
        t = time.perf_counter()
        send_msg(self.cs, header, body)
        r = recv_msg(self.cs)
        self.timing["network"] += time.perf_counter() - t
        return r

    # ---- plain transfer baseline -------------------------------------------
    def upload_plain(self, file_id, data, chunk_size=CHUNK_SIZE):
        t = time.perf_counter()
        chunks = chunk_bytes(data, chunk_size)
        self.timing["chunk"] += time.perf_counter() - t
        for i, c in enumerate(chunks):
            self._rpc({"op": "PUT_RAW", "file_id": file_id, "idx": i}, c)
        return {"chunks": len(chunks), "uploaded": len(chunks)}

    # ---- key derivation ----------------------------------------------------
    def oprf_keys(self, chunks):
        """Get one key per chunk from the key server (blinded, rate-limit aware)."""
        keys = []
        for i in range(0, len(chunks), self.oprf_batch):
            part = chunks[i:i + self.oprf_batch]
            t0 = time.perf_counter()
            blinds = [self.oprf.blind(hashlib.sha256(c).digest()) for c in part]
            t1 = time.perf_counter()
            self.timing["crypto"] += t1 - t0
            while True:
                send_msg(self.ks, {"op": "SIGN", "client": self.owner,
                                   "blinded": [hex(b[0]) for b in blinds]})
                h, _ = recv_msg(self.ks)
                if "error" not in h:
                    break
                time.sleep(h["retry_after"])          # throttled: wait as told
            t2 = time.perf_counter()
            self.timing["keyserver"] += t2 - t1
            keys += [self.oprf.finalize(int(s, 16), r_inv, x)
                     for (_, r_inv, x), s in zip(blinds, h["sigs"])]
            self.timing["crypto"] += time.perf_counter() - t2
        return keys

    # ---- encrypted, deduplicated upload (CE or SA) --------------------------
    def upload_ce(self, file_id, data, chunking="fixed", claim=False, name=None):
        return self._upload_enc(file_id, data, chunking, claim, server_aided=False, name=name)

    def upload_sa(self, file_id, data, chunking="fixed", claim=False, name=None):
        assert self.oprf, "Client needs key_addr for server-aided mode"
        return self._upload_enc(file_id, data, chunking, claim, server_aided=True, name=name)

    def _upload_enc(self, file_id, data, chunking, claim, server_aided, name=None):
        t = time.perf_counter()
        chunks = chunk(data, chunking)
        t2 = time.perf_counter()
        self.timing["chunk"] += t2 - t
        keys = self.oprf_keys(chunks) if server_aided else [None] * len(chunks)
        t3 = time.perf_counter()
        enc = [encrypt_chunk(c, k) for c, k in zip(chunks, keys)]
        self.timing["crypto"] += time.perf_counter() - t3
        tags = [e[2] for e in enc]
        blob_of = {e[2]: e[1] for e in enc}
        unique = list(dict.fromkeys(tags))           # also dedups inside one file
        h, _ = self._rpc({"op": "CHECK", "tags": unique, "claim": claim})
        sent = set()

        def put(tag_list):
            for tag in tag_list:
                if tag not in sent:
                    self._rpc({"op": "PUT", "tag": tag}, blob_of[tag])
                    sent.add(tag)

        put(h["missing"])
        pending = h.get("pending", [])
        if pending:
            self.race["pending_seen"] += len(pending)
        while pending:                                # someone else is uploading these
            time.sleep(0.01)
            self.race["polls"] += 1
            h, _ = self._rpc({"op": "CHECK", "tags": pending, "claim": True})
            put(h["missing"])                         # claim expired -> we upload it
            pending = h["pending"]
        self._rpc({"op": "MANIFEST", "file_id": file_id, "owner": self.owner, "tags": tags,
                   "name": name or file_id, "size": len(data)})
        self.keys[file_id] = [(e[0], e[2]) for e in enc]
        return {"chunks": len(chunks), "uploaded": len(sent),
                "uploaded_bytes": sum(len(blob_of[t]) for t in sent)}

    def download_ce(self, file_id):
        out = bytearray()
        self._rpc({"op": "GET_MANIFEST", "file_id": file_id})
        total = len(self.keys[file_id])
        for key, tag in self.keys[file_id]:
            h, blob = self._rpc({"op": "GET", "tag": tag, "total": total})
            if not h["ok"]:
                raise KeyError(tag)
            out += decrypt_chunk(blob, key)
        return bytes(out)

    download_sa = download_ce

    def list_files(self):
        h, _ = self._rpc({"op": "LIST", "owner": self.owner})
        return h["files"]

    def check(self, tags):
        h, _ = self._rpc({"op": "CHECK", "tags": tags})
        return h["missing"]

    def stats(self):
        h, _ = self._rpc({"op": "STATS"})
        return h
