"""Tests for content-defined chunking, the OPRF key server, SA mode and the race fix."""
import os
import threading
import time
import unittest

from Crypto.PublicKey import RSA

from dedup.ce import encrypt_chunk
from dedup.chunker import CDC_MAX, CDC_MIN, chunk_bytes, chunk_cdc
from dedup.client import Client
from dedup.keyserver import KeyServer
from dedup.server import DedupServer

RSA_KEY = RSA.generate(2048)


class CDCTests(unittest.TestCase):
    def test_roundtrip_and_bounds(self):
        data = os.urandom(3_000_000)
        ch = chunk_cdc(data)
        self.assertEqual(b"".join(ch), data)
        self.assertTrue(all(len(c) <= CDC_MAX for c in ch))
        self.assertTrue(all(len(c) >= CDC_MIN for c in ch[:-1]))

    def test_insert_only_disturbs_nearby_chunks(self):
        data = os.urandom(2_000_000)
        edited = data[:700_000] + os.urandom(100) + data[700_000:]
        a, b = set(chunk_cdc(data)), set(chunk_cdc(edited))
        fa, fb = set(chunk_bytes(data)), set(chunk_bytes(edited))
        self.assertGreater(len(a & b) / len(a), 0.85)     # CDC: most chunks survive
        self.assertLess(len(fa & fb) / len(fa), 0.45)     # fixed: everything after the edit breaks

    def test_empty(self):
        self.assertEqual(chunk_cdc(b""), [b""])


class SATests(unittest.TestCase):
    def setUp(self):
        self.srv = DedupServer()
        self.addr = self.srv.start_background()
        self.ks = KeyServer(rate=None, rsa_key=RSA_KEY)
        self.kaddr = self.ks.start_background()

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close(); self.ks.stop()

    def test_sa_dedups_across_users_and_roundtrips(self):
        shared = os.urandom(64 * 1024 * 4)
        a = Client(self.addr, "alice", key_addr=self.kaddr)
        b = Client(self.addr, "bob", key_addr=self.kaddr)
        self.assertEqual(a.upload_sa("a", shared)["uploaded"], 4)
        self.assertEqual(b.upload_sa("b", shared)["uploaded"], 0)
        self.assertEqual(b.download_sa("b"), shared)
        a.close(); b.close()

    def test_sa_keys_differ_from_ce(self):
        c = Client(self.addr, "x", key_addr=self.kaddr)
        chunk = b"hello world" * 100
        self.assertNotEqual(c.oprf_keys([chunk])[0], encrypt_chunk(chunk)[0])
        # same chunk -> same key every time (blinding is random, result is not)
        self.assertEqual(c.oprf_keys([chunk])[0], c.oprf_keys([chunk])[0])
        c.close()

    def test_ce_guess_no_longer_confirms(self):
        secret = b"salary: 87000"
        v = Client(self.addr, "victim", key_addr=self.kaddr)
        v.upload_sa("p", secret); v.close()
        atk = Client(self.addr, "mallory")
        self.assertEqual(len(atk.check([encrypt_chunk(secret)[2]])), 1)  # offline CE guess misses
        atk.close()


class RateLimitTests(unittest.TestCase):
    def test_per_client_rate_limit(self):
        ks = KeyServer(rate=50, burst=10, rsa_key=RSA_KEY)
        kaddr = ks.start_background()
        srv = DedupServer(); addr = srv.start_background()
        c = Client(addr, "u", key_addr=kaddr, oprf_batch=10)
        t = time.perf_counter()
        c.oprf_keys([os.urandom(32) for _ in range(60)])     # 10 burst + 50 at 50/s ~= 1 s
        self.assertGreater(time.perf_counter() - t, 0.8)
        c.close(); ks.stop(); srv.shutdown(); srv.server_close()


class RaceTests(unittest.TestCase):
    def _race(self, claim):
        srv = DedupServer(); addr = srv.start_background()
        data = os.urandom(64 * 1024 * 32)
        clients = [Client(addr, f"u{i}", link_mbps=200) for i in range(4)]
        bar = threading.Barrier(4)
        out = {}

        def go(i):
            bar.wait()
            out[i] = clients[i].upload_ce(f"f{i}", data, claim=claim)
        th = [threading.Thread(target=go, args=(i,)) for i in range(4)]
        [t.start() for t in th]; [t.join() for t in th]
        for i, c in enumerate(clients):
            self.assertEqual(c.download_ce(f"f{i}"), data)
            c.close()
        st = srv.store.stats(); srv.shutdown(); srv.server_close()
        return sum(o["uploaded"] for o in out.values()), st

    def test_claim_removes_duplicate_uploads(self):
        sent_fix, st = self._race(claim=True)
        self.assertEqual(sent_fix, 32)            # every chunk sent exactly once
        self.assertEqual(st["dup_puts"], 0)


if __name__ == "__main__":
    unittest.main()
