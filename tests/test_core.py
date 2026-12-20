import os
import unittest

from dedup.ce import decrypt_chunk, derive_key, encrypt_chunk
from dedup.chunker import CHUNK_SIZE, chunk_bytes
from dedup.client import Client
from dedup.server import DedupServer


class ChunkerTests(unittest.TestCase):
    def test_sizes(self):
        data = os.urandom(CHUNK_SIZE * 3 + 10)
        chunks = chunk_bytes(data)
        self.assertEqual([len(c) for c in chunks], [CHUNK_SIZE] * 3 + [10])
        self.assertEqual(b"".join(chunks), data)

    def test_empty(self):
        self.assertEqual(chunk_bytes(b""), [b""])


class CETests(unittest.TestCase):
    def test_deterministic(self):
        c = os.urandom(5000)
        a, b = encrypt_chunk(c), encrypt_chunk(c)
        self.assertEqual(a, b)  # same key, ciphertext and tag every time

    def test_different_chunks_differ(self):
        tags = {encrypt_chunk(os.urandom(4096))[2] for _ in range(500)}
        self.assertEqual(len(tags), 500)

    def test_roundtrip(self):
        c = os.urandom(CHUNK_SIZE)
        key, blob, _ = encrypt_chunk(c)
        self.assertEqual(decrypt_chunk(blob, key), c)

    def test_tamper_detected(self):
        c = os.urandom(1000)
        key, blob, _ = encrypt_chunk(c)
        bad = bytearray(blob)
        bad[0] ^= 1
        with self.assertRaises(ValueError):
            decrypt_chunk(bytes(bad), key)

    def test_ciphertext_hides_plaintext(self):
        c = b"A" * 4096
        _, blob, _ = encrypt_chunk(c)
        self.assertNotIn(b"AAAA", blob)
        self.assertNotEqual(derive_key(c), derive_key(c + b"!"))


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.srv = DedupServer()
        self.addr = self.srv.start_background()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_dedup_across_users(self):
        shared = os.urandom(CHUNK_SIZE * 4)
        a, b = Client(self.addr, "alice"), Client(self.addr, "bob")
        ra = a.upload_ce("a1", shared)
        rb = b.upload_ce("b1", shared)
        self.assertEqual(ra["uploaded"], 4)
        self.assertEqual(rb["uploaded"], 0)          # nothing new to send
        self.assertEqual(b.download_ce("b1"), shared)
        self.assertEqual(a.stats()["unique_chunks"], 4)
        a.close(); b.close()

    def test_partial_overlap(self):
        base = os.urandom(CHUNK_SIZE * 3)
        extra = os.urandom(CHUNK_SIZE)
        c = Client(self.addr)
        c.upload_ce("f1", base)
        r = c.upload_ce("f2", base + extra)
        self.assertEqual(r["uploaded"], 1)
        self.assertEqual(c.download_ce("f2"), base + extra)
        c.close()

    def test_confirmation_side_channel(self):
        secret = b"salary: 87000"
        v = Client(self.addr, "victim")
        v.upload_ce("p", secret)
        v.close()
        atk = Client(self.addr, "mallory")
        guess_wrong = encrypt_chunk(b"salary: 86999")[2]
        guess_right = encrypt_chunk(secret)[2]
        self.assertEqual(atk.check([guess_wrong]), [guess_wrong])
        self.assertEqual(atk.check([guess_right]), [])   # file confirmed
        atk.close()


if __name__ == "__main__":
    unittest.main()
