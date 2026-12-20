"""Convergent encryption for a single chunk.

key   = SHA-256(chunk)
nonce = first 12 bytes of SHA-256("nonce" || key)   (deterministic, safe because
        each key only ever encrypts the one chunk it was derived from)
ct    = AES-256-GCM(key, nonce, chunk)  -> ciphertext || 16-byte GCM tag
tag   = SHA-256(ct)                     -> the chunk's ID on the server
"""
import hashlib
from Crypto.Cipher import AES

NONCE_LEN = 12
MAC_LEN = 16


def derive_key(chunk: bytes) -> bytes:
    return hashlib.sha256(chunk).digest()


def derive_nonce(key: bytes) -> bytes:
    return hashlib.sha256(b"nonce" + key).digest()[:NONCE_LEN]


def encrypt_chunk(chunk: bytes, key: bytes = None):
    """Return (key, ciphertext_with_mac, tag_hex)."""
    if key is None:
        key = derive_key(chunk)
    cipher = AES.new(key, AES.MODE_GCM, nonce=derive_nonce(key), mac_len=MAC_LEN)
    ct, mac = cipher.encrypt_and_digest(chunk)
    blob = ct + mac
    return key, blob, hashlib.sha256(blob).hexdigest()


def decrypt_chunk(blob: bytes, key: bytes) -> bytes:
    ct, mac = blob[:-MAC_LEN], blob[-MAC_LEN:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=derive_nonce(key), mac_len=MAC_LEN)
    return cipher.decrypt_and_verify(ct, mac)
