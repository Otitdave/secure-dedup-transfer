"""Chunking: fixed-size and content-defined (CDC).

Fixed-size chunking cuts every 64 KB. One inserted byte shifts every later
boundary, so an edited copy of a file shares almost nothing with the original.

CDC picks boundaries from the content itself: a rolling hash is computed over a
48-byte sliding window and a boundary is placed wherever the low `mask_bits` bits
of the hash are zero (subject to a min and max chunk size). An insertion only
changes the boundaries near the edit; later boundaries line up again.

The rolling hash is a windowed "gear" sum: every byte value maps to a fixed random
32-bit number and the hash is the sum of those numbers over the window. Computed
with numpy prefix sums so it runs at near-C speed.
"""
import numpy as np

CHUNK_SIZE = 64 * 1024  # 64 KB

CDC_MIN = 8 * 1024
CDC_MAX = 256 * 1024
CDC_MASK_BITS = 16          # expected chunk ~= CDC_MIN + 2**16 = ~72 KB
CDC_WINDOW = 48
_GEAR = np.random.default_rng(579).integers(0, 2**32, 256, dtype=np.uint64)


def chunk_bytes(data: bytes, size: int = CHUNK_SIZE):
    """Split data into fixed-size chunks. The last chunk may be shorter."""
    if size <= 0:
        raise ValueError("chunk size must be positive")
    return [data[i:i + size] for i in range(0, len(data), size)] or [b""]


def cdc_cuts(data: bytes, min_size=CDC_MIN, max_size=CDC_MAX,
             mask_bits=CDC_MASK_BITS, window=CDC_WINDOW):
    """Return the end offsets of each content-defined chunk."""
    n = len(data)
    if n == 0:
        return [0]
    cand = np.empty(0, dtype=np.int64)
    if n >= window:
        g = _GEAR[np.frombuffer(data, dtype=np.uint8)]
        s = np.concatenate((np.zeros(1, dtype=np.uint64), np.cumsum(g, dtype=np.uint64)))
        h = s[window:] - s[:-window]                      # hash of window ending at k+window
        cand = np.nonzero((h & np.uint64((1 << mask_bits) - 1)) == 0)[0] + window
    cuts, last = [], 0
    while last < n:
        j = np.searchsorted(cand, last + min_size)
        if j < len(cand) and cand[j] - last <= max_size and cand[j] < n:
            c = int(cand[j])
        else:
            c = min(last + max_size, n)
        cuts.append(c)
        last = c
    return cuts


def chunk_cdc(data: bytes, **kw):
    cuts = cdc_cuts(data, **kw)
    out, prev = [], 0
    for c in cuts:
        out.append(data[prev:c])
        prev = c
    return out or [b""]


def chunk(data: bytes, method: str = "fixed"):
    if method == "fixed":
        return chunk_bytes(data)
    if method == "cdc":
        return chunk_cdc(data)
    raise ValueError(method)


def chunk_file(path: str, size: int = CHUNK_SIZE):
    with open(path, "rb") as f:
        return chunk_bytes(f.read(), size)
