"""The web labs sit behind a "Verifying your browser..." page: a JavaScript proof-of-work.

A browser solves it in under a second. A script does the same thing: read the page to see
how the hash input is built (the layout changes per deploy), find a nonce whose SHA-256 has
`difficulty` leading zeros, post it, and keep the `gatepass` cookie it returns.
nginx also wants browser-like headers (see common/instance.py UA).
"""
import hashlib
import random
import re
import sys

import requests

from instance import UA

TEMPLATES = [
    (r'seed \+ ":" \+ nonce', lambda s, n: f"{s}:{n}"),
    (r'nonce \+ ":" \+ seed', lambda s, n: f"{n}:{s}"),
    (r'seed \+ "-" \+ nonce \+ "-x"', lambda s, n: f"{s}-{n}-x"),
]


def session(base):
    """A requests.Session that has passed the gate of the lab at `base`."""
    s = requests.Session()
    s.headers.update(UA)
    page = s.get(f"{base}/gate/challenge-page", timeout=15).text
    build = next((fn for pat, fn in TEMPLATES if re.search(pat, page)), None)
    if not build:
        title = re.search(r"<title>([^<]*)", s.get(base + "/", timeout=15).text or "")
        sys.exit(f"[-] no proof-of-work gate at {base} (page {(title.group(1).strip() if title else '?')!r}): wrong instance link?")
    c = s.get(f"{base}/gate/challenge", timeout=15).json()
    n = 0
    while not hashlib.sha256(build(c["seed"], n).encode()).hexdigest().startswith("0" * c["difficulty"]):
        n += 1
    trace = [{"t": i * 45, "x": 400 + random.randint(-15, 15), "y": 300 + random.randint(-15, 15)} for i in range(12)]
    r = s.post(f"{base}/gate/solve", json={"seed": c["seed"], "nonce": n, "pointerTrace": trace}, timeout=15)
    if not r.ok or not r.json().get("ok"):
        sys.exit(f"[-] gate refused: {r.status_code} {r.text[:120]}")
    return s
