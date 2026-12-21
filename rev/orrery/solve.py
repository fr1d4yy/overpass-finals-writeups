#!/usr/bin/env python3
"""orrery: recover the 16-gear SBOX (known-plaintext on the encrypted puzzle, checked by its SHA-256
windows), decrypt the Killer Sudoku, solve it with z3, build overpass{...}, trade it for the team flag.

usage: python3 solve.py <instance-link>        (or: python3 solve.py orrery.exe   to just print the answer)
needs: pip install z3-solver   (no Windows needed; the exe is never run)"""
import hashlib, os, re, sys, urllib.parse, urllib.request

sys.setrecursionlimit(10000)
UA = {"User-Agent": "Mozilla/5.0 Firefox/128.0"}


def get(url, data=None):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode() if data else None, headers=UA)
    return urllib.request.urlopen(req, timeout=60).read()


def locate(exe):
    """CELESTIAL_HASHES[4][32] and CELESTIAL_CIPHER[1024] inside .rdata."""
    zero = hashlib.sha256(bytes(256)).digest()          # the last windows are all padding (0x00)
    h = exe.find(zero)
    if h < 0:
        sys.exit("[-] hash table not found")
    while exe[h + 32:h + 64] == zero:                    # window 3 is the last zero-padding hash in the run
        h += 32
    hashes = [exe[h - 96 + 32 * i: h - 64 + 32 * i] for i in range(4)]
    # padding encrypts to one repeated byte b = (sbox[0] << 4) | sbox[0]; the cipher ends with >= 512 of them
    for m in re.finditer(rb"(.)\1{511,}", exe, re.S):
        b = m.group(1)[0]
        if b >> 4 == b & 15 and m.end() >= 1024:
            cipher = exe[m.end() - 1024:m.end()]
            if all(c >> 4 == b >> 4 for c in cipher[:81]):   # givens 0..9: high nibble is sbox[0]
                return cipher, hashes, b & 15
    sys.exit("[-] ciphertext not found")


def recover_sbox(cipher, hashes, k0):
    """DFS over the blob grammar, assigning nibble -> value only when a byte needs it."""
    inv0 = {k0: 0}

    def pv(c, inv, used, ok):
        hi, lo = c >> 4, c & 15
        for hv in ([inv[hi]] if hi in inv else [v for v in range(16) if v not in used]):
            i2, u2 = dict(inv), set(used)
            if hi not in inv:
                i2[hi] = hv; u2.add(hv)
            for lv in ([i2[lo]] if lo in i2 else [v for v in range(16) if v not in u2]):
                if lo not in i2 and lo == hi:
                    continue
                val = hv * 16 + lv
                if ok(val):
                    i3, u3 = dict(i2), set(u2)
                    if lo not in i3:
                        i3[lo] = lv; u3.add(lv)
                    yield val, i3, u3

    def finish(pos, inv):
        if any(c != cipher[-1] for c in cipher[pos:]):
            return None
        plain = bytes(inv[c >> 4] * 16 + inv[c & 15] for c in cipher)
        if all(hashlib.sha256(plain[w * 256:(w + 1) * 256]).digest() == hashes[w] for w in range(4)):
            return inv
        return None

    def cages(pos, inv, used, left, seen):
        if left == 0:
            return finish(pos, inv) if len(seen) == 81 else None
        for op, i1, u1 in pv(cipher[pos], inv, used, lambda v: v <= 3):
            for tg, i2, u2 in pv(cipher[pos + 1], i1, u1, lambda v: 1 <= v <= 216):
                for n, i3, u3 in pv(cipher[pos + 2], i2, u2, lambda v: 1 <= v <= 3):
                    if n == 1 and op != 0:
                        continue
                    r = cells(pos + 3, i3, u3, n, left, seen)
                    if r:
                        return r
        return None

    def cells(pos, inv, used, n, left, seen):
        if n == 0:
            return cages(pos, inv, used, left - 1, seen)
        for ci, i1, u1 in pv(cipher[pos], inv, used, lambda v: v < 81 and v not in seen):
            r = cells(pos + 1, i1, u1, n - 1, left, seen | {ci})
            if r:
                return r
        return None

    def givens(pos, inv, used):
        if pos == 81:
            for nc, i1, u1 in pv(cipher[81], inv, used, lambda v: 27 <= v <= 81):
                r = cages(82, i1, u1, nc, frozenset())
                if r:
                    return r
            return None
        for _, i1, u1 in pv(cipher[pos], inv, used, lambda v: v <= 9):
            r = givens(pos + 1, i1, u1)
            if r:
                return r
        return None

    inv = givens(0, inv0, {0})
    if not inv:
        sys.exit("[-] SBOX search failed")
    sbox = [0] * 16
    for nib, val in inv.items():
        sbox[val] = nib
    missing = [v for v in range(16) if v not in inv.values()]
    for v, nib in zip(missing, [n for n in range(16) if n not in inv]):
        sbox[v] = nib                                    # values never used in the blob: any order works
    return sbox, bytes(inv[c >> 4] * 16 + inv[c & 15] for c in cipher)


def parse(plain):
    g = list(plain[:81]); n = plain[81]; off, cg = 82, []
    for _ in range(n):
        op, tg, k = plain[off:off + 3]
        cg.append((op, tg, list(plain[off + 3:off + 3 + k]))); off += 3 + k
    return g, cg


def solve_board(g, cg):
    from z3 import And, Distinct, If, Int, Or, Product, Solver, Sum, sat
    X = [Int(f"c{i}") for i in range(81)]
    s = Solver()
    s.add([And(x >= 1, x <= 9) for x in X])
    s.add([X[i] == v for i, v in enumerate(g) if v])
    for r in range(9):
        s.add(Distinct(X[r * 9:r * 9 + 9])); s.add(Distinct(X[r::9]))
    for br in range(3):
        for bc in range(3):
            s.add(Distinct([X[(br * 3 + i) * 9 + bc * 3 + j] for i in range(3) for j in range(3)]))
    for op, tg, cells in cg:
        v = [X[c] for c in cells]
        s.add(Distinct(v))
        if op == 0: s.add(Sum(v) == tg)
        elif op == 1: s.add(Product(*v) == tg if len(v) > 1 else v[0] == tg)
        elif op == 2: s.add(Or([x == tg for x in v]), And([x >= tg for x in v]))
        else: s.add(Or([x == tg for x in v]), And([x <= tg for x in v]))
    assert s.check() == sat
    m = s.model()
    return [m[x].as_long() for x in X]


def answer(sol, seed=0x60DD355):
    order, seen, x = [], set(), seed
    while len(order) < 81:                               # the host's LCG reading order
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        if x % 81 not in seen:
            seen.add(x % 81); order.append(x % 81)
    return "overpass{" + "".join("%X" % sol[i] for i in order) + "}"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    arg = sys.argv[1]
    if os.path.isfile(arg):
        exe, base = open(arg, "rb").read(), None
    else:
        u = urllib.parse.urlsplit(arg if "://" in arg else "https://" + arg)
        base = f"{u.scheme}://{u.netloc}"
        page = get(base + "/").decode(errors="replace")
        name = re.search(r"href='files/([^']*orrery[^']*\.exe)'", page) or re.search(r"href='files/([^']+\.exe)'", page)
        exe = get(base + "/files/" + name.group(1))
        print(f"[+] downloaded this team's {name.group(1)} ({len(exe)} bytes)")
    cipher, hashes, k0 = locate(exe)
    print(f"[+] found the 1024-byte ciphertext and the 4 SHA-256 window hashes (padding byte 0x{cipher[-1]:02X} -> sbox[0] = {k0:X})")
    sbox, plain = recover_sbox(cipher, hashes, k0)
    print(f"[+] SBOX / gear alignment: {''.join('%X' % v for v in sbox)}  (all 4 window hashes match)")
    g, cg = parse(plain)
    print(f"[+] puzzle: {sum(1 for v in g if v)} givens, {len(cg)} cages")
    sol = solve_board(g, cg)
    ans = answer(sol)
    print(f"[+] board solved; the exe would print: {ans}")
    if base:
        body = get(base + "/answer", {"a": ans}).decode(errors="replace")
        m = re.search(r"OVERPASS\{[^}<\s]+\}", body)
        print(f"[+] flag: {m.group(0)}" if m else f"[-] instance page did not accept it: {re.sub('<[^>]+>', ' ', body)[:200]}")


if __name__ == "__main__":
    main()
