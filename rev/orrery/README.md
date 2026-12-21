# orrery

**Category:** Reverse · **Difficulty:** Hard · **Platform:** Windows x86-64 (PE) · **Author:** DREAM

> A clockwork astronomical model whose gears refuse to turn until they are aligned by hand. Align the 16 planetary gears and the orrery shows you what it guards. Solve that, and it prints an answer of the form `overpass{...}`. Your orrery is built for your team: enter its answer on the instance page to receive your flag.

## What the binary does
- Asks for 16 hex nibbles ("gear positions"): a permutation of 0..F used as a **nibble S-box**.
- Decrypts `CELESTIAL_CIPHER[1024]` (in `.rdata`): each plaintext byte `p` was stored as `(sbox[p>>4] << 4) | sbox[p & 0xF]`.
- Checks the plaintext with four **SHA-256** digests over 256-byte windows (`CELESTIAL_HASHES[4][32]`, hand-rolled SHA-256).
- The plaintext is a **Killer Sudoku**: `givens[81]` (0 = empty), `n_cages`, then records `[op, target, n_cells, cells...]` (`op`: 0 sum, 1 product, 2 min, 3 max), zero padding to 1024.
- After you enter the solved board it prints `overpass{<81 hex digits>}`: the cells read in an LCG order (`x = x*1103515245 + 12345 mod 2^31`, seed `0x60DD355`).

## Step by step
1. **Find the data.** The padding plaintext is `0x00`, so it encrypts to one repeated byte `b = sbox[0] * 0x11`: the cipher ends in a long run of `b`. The last windows are all padding, so their hash is `sha256(256 zero bytes)`: search the exe for it to find the hash table.
2. **Known-plaintext the S-box.** `sbox[0]` is known from the padding. Givens are 0..9 (high nibble 0), `n_cages` ≥ 27, `op` ≤ 3, `n_cells` 1..3, cell indices < 81 and each used exactly once. A small search that assigns nibble values only when the grammar needs them finds the unique S-box that also matches the four SHA-256 windows.
3. **Decrypt and parse** the givens and cages.
4. **Solve** the Killer Sudoku (z3: rows/columns/boxes distinct, cage sum/product/min/max).
5. **Build the answer** with the LCG order, or enter the gears and the board into the exe (Wine works) and copy what it prints.
6. **Submit** `overpass{...}` on the instance page → the team flag.

## One-command PoC
```
pip install z3-solver
python3 solve.py https://<instance>.euN.ctf.bracken.sh      # or: python3 solve.py orrery.exe (prints the answer)
```
[`solve.py`](solve.py) does all of the above statically (the exe is never run) and posts the answer to the instance page.

Tested run:
```
[+] downloaded this team's orrery.exe (46080 bytes)
[+] found the 1024-byte ciphertext and the 4 SHA-256 window hashes (padding byte 0x22 -> sbox[0] = 2)
[+] SBOX / gear alignment: 20B136CE79D48F5A  (all 4 window hashes match)
[+] puzzle: 23 givens, 31 cages
[+] board solved; the exe would print: overpass{274669921362161889829333624311466493717835552149524895487585687176752484995337217}
[+] flag: OVERPASS{orrery_localfefa06}
```

## Catches
- 16! is too big to brute force; the plaintext grammar plus the window hashes make it a quick search.
- When the puzzle is short, three windows are all padding: anchor on the **last** zero-window hash.
- The answer is per team; another team's answer is rejected by your instance page.
