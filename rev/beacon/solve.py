#!/usr/bin/env python3
"""beacon: the AVR firmware bit-bangs the flag as UART (9600 8N1, LSB first) on D9 through calls to tx(0/1).
Decode main(): each `ldi r24, K` followed by `call tx` is one bit; frames are start 0, 8 data bits, stop 1.

usage: python3 solve.py <instance-link>      (or: python3 solve.py beacon.elf)
stdlib only: the ELF symbols and AVR opcodes are parsed here, no avr-objdump needed."""
import os, re, struct, sys, urllib.parse, urllib.request


def get(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=60).read()


def symbols(elf):
    """name -> (value, size) from the ELF32 symbol table (beacon.elf is not stripped)."""
    shoff, = struct.unpack_from("<I", elf, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", elf, 0x2E)
    sh = [struct.unpack_from("<IIIIIIIIII", elf, shoff + i * shentsize) for i in range(shnum)]
    out = {}
    for s in sh:
        if s[1] == 2:                                   # SHT_SYMTAB
            strtab = sh[s[6]]
            for off in range(s[4], s[4] + s[5], 16):
                name, value, size = struct.unpack_from("<III", elf, off)
                nm = elf[strtab[4] + name:].split(b"\0", 1)[0].decode()
                out[nm] = (value, size)
    text = next(s for s in sh if s[3] == 0 and s[1] == 1 and s[5] > 0 and (s[2] & 4))   # SHF_EXECINSTR at addr 0
    return out, elf[text[4]:text[4] + text[5]]


def decode(elf):
    sym, code = symbols(elf)
    main_at, main_size = sym["main"]
    tx = sym["tx"][0]
    bits, r24, pc = [], None, main_at
    while pc < main_at + main_size:
        w, = struct.unpack_from("<H", code, pc)
        if w & 0xF000 == 0xE000 and (w >> 4) & 0xF == 8:           # ldi r24, K   (1110 KKKK 1000 KKKK)
            r24 = ((w >> 4) & 0xF0) | (w & 0xF)
        elif w & 0xFC00 == 0x2400 and (w & 0x1F0) == 0x180 and ((w & 0xF) | ((w >> 5) & 0x10)) == 24:
            r24 = 0                                                # clr r24 (eor r24, r24)
        if w & 0xFE0E == 0x940E:                                   # call k (32-bit)
            k, = struct.unpack_from("<H", code, pc + 2)
            target = (((w >> 3) & 0x3E | (w & 1)) << 16 | k) * 2
            if target == tx:
                bits.append(1 if r24 else 0)
            pc += 4
            continue
        if w & 0xF000 == 0xD000:                                   # rcall (relative)
            off = w & 0xFFF
            off = off - 0x1000 if off & 0x800 else off
            if pc + 2 + off * 2 == tx:
                bits.append(1 if r24 else 0)
        pc += 2
    out, i = bytearray(), 1                                        # bits[0] is the idle-high line
    while i + 10 <= len(bits):
        if bits[i] == 0 and bits[i + 9] == 1:
            out.append(sum(b << k for k, b in enumerate(bits[i + 1:i + 9]))); i += 10
        else:
            i += 1
    return len(bits), out.decode(errors="replace")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    arg = sys.argv[1]
    if os.path.isfile(arg):
        elf = open(arg, "rb").read()
    else:
        u = urllib.parse.urlsplit(arg if "://" in arg else "https://" + arg)
        base = f"{u.scheme}://{u.netloc}"
        elf = get(base + "/files/" + re.search(r"href='files/([^']+\.elf)'", get(base + "/").decode()).group(1))
        print(f"[+] downloaded this team's beacon.elf ({len(elf)} bytes)")
    n, text = decode(elf)
    print(f"[+] {n} tx() calls in main() -> {n // 10} UART frames")
    print(f"[+] decoded: {text}")


if __name__ == "__main__":
    main()
