#!/usr/bin/env python3
"""landmine: the real logic hides in the XOR-encrypted PE section .landmin (key 0xA7, decrypted at runtime
after VirtualProtect RWX). Its strings are built on the stack from immediates (prompt/win XOR 0x5C, disarm
code XOR 0x2A, matching backdoor_memcmp's n == 0x2A branch). The disarm code is the inside of the flag.

usage: python3 solve.py <instance-link>      (or: python3 solve.py landmine.exe)     stdlib only"""
import os, re, struct, sys, urllib.parse, urllib.request


def get(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}), timeout=60).read()


def landmin(exe):
    pe = struct.unpack_from("<I", exe, 0x3C)[0]
    nsec, = struct.unpack_from("<H", exe, pe + 6)
    opt, = struct.unpack_from("<H", exe, pe + 20)
    for i in range(nsec):
        h = pe + 24 + opt + 40 * i
        if exe[h:h + 8].rstrip(b"\0") == b".landmin":
            size, ptr = struct.unpack_from("<II", exe, h + 16)
            return exe[ptr:ptr + size]
    sys.exit("[-] no .landmin section")


def stack_strings(code):
    """Replay immediate stores to [rsp+disp8]: movabs r64 / mov [rsp+d],r64 / mov dword|word|byte [rsp+d],imm."""
    mem, regs, i = {}, {}, 0
    while i < len(code) - 10:
        c = code
        if c[i] == 0x48 and 0xB8 <= c[i + 1] <= 0xBF:
            regs[c[i + 1] - 0xB8] = c[i + 2:i + 10]; i += 10; continue
        if c[i] == 0x48 and c[i + 1] == 0x89 and c[i + 3] == 0x24 and c[i + 2] & 0xC7 == 0x44:
            r = (c[i + 2] >> 3) & 7
            if r in regs:
                mem.update({c[i + 4] + j: b for j, b in enumerate(regs[r])})
            i += 5; continue
        if c[i] == 0xC7 and c[i + 1] == 0x44 and c[i + 2] == 0x24:
            mem.update({c[i + 3] + j: b for j, b in enumerate(c[i + 4:i + 8])}); i += 8; continue
        if c[i] == 0x66 and c[i + 1] == 0xC7 and c[i + 2] == 0x44 and c[i + 3] == 0x24:
            mem.update({c[i + 4] + j: b for j, b in enumerate(c[i + 5:i + 7])}); i += 7; continue
        if c[i] == 0xC6 and c[i + 1] == 0x44 and c[i + 2] == 0x24:
            mem[c[i + 3]] = c[i + 4]; i += 5; continue
        i += 1
    return bytes(mem.get(k, 0) for k in range(min(mem), max(mem) + 1))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    arg = sys.argv[1]
    if os.path.isfile(arg):
        exe = open(arg, "rb").read()
    else:
        u = urllib.parse.urlsplit(arg if "://" in arg else "https://" + arg)
        base = f"{u.scheme}://{u.netloc}"
        exe = get(base + "/files/" + re.search(r"href='files/([^']+\.exe)'", get(base + "/").decode()).group(1))
        print(f"[+] downloaded this team's landmine.exe ({len(exe)} bytes)")
    code = bytes(b ^ 0xA7 for b in landmin(exe))
    print(f"[+] .landmin: {len(code)} bytes, decrypted with SHELL_XOR 0xA7")
    blob = stack_strings(code)
    for s in re.findall(rb"[A-Za-z][a-z :.]{5,}", bytes(b ^ 0x5C for b in blob)):
        print(f"[+] string (XOR 0x5C): {s.decode()!r}")
    codes = re.findall(rb"[a-z][a-z0-9_]{7,}", bytes(b ^ 0x2A for b in blob))
    pw = max(codes, key=len).decode()
    print(f"[+] disarm code (stored ^ 0x2A, the backdoor_memcmp magic): {pw}")
    print(f"[+] flag (what the binary prints once disarmed): OVERPASS{{{pw}}}")


if __name__ == "__main__":
    main()
