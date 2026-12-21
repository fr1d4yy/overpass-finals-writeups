# landmine

**Category:** Reverse · **Difficulty:** Medium · **Platform:** Windows x86-64 (PE)

> The disarm team shipped us a stripped `.exe` recovered from a tripwire controller. Feed it the right disarm code and it stands down; feed it anything else and it detonates. The code lives inside the binary. The binary prints your flag once it is disarmed.

## What the binary does
| Part | Detail |
|---|---|
| Decoy `main` | Walks its own PE headers, finds section **`.landmin`**, `VirtualProtect`s it RWX, XORs it in place with **0xA7**, calls into it |
| `.landmin` (encrypted at rest) | The prompt, the check and the win path; strings are built on the stack from immediates: prompt/win **XOR 0x5C**, stored disarm code **XOR 0x2A** |
| `backdoor_memcmp` (outside the section) | When called with `n == 0x2A` it XORs the **input** with 0x2A before comparing, so the disarm code = stored buffer XOR 0x2A |
| Per team | The disarm code is the inside of the team's flag; disarmed, it prints `you survived.` and `OVERPASS{<code>}` |

## Step by step
1. `objdump -h` / PE-bear: an odd section `.landmin` with read/write/execute.
2. Read `main` in Ghidra/IDA: section walk → `VirtualProtect(...PAGE_EXECUTE_READWRITE)` → `target[i] ^= 0xA7` → indirect call. Key **0xA7**.
3. Take the section's raw bytes, XOR with 0xA7, disassemble as x86-64.
4. Rebuild the stack strings from `movabs`/`mov [rsp+x], imm` stores ordered by offset.
5. XOR 0x5C gives `input disarm code:` / `you survived.`; the other table XOR **0x2A** (from `backdoor_memcmp`'s magic branch) gives the code.
6. `landmine.exe` (or `wine landmine.exe`), type the code → the flag.

Dynamic shortcut: break inside `backdoor_memcmp` when `r8 == 0x2A`; `rcx` points at the stored buffer.

## One-command PoC
```
python3 solve.py https://<instance>.euN.ctf.bracken.sh      # or: python3 solve.py landmine.exe
```
[`solve.py`](solve.py) is stdlib only: PE section table → decrypt `.landmin` → replay the stack stores → XOR → code and flag. The exe is never run.

Tested run:
```
[+] downloaded this team's landmine.exe (74752 bytes)
[+] .landmin: 1024 bytes, decrypted with SHELL_XOR 0xA7
[+] string (XOR 0x5C): 'you survived.'
[+] disarm code (stored ^ 0x2A, the backdoor_memcmp magic): landmine_localdbff56
[+] flag (what the binary prints once disarmed): OVERPASS{landmine_localdbff56}
```

## Catches
- `strings` finds nothing: everything is encrypted on disk.
- Disassemble the **decrypted** section.
- Keys are the same for everyone; the code is per team (it is the team's flag).
