# OVERPASS Finals: writeups and PoCs

Writeups for the OVERPASS CTF Finals challenges in web, rev, OT, machines and WiFi. Each folder has a `README.md` with the scenario, the bug chain, manual steps and the catches, plus a `solve.py` that solves the challenge in one command.

```
pip install -r requirements.txt
python3 <category>/<challenge>/solve.py https://<instance>.euN.ctf.bracken.sh [--code NNNN]
```

- **Web and rev:** pass the instance link. `solve.py` finds the lab URL or downloads your team's files from the instance page.
- **OT, machines and WiFi:** connect to the lab first with the OpenVPN config from the instance page. Then pass the instance link (or the target IP) and the 4-digit session code read off `http://<target>:<port>/hmi/code.png` (D1×1000 + D2×100 + D3×10 + D4).
- **User and Root** machine parts are separate labs. Run the same command in each lab.
- Flags are per team, so the flags in the "Tested run" blocks are local test flags.

## Challenges

| Challenge | Category | Author | Difficulty | Bugs | Command | Tested |
|---|---|---|---|---|---|---|
| [Dictation](web/dictation) | Web | fr1d4y | Easy–Medium | JWT secret leaked by `/_status` → forged admin token | `solve.py <link>` | PASS |
| [Paper Trail](web/paper-trail) | Web | fr1d4y | Medium | Invoice API IDOR leaks a reset token → admin takeover | `solve.py <link>` | PASS |
| [Atlas Ops](web/atlas-ops) | Web | fr1d4y | Hard | Source map, v1 BOLA, reset to a list (CVE-2023-7028), MFA bypass via CLI token, SSRF through `/\` redirect | `solve.py <link>` | PASS |
| [Partner Day](web/partner-day) | Web | fr1d4y | Insane | CORS with credentials, `SameSite=None`, admin bot, EJS SSTI → RCE | `solve.py <link>` | PASS |
| [Poneglyph Path](web/poneglyph-path) | Web | 3ARABI | Hard | Origin check vs `href`, `Content-Disposition` path traversal, `vm.runInThisContext` RCE | `solve.py <link> --public URL` | PASS |
| [remote_side](web/remote-side) | Web | 0xcy | Medium–Hard | XXE → secret fingerprint → crack → forged JWT → BOLA | `solve.py <link> --wordlist F` | PASS |
| [Say Cheese](web/say-cheese) | Web | 0xcy | Medium | Screenshot SSRF through a share open redirect | `solve.py <link>` | PASS |
| [beacon](rev/beacon) | Rev | fr1d4y | Easy | AVR bit-banged UART in the firmware | `solve.py <link>` | PASS |
| [landmine](rev/landmine) | Rev | fr1d4y | Medium | Self-decrypting PE section, XOR stack strings | `solve.py <link>` | PASS |
| [orrery](rev/orrery) | Rev | Dream | Hard | Nibble S-box by known plaintext + SHA-256 windows, Killer Sudoku | `solve.py <link>` | PASS |
| [Spin Cycle](ot/spin-cycle) | OT | fr1d4y | Medium | S7comm, no auth, frozen HMI, protection bit (Stuxnet) | `solve.py <link> --code N` | PASS |
| [Dark Feeder](ot/dark-feeder) | OT | fr1d4y | Hard | IEC-104, no auth, auto-reclose off, feeders open (Industroyer2) | `solve.py <link> --code N` | PASS |
| [Last Line](ot/last-line) | OT | fr1d4y | Insane | Reversed SIS protocol, CRC "auth", trip disabled (TRITON) | `solve.py <link> --code N` | PASS |
| [Weekend Project](machines/weekend-project) | Machines | fr1d4y | Medium | Redis file write → `authorized_keys`; docker group → root | `solve.py <link> --code N` | PASS (user + root) |
| [Courier](machines/courier) | Machines | fr1d4y | Hard | ProxyShell-style path confusion + export webshell; SUID traversal | `solve.py <link> --code N` | PASS (user + root) |
| [Dead Letter](machines/dead-letter) | Machines | fr1d4y | Medium | OpenSMTPD CVE-2020-7247; sudo `-R` CVE-2025-32463 | `solve.py <link> --code N` | PASS (user + root) |
| [Ledger Room](machines/ledger-room) | Machines | fr1d4y | Hard | Anonymous FTP creds, MSSQL `EXECUTE AS` chain, `xp_cmdshell`, linked server | `solve.py <link> --code N` | PASS (user + root) |
| [Palindrome](machines/palindrome) | Machines | Dream | Insane | Homoglyphs, bus crypto, DNS rebinding, `node:vm` escape, TPM nonce, spectrogram | `solve.py <link>` (stages 1 and 9) | stage 1 PASS; stages 2–9 manual |
| [Chimera](wifi/chimera) | WiFi | Dream | Hard | Evil twin PEAP-MSCHAPv2, asleap, CVE-2021-20090 | `solve.py <link>` | @@CHIM@@ |

## How these were tested
The event servers were down while this repo was written, so every PoC was run **offline**: the real lab images and the real instance page ran on a local copy of the lab controller, and each `solve.py` was run against it one at a time, through the same OpenVPN config players get. A run counts as PASS only when the printed flag equals the flag the lab was started with.

## Layout
```
common/instance.py   instance link -> lab URL or VPN target, flag regex
common/gate.py       proof-of-work gate in front of the web labs
<category>/<challenge>/README.md   writeup
<category>/<challenge>/solve.py    one-command PoC
<category>/<challenge>/poc.py      full exploit (OT, machines, WiFi); solve.py wraps it
```
