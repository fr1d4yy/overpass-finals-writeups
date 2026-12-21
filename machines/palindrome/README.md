# Palindrome (+ Root)

**Category:** Machines · **Difficulty:** Insane · **Author:** Dream

> A misconfigured in-flight telemetry ingest cluster leaks more than metrics. A distracted SRE, a clever message bus, a custom bytecode VM that only runs once, and a forest built on secrets that read the same from both ends. Nothing here is what it looks like, and the shortest path backwards is the only one that works.

Surface: `https://palindrome.htb/` on 443 of the lab target (add `<target> palindrome.htb` to `/etc/hosts`, or send `Host: palindrome.htb`). Behind the edge: portal, ingest, message bus, Redis, Postgres, a file share, a Windows-style workstation (WS01), a domain controller (DC01) and a TPM mock.

The stage list below follows the author's reference (`docs/STAGES.md` in the challenge source).

## Stages
| # | Stage | What to do |
|---|---|---|
| 1 | Recon | Log in as `pilot.ramirez` / `Climb3-Rot@te-Dеscent`: the `е` before `scent` is **Cyrillic U+0435**. The welcome page links `/preview` and `/_debug`; `/_debug` lists the bus, ingest, and three frame fragments to concatenate **in the server's per-connection counter order**, not alphabetically |
| 2 | Message bus | Frames `[0xAE][1][u16 BE len][body XOR K]`, `K = sha256(session_cookie_hex_bytes ‖ counter_be_u32)[:16]`; the hello frame is plaintext and carries the 16-byte session cookie |
| 3 | DNS-rebinding SSRF | `POST /portal/preview {url}` validates via DNS, then re-resolves and fetches 120 ms later: run a rebinding responder that flips from a public IP to `10.80.0.X` inside that window |
| 4 | node:vm escape | The preview worker runs a fetched body that starts with `//palindrome-preview` in `node:vm`: `this.constructor.constructor('return process')()` gives `process` |
| 5 | Kerberos homoglyph | The service user `svc-ingеst` (Cyrillic `е`) prints as `svc-ingest`; ASCII requests fail silently. Read the raw bytes with `ldapsearch` (base64) to get the real UPN |
| 6 | Bytecode VM + TPM nonce | `\\ws01\share\runas.exe` + `credential.bin`: the domain-admin credential is XOR-encoded with the TPM boot nonce. Pivot to mgmt (via WS01) and catch the 400 ms-per-20 s `/nonce` window, then run the one-shot VM to decode `da-stephanie:<password>` |
| 7 | LDAP timing oracle | Stub in this build |
| 8 | Spectrogram PIN | `http://fileshare:8081/onboarding.wav`, spectrogram view: `PIN: 4719-8066` |
| 9 | Final proof | `sha256(<vm password> + "4719-8066")` → `POST /portal/_admin/proof {"proof":"<hex>"}` → flag (the Root part opens on the same lab) |

## One-command PoC (while connected to the lab VPN)
```
python3 solve.py https://<instance>.euN.ctf.bracken.sh                               # stage 1 recon
python3 solve.py https://<instance>.euN.ctf.bracken.sh --vm-password '<decoded>'     # stage 9 proof
```
[`solve.py`](solve.py) automates stage 1 and stage 9. Stages 2–8 need your own infrastructure (a rebinding DNS responder) and AD tooling, so they are manual.

**Warning:** a wrong proof trips the canary: `"incorrect; canary tripped. instance is now unrecoverable."` Only submit a password you decoded.

Tested run (stage 1 recon against the local lab; stage 9 was not submitted, because a wrong proof burns the instance):
```
[*] edge https://palindrome.htb -> 10.13.4.10
[1] login pilot.ramirez (homoglyph password): HTTP 200 ok  Welcome, pilot.ramirez. 
 Internal:  telemetry preview ,  debug .
[1] /portal/_debug: bus      ws://bus:9000/telemetry    (binary CBOR, see /_debug/frame) | /_debug/frame-a   /_debug/frame-b   /_debug/frame-c
[2] frame fragments: {"magic":174,"ver":1,"len":"u16","body":"cbor","xor_key":"sha256(session||counter)[:16]"}
[*] stages 2-8 are manual (README.md). Re-run with --vm-password <decoded> to submit the proof.
```

## Catches
- Copy-pasting the starting password from a font that normalises the Cyrillic `е` breaks the login.
- The fragment order is the counter order, not a-b-c.
- The VM runs once per nonce; a reset changes the nonce.
