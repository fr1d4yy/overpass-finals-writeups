# Paper Trail

**Category:** Web · **Difficulty:** Medium · **Author:** fr1d4y

> Meridian runs a small invoicing service for freelancers and agencies. Last week a former contractor posted on a forum that they "still have the keys to Meridian's back office". Meridian swears every staff account is locked down and has asked you to prove him right or wrong. Get into the admin control panel at `/admin` and bring back the flag.

## Bug chain
| # | Bug | Where | Class |
|---|-----|-------|-------|
| 1 | Any logged-in user can read any invoice | `GET /invoices/api/:id` (and `/invoices/:id`) never compare the owner with the session | IDOR / BOLA |
| 2 | The password-reset worker writes its audit event into the invoice activity feed | Invoice **40871** (internal IT Ops, owned by the admin): `reset_token=<hex> account=dana.whitfield@meridian-invoicing.ctf` | Secret leaked into a shared log |
| 3 | The reset only checks that the token exists, is unused and unexpired | `POST /auth/reset` (`token`, `newPassword`) sets the password of the account the token was issued for | Reset token not bound to the requester |
| 4 | `/admin` shows the flag to the admin role | — | — |

At boot the lab issues one reset token for the admin (24 h TTL, single use) and the logging bug copies it into invoice 40871.

## Step by step
1. Pass the browser check, register and log in. `/invoices` shows your own invoices; IDs are in the 408xx range and the JSON mirror is `/invoices/api/<id>`.
2. Walk the neighbouring IDs: `GET /invoices/api/40860 … 40880`. **40871** returns the IT Ops invoice of user 1 with
   ```json
   "activity":[{"event":"auth.password_reset_requested","by":"system-auth-worker",
                "detail":"reset_token=3f9c… account=dana.whitfield@meridian-invoicing.ctf"}]
   ```
3. `GET /auth/reset?token=<hex>` shows the reset form; it **POSTs** `token=<hex>&newPassword=<pw>` to `/auth/reset`.
4. Log in (`POST /auth/login`) as `dana.whitfield@meridian-invoicing.ctf` with the new password.
5. `GET /admin` → the flag.

`/auth/forgot` is a dead end: it creates a token but shows it nowhere.

## One-command PoC
```
pip install requests
python3 solve.py https://<instance>.euN.ctf.bracken.sh
```
[`solve.py`](solve.py) sweeps 40850–40900 at a polite pace, takes the token and account from the leaked entry, resets, logs in with a fresh gated session and reads `/admin`.

Tested run:
```
[*] waiting for the lab (full) ...
[*] lab: https://lab-xxxx.euN.ctf.bracken.sh
[+] proof-of-work gate passed
[+] registered a throwaway account
[+] invoice 40871 (Meridian Internal — IT Ops) leaks reset_token for dana.whitfield@meridian-invoicing.ctf
[+] admin password reset (token is not bound to who uses it)
[+] flag: OVERPASS{local_meridian_invoicing_643bd368}
```

## Catches
- The token works **once**. If you reset and lose the password, only **Reset lab** issues a new one.
- Field names: the reset form uses `newPassword`, the login form `password`.
- A rate limiter is on: a few requests per second is enough.

## What a solve leaves (lab nginx log)
A run of `GET /invoices/api/408xx` → `POST /auth/reset` → a new session `POST /auth/login` → `GET /admin` 200.

## Fix
Check object ownership on every read; keep secrets out of user-visible logs; bind reset tokens to the requesting email/session and expire them on use.
