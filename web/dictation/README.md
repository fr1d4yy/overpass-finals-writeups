# Dictation

**Category:** Web · **Difficulty:** Easy–Medium · **Author:** fr1d4y

> Krispline turns voice notes into text for busy professionals. The team shipped its launch build in a weekend to make a demo day, and the investors now want an independent test before the next round closes.

## Bug chain
| # | Bug | Where | Class |
|---|-----|-------|-------|
| 1 | A diagnostics endpoint left public after the "weekend launch" dumps the JWT signing secret | `GET /_status` → `config.jwt_secret`, `jwt_algorithm: HS256` | Sensitive data exposure / debug endpoint in production |
| 2 | The admin area trusts the token's `role` claim and never checks the real user | `GET /admin/transcripts` only checks `req.user.role === 'admin'` | Broken access control (trusting client-held claims) |

Auth is an HS256 JWT in the `krispline_token` cookie (`{sub, email, role}`, 2 h). The secret is random per lab start.

## Step by step
1. Open the lab link; the "Verifying your browser…" page is a proof-of-work check a browser passes by itself.
2. Register. The dashboard shows **Role: user**, so roles exist.
3. Decode `krispline_token` (jwt.io): `{"sub": 102, "email": "...", "role": "user"}`, HS256.
4. Look for leftovers of a rushed build. Fuzzing common paths finds `/_status`:
   ```json
   {"service":"krispline-notes","status":"ok", "config":{"jwt_secret":"<24 chars>","jwt_algorithm":"HS256", ...}}
   ```
5. Forge `{"sub":1,"email":"x@x","role":"admin"}` with that secret (HS256).
6. **Replace** the cookie value (sending two `krispline_token` cookies makes the server read the old one).
7. Reload `/dashboard`: the navigation now shows **Admin** → `/admin/transcripts` → the flag.

## One-command PoC
```
pip install requests pyjwt
python3 solve.py https://<instance>.euN.ctf.bracken.sh
```
[`solve.py`](solve.py) follows the instance page to the lab, passes the proof-of-work gate (`common/gate.py`), registers, reads `/_status`, forges the admin token, swaps the cookie and reads the flag.

Tested run:
```
[*] waiting for the lab (starting) ...
[*] lab: https://lab-xxxx.euN.ctf.bracken.sh
[+] proof-of-work gate passed
[+] registered pwn78033@attacker.ctf; own token: {'sub': 102, 'email': 'pwn78033@attacker.ctf', 'role': 'user', 'iat': 1797764534, 'exp': 1797771734}
[+] GET /_status leaks jwt_secret (HS256): <48 hex>
[+] forged an admin token
[+] flag: OVERPASS{local_krispline_notes_21cce55e}
```

## Catches
- Replace the cookie, don't add a second one.
- The secret changes on every lab start and Reset; a token forged on one instance is useless on another.
- `alg: none` and similar tricks fail: `jwt.verify` uses the secret. The leak is the way in.
- Fuzz gently (≈5 req/s); the gate and rate limiter throttle bursts.

## What a solve leaves (lab nginx log)
`POST /auth/register` → (a burst of 404s from fuzzing) → `GET /_status` 200 → `GET /admin/transcripts` 403 with the real token, then 200 with the forged one.

## Fix
Remove debug endpoints from production builds; never put secrets in health output; authorize from the user record on the server, not from a claim the client holds.
