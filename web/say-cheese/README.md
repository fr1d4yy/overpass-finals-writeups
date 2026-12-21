# Say Cheese, brooo!

**Category:** Web · **Difficulty:** Medium · **Author:** 0xcy

> One of our employees, nicknamed 0xcy, made a mistake… this little mistake might just help you reach your goal. And don't forget to smile for the camera! 📸

"Stillframe" screenshots any URL in headless Chromium. Internal services sit next to it: a `control-center` dashboard on `:8081`.

## Bug chain
| # | Bug | Where | Class |
|---|-----|-------|-------|
| 1 | Only the **first** URL is checked; the renderer follows redirects unchecked | `check_initial_url()` in `app/main.py` | SSRF via redirect |
| 2 | Share links redirect anywhere | `GET /s/<id>?next=<url>` → 302 to `next` | Open redirect |
| 3 | The internal hostname leaks from a public "source mirror" | `/source/Stillframe/blob/main/deploy/renderer.env.example` → `MONITORING_ENDPOINT=http://control-center:8081/health` | Information disclosure |
| 4 | The internal dashboard links to the flag page | `/reports/diagnostics` → "New location: /flag/hahah" | — |

## Step by step
1. The footer links a source mirror; `deploy/renderer.env.example` names `http://control-center:8081`.
2. Capturing `http://control-center:8081/` directly is refused ("This address isn't available for capture").
3. Capture anything, then share it: `POST /api/shares {"capture_id": "<id>"}` → `/s/<share>`.
4. `/s/<share>?next=<url>` is an open redirect. Capture **your own host's** share link (your host is allowed) with `?next=http://control-center:8081/` → the screenshot shows the internal dashboard.
5. Follow it: `/reports` → `/reports/diagnostics` → "the flag moved to /flag/hahah".
6. Capture `.../s/<share>?next=http://control-center:8081/flag/hahah` → the flag is in the screenshot.

## One-command PoC
```
pip install requests        # + tesseract for the OCR step
python3 solve.py https://<instance>.euN.ctf.bracken.sh
```
[`solve.py`](solve.py) reads the leaked hostname, makes a share, captures the redirect to `/flag/hahah`, saves the PNG and OCRs the flag (check it against the image).

Tested run:
```
[+] public source mirror leaks the internal monitor: http://control-center:8081
[+] shared capture -> /s/ec4009b5 (it accepts ?next=<anything>: open redirect)
[+] screenshot of http://control-center:8081/flag/hahah saved to /tmp/tmpXXXX.png
[+] flag (OCR, check against the PNG): OVERPASS{stillframe_localtest2}
```

## Catches
- The redirect must start on the service's **own** host; other public hosts work too (the instance has internet), but the own host is the clean path.
- OCR can misread a character; the PNG is the source of truth.

## What a solve leaves
`/api/captures` and `/api/shares` calls, `/s/<id>?next=http://control-center:8081/...` in the app log, captures of the internal pages.

## Fix
Re-validate every redirect hop (or disable redirects) in the renderer; remove open redirects; never publish deployment files.
