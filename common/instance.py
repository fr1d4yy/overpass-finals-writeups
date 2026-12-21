"""Helpers shared by the solvers: turn a Bracken instance link into something to attack.

Lab challenges (web labs, OT, machines, WiFi) give you an *instance page*; it starts a
private lab and reports it as JSON on /status. Other challenges are served directly on
the instance link.
"""
import re
import sys
import time
import urllib.parse

import requests

UA = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Accept-Encoding": "gzip, deflate, br",
    "Accept-Language": "en-US,en;q=0.9",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Site": "same-origin",
}


def base_of(link):
    """https://host/anything -> https://host (people paste links with paths)."""
    u = urllib.parse.urlsplit(link if "://" in link else "https://" + link)
    return f"{u.scheme}://{u.netloc}"


def lab_status(link, timeout=180):
    """Wait until the instance page reports a ready lab; return its /status JSON (or None if not a lab)."""
    base = base_of(link)
    t0, said = time.time(), False
    while time.time() - t0 < timeout:
        try:
            st = requests.get(base + "/status", headers=UA, timeout=15).json()
        except ValueError:
            return None                       # not an instance page
        except requests.RequestException as e:
            sys.exit(f"[-] cannot reach {base}: {e}")
        s = st.get("status")
        if s == "ready":
            return st
        if s in ("failed", "error"):
            sys.exit(f"[-] lab failed to start: {st.get('error')}")
        if not said:
            print(f"[*] waiting for the lab ({s}) ...", flush=True)
            said = True
        time.sleep(3)
    sys.exit("[-] lab not ready in time")


def wait_up(url, timeout=90):
    """A fresh lab link can take a few seconds to resolve and answer."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            requests.get(url, headers=UA, timeout=10)
            return url
        except requests.RequestException:
            time.sleep(3)
    sys.exit(f"[-] {url} does not answer")


def web_lab(link, service=None):
    """URL of the lab's web front (or a named service, e.g. 'sandbox')."""
    st = lab_status(link)
    if st is None:
        return base_of(link)
    urls = st.get("urls") or []
    pick = next((u for u in urls if u["service"] == service), None) if service else None
    if not pick:
        pick = sorted(urls, key=lambda u: u["service"] != "nginx")[0]
    return wait_up(pick["url"].rstrip("/"))


def vpn_target(link):
    """IP of the lab's main target (you must already be connected with the instance's OpenVPN config).
    A bare IP (the target shown on the instance page) is accepted too."""
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", link.strip()):
        return link.strip()
    st = lab_status(link)
    if st is None or not st.get("targets"):
        sys.exit("[-] this link is not a VPN lab instance page")
    return st["targets"][0]["ip"]


def flag_in(text):
    m = re.search(r"OVERPASS\{[^}\s]+\}", text or "")
    return m.group(0) if m else None
