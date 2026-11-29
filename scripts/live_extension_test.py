from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.features import registrable_domain  # noqa: E402

PASSWORD = "Analyst-live-pass-1"  # noqa: S105
GONE = re.compile(r"suspend|not found|404|403|forbidden|access denied|deceptive|phishing|for sale|parked|expired|unavailable"
                  r"|removed|coming soon|index of /|under construction|default page|error 1\d{3}|just a moment|attention required", re.I)
DONE = "() => !document.getElementById('result').hidden || !['', 'Checking…'].includes(document.getElementById('status').textContent)"


def start_server(tmp):
    env = {**os.environ, "VULENS_DB": f"{tmp}/live.db", "VULENS_SAMPLE_DIR": f"{tmp}/samples", "VULENS_SECRET_DIR": f"{tmp}/secrets", "VULENS_LOGIN_RATE": "50", "VULENS_ANALYZE_RATE": "100000"}
    seed = ("import sys; sys.path.insert(0, '.'); from scripts.create_user import create; from app.db import init_db; init_db();" f"create('analyst', {PASSWORD!r}, 'analyst')")
    subprocess.run([sys.executable, "-c", seed], cwd=ROOT, env=env, check=True, capture_output=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port)], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(80):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.25)
    return proc, f"http://127.0.0.1:{port}"


def load_jobs(args):
    ranked = [line.split(",")[1].strip() for line in Path(args.tranco).read_text(encoding="utf-8").splitlines() if "," in line]
    top = set(ranked[: args.top])
    legit = [("benign", f"https://{d}/") for d in ranked[args.legit_start::args.legit_step][args.legit_skip:][: args.legit_tries]]
    links, hosts = [], set()
    for feed in args.feed:
        for url in Path(feed).read_text(encoding="utf-8", errors="replace").splitlines():
            host = urlsplit(url.strip()).hostname
            if host and host not in hosts:
                hosts.add(host)
                links.append(("phishing", url.strip()))
    return legit, links[: args.phish_tries], top


async def run(args):
    from playwright.async_api import async_playwright

    tmp = Path(tempfile.mkdtemp(prefix="vulens-live-")).resolve()
    ext = tmp / "extension"
    shutil.copytree(ROOT / "extension", ext)
    manifest = json.loads((ext / "manifest.json").read_text())
    manifest["host_permissions"].append("<all_urls>")
    (ext / "manifest.json").write_text(json.dumps(manifest))
    ext_id = "".join(chr(ord("a") + int(c, 16)) for c in hashlib.sha256(str(ext).encode()).hexdigest()[:32])
    popup_url = f"chrome-extension://{ext_id}/popup.html"
    proc, server = start_server(tmp)
    legit, phish, top = load_jobs(args)
    queues = {"benign": iter(legit), "phishing": iter(phish)}
    done = {"benign": 0, "phishing": 0}
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    log = out.open("w", encoding="utf-8")

    def write(row):
        log.write(json.dumps(row, ensure_ascii=False) + "\n")
        log.flush()

    async def check(ctx, label, link):
        row = {"label": label, "link": link}
        target = await ctx.new_page()
        popup = None
        try:
            res = await target.goto(link, wait_until="domcontentloaded", timeout=15000)
            if not res or res.status >= 400:
                return {**row, "skip": "http error"}
            await target.wait_for_timeout(1500)
            url, title = target.url, await target.title()
            row["url"] = url
            if label == "phishing":
                text = await target.evaluate("() => (document.body ? document.body.innerText : '').slice(0, 400)")
                landed = registrable_domain(urlsplit(url).hostname or "")
                if landed in top and landed != registrable_domain(urlsplit(link).hostname or ""):
                    return {**row, "skip": "redirected to a well-known site"}
                if len(text.strip()) < 40 or GONE.search(title + " " + text):
                    return {**row, "skip": "blank or taken down"}
            popup = await ctx.new_page()
            await popup.goto(popup_url)
            tab_id = await popup.evaluate("async (url) => ((await chrome.tabs.query({})).find((t) => t.url === url) || {}).id", url)
            if tab_id is None:
                return {**row, "skip": "tab not found"}
            await popup.goto(f"{popup_url}?tabId={tab_id}")
            await popup.wait_for_selector("#check")
            await popup.click("#check")
            await popup.wait_for_function(DONE, timeout=30000)
            if await popup.is_hidden("#result"):
                return {**row, "skip": "extension: " + (await popup.inner_text("#status"))[:80]}
            rules = [t.split(" · ")[0] for t in await popup.locator("#rules li").all_inner_texts() if " · " in t]
            return {**row, "title": title[:80], "verdict": (await popup.inner_text("#verdict")).lower(),
                    "score": await popup.inner_text("#score"), "rules": rules, "shortened": "shortened" in await popup.inner_text("#status")}
        except Exception as exc:
            return {**row, "skip": "unreachable", "error": type(exc).__name__}
        finally:
            await target.close()
            if popup:
                await popup.close()

    async def worker(ctx, label):
        while done[label] < args.count:
            job = next(queues[label], None)
            if job is None:
                return
            row = await check(ctx, *job)
            if "verdict" in row and done[label] < args.count:
                done[label] += 1
                if sum(done.values()) % 25 == 0:
                    print(f"  verdicts so far: {done}", flush=True)
            write(row)

    try:
        async with async_playwright() as p:
            ctx = await p.chromium.launch_persistent_context(
                str(tmp / "profile"), channel="chromium", headless=True, accept_downloads=False,
                args=[f"--disable-extensions-except={ext}", f"--load-extension={ext}"])
            page = await ctx.new_page()
            await page.goto(popup_url)
            await page.fill("#server", server)
            await page.fill("#username", "analyst")
            await page.fill("#password", PASSWORD)
            await page.click("#login button")
            await page.wait_for_selector("#check")
            await page.close()
            half = max(args.workers // 2, 1)
            await asyncio.gather(*(worker(ctx, "benign") for _ in range(half)), *(worker(ctx, "phishing") for _ in range(args.workers - half)))
            await ctx.close()
    finally:
        proc.terminate()
        log.close()
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"done: {done} -> {out}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", required=True)
    ap.add_argument("--feed", action="append", required=True, help="text file of phishing links, newest first (repeatable)")
    ap.add_argument("--count", type=int, default=100, help="verdicts wanted per class")
    ap.add_argument("--legit-start", type=int, default=2)
    ap.add_argument("--legit-step", type=int, default=3)
    ap.add_argument("--legit-skip", type=int, default=0, help="skip this many sites first, to stay clear of ones used in training")
    ap.add_argument("--legit-tries", type=int, default=400)
    ap.add_argument("--phish-tries", type=int, default=2500)
    ap.add_argument("--top", type=int, default=20000)
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--out", default="live_extension_test.jsonl")
    asyncio.run(run(ap.parse_args()))


if __name__ == "__main__":
    main()
