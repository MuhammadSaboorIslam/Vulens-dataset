from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import random
import re
import sys
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.features import registrable_domain  # noqa: E402

GONE = re.compile(r"suspend|not found|404|403|forbidden|access denied|deceptive|phishing|for sale|parked|expired|unavailable"
                  r"|removed|coming soon|index of /|under construction|default page|error 1\d{3}|just a moment|attention required", re.I)


def load_links(feeds, seed, shuffle):
    links, hosts = [], set()
    for feed in feeds:
        lines = [u.strip() for u in Path(feed).read_text(encoding="utf-8", errors="replace").splitlines() if u.strip().startswith("http")]
        if shuffle:
            random.Random(seed).shuffle(lines)
        for url in lines:
            host = urlsplit(url).hostname or ""
            if host and host not in hosts:
                hosts.add(host)
                links.append(url)
    return links


async def collect(args):
    from playwright.async_api import async_playwright

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ranked = [line.split(",")[1].strip() for line in Path(args.tranco).read_text(encoding="utf-8").splitlines()[: args.top] if "," in line]
    top = set(ranked)
    jobs = iter(load_links(args.feed, args.seed, args.shuffle)[: args.max_tries])
    rows, seen, why = [], set(), {}

    def skip(reason):
        why[reason] = why.get(reason, 0) + 1

    async def worker(ctx):
        while len(rows) < args.count:
            link = next(jobs, None)
            if link is None:
                return
            page = await ctx.new_page()
            try:
                res = await page.goto(link, wait_until="domcontentloaded", timeout=15000)
                if not res or res.status >= 400:
                    skip("http error")
                    continue
                await page.wait_for_timeout(1500)
                html, url, title = await page.content(), page.url, await page.title()
                text = await page.evaluate("() => (document.body ? document.body.innerText : '').slice(0, 400)")
            except Exception:
                skip("unreachable")
                continue
            finally:
                await page.close()
            landed = registrable_domain(urlsplit(url).hostname or "")
            if landed in top and landed != registrable_domain(urlsplit(link).hostname or ""):
                skip("redirected to a well-known site")
                continue
            if len(text.strip()) < 40 or GONE.search(title + " " + text):
                skip("blank or taken down")
                continue
            raw = html.encode("utf-8", "replace")
            digest, address = hashlib.sha256(raw).hexdigest(), url.split("?")[0]
            if len(raw) > args.max_kb * 1024 or digest in seen or address in seen or len(rows) >= args.count:
                skip("too large or duplicate")
                continue
            seen.update((digest, address))
            name = f"{args.prefix}_{len(rows) + 1:05d}.html"
            rows.append({"filename": name, "label": "phishing", "source_url": url[:2048], "date": str(date.today()), "target": ""})
            (out / name).write_bytes(raw)
            if len(rows) % 25 == 0:
                print(f"  {len(rows)} saved; skipped {why}", flush=True)

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        ctx = await browser.new_context(accept_downloads=False, ignore_https_errors=True, permissions=[])
        await asyncio.gather(*(worker(ctx) for _ in range(args.workers)))
        await browser.close()

    with (out / "labels.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["filename", "label", "source_url", "date", "target"])
        w.writeheader()
        w.writerows(rows)
    print(f"done: {len(rows)} live phishing pages saved -> {out}/ ; skipped {why}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feed", action="append", required=True, help="text file of phishing links, one per line (repeatable)")
    ap.add_argument("--tranco", required=True, help="top-sites list, used to drop links that redirect away to a well-known site")
    ap.add_argument("--top", type=int, default=20000)
    ap.add_argument("--count", type=int, default=300)
    ap.add_argument("--max-tries", type=int, default=6000)
    ap.add_argument("--max-kb", type=int, default=2048)
    ap.add_argument("--workers", type=int, default=12)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--shuffle", action="store_true", help="shuffle each feed (default keeps its order, newest first)")
    ap.add_argument("--prefix", default="phishing_live")
    ap.add_argument("--out", default="live_phishing_sample")
    asyncio.run(collect(ap.parse_args()))


if __name__ == "__main__":
    main()
