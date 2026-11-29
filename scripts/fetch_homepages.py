from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import io
import urllib.request
import zipfile
from datetime import date
from pathlib import Path

TRANCO = "https://tranco-list.eu/top-1m.csv.zip"


def load_domains(cache):
    if not cache.exists():
        with urllib.request.urlopen(TRANCO, timeout=120) as res:  # noqa: S310
            archive = zipfile.ZipFile(io.BytesIO(res.read()))
        cache.write_bytes(archive.read("top-1m.csv"))
    return [line.split(",")[1].strip() for line in cache.read_text(encoding="utf-8").splitlines() if "," in line]


async def collect(args):
    from playwright.async_api import async_playwright

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    domains = load_domains(out.parent / "tranco-top-1m.csv")
    jobs = iter(domains[args.start::args.step])
    rows, seen, tried = [], set(), 0

    async def worker(ctx):
        nonlocal tried
        while len(rows) < args.count:
            domain = next(jobs, None)
            if domain is None:
                return
            tried += 1
            html = url = None
            for path in args.paths.split(","):
                page = await ctx.new_page()
                try:
                    res = await page.goto(f"https://{domain}{path}", wait_until="domcontentloaded", timeout=args.timeout * 1000)
                    if res and res.status < 400:
                        await page.wait_for_timeout(1500)
                        if not args.require_password or await page.locator("input[type=password]").count():
                            html, url = await page.content(), page.url
                except Exception:  # noqa: S110
                    pass
                finally:
                    await page.close()
                if html:
                    break
            if not html:
                continue
            raw = html.encode("utf-8", "replace")
            digest = hashlib.sha256(raw).hexdigest()
            if not url.startswith("http") or len(raw) > args.max_kb * 1024 or digest in seen or len(rows) >= args.count:
                continue
            seen.add(digest)
            name = f"{args.prefix}_{len(rows) + 1:05d}.html"
            rows.append({"filename": name, "label": "benign", "source_url": url[:2048], "date": str(date.today()), "target": ""})
            (out / name).write_bytes(raw)
            if len(rows) % 100 == 0:
                print(f"  {len(rows)} saved after {tried} sites tried", flush=True)

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        ctx = await browser.new_context(accept_downloads=False, ignore_https_errors=False)
        await asyncio.gather(*(worker(ctx) for _ in range(args.workers)))
        await browser.close()

    with (out / "labels.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["filename", "label", "source_url", "date", "target"])
        w.writeheader()
        w.writerows(rows)
    print(f"done: {len(rows)} home pages saved after {tried} sites tried -> {out}/")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=1000, help="home pages to save")
    ap.add_argument("--start", type=int, default=0, help="first rank to use (0 = the top site)")
    ap.add_argument("--step", type=int, default=3, help="take every Nth site; use another --start for an unseen set")
    ap.add_argument("--max-kb", type=int, default=2048, help="skip pages larger than this")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--paths", default="/", help="comma-separated paths to try on each site, first usable one wins")
    ap.add_argument("--require-password", action="store_true", help="keep only pages with a password box (real sign-in pages)")
    ap.add_argument("--timeout", type=int, default=20, help="seconds to wait for a page")
    ap.add_argument("--prefix", default="benign_home")
    ap.add_argument("--out", default="homepages_sample")
    asyncio.run(collect(ap.parse_args()))


if __name__ == "__main__":
    main()
