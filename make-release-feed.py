#!/usr/bin/env python3
"""
Writes Sprong's Android release feed: which CVEs each monthly Android Security Bulletin fixes, at
which patch level, and which of them are exploited in the wild. It's to Android what SOFA's feed is
to Apple's releases, and the Android app compares a phone's security patch level with it.

Sources, both public:
  - OSV, Google's open vulnerability database, which publishes every Android Security Bulletin
    entry with its patch level: https://osv-vulnerabilities.storage.googleapis.com/Android/all.zip
  - CISA's Known Exploited Vulnerabilities catalog:
    https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

    python3 make-release-feed.py --out release-feed.json

Standard library only. .github/workflows/feed.yml runs it every day and publishes the result at
https://sprong-io.github.io/SprongApp/android/release-feed.json, where Sprong for Android reads it. It
stops, without writing anything, if the data looks wrong, so a bad day upstream never replaces a good
feed.
"""

import argparse
import datetime as dt
import io
import json
import re
import sys
import time
import urllib.request
import zipfile
from collections import defaultdict

OSV_ANDROID = "https://osv-vulnerabilities.storage.googleapis.com/Android/all.zip"
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MONTHS_KEPT = 24
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def fail(message):
    print(f"make-release-feed: {message}", file=sys.stderr)
    sys.exit(1)


def download(url, attempts=8):
    """The whole body, resuming after a dropped connection."""
    data = b""
    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(url, headers={"User-Agent": "Sprong release feed"})
        if data:
            request.add_header("Range", f"bytes={len(data)}-")
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                if data and response.status != 206:
                    data = b""  # The server ignored the range: start again.
                while True:
                    chunk = response.read(1 << 16)
                    if not chunk:
                        return data
                    data += chunk
        except OSError as error:
            print(f"  {url}: {error}, retrying ({attempt}/{attempts})", file=sys.stderr)
            time.sleep(min(30, 2 * attempt))
    fail(f"couldn't download {url}")


def bulletin_url(month, osv_urls):
    """Google's page for a bulletin. Google has moved them before (2026's are in a folder of their own),
    so each likely address is tried and the first that loads is kept."""
    candidates = [
        f"https://source.android.com/docs/security/bulletin/{month[:4]}/{month}-01",
        f"https://source.android.com/docs/security/bulletin/{month}-01",
        *sorted(osv_urls, key=osv_urls.get, reverse=True),
    ]
    for url in dict.fromkeys(candidates):
        try:
            request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Sprong release feed"})
            with urllib.request.urlopen(request, timeout=20) as response:
                if response.status == 200 and response.url.startswith("https://source.android.com/"):
                    return response.url
        except OSError:
            continue
    return None


def osv_entries(raw_zip):
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as archive:
        for name in archive.namelist():
            if name.endswith(".json"):
                try:
                    yield json.loads(archive.read(name))
                except ValueError:
                    continue


def major_versions(versions):
    """"16", "16-qpr2" and "17" count; "17-qpr2-next" (unreleased) and anything unreadable don't."""
    majors = set()
    for v in versions or []:
        if not isinstance(v, str) or v.endswith("-next"):
            continue
        m = re.match(r"^(\d+)", v)
        if m:
            majors.add(int(m.group(1)))
    return majors


def build(osv_zip, kev_json, today, check_links=True):
    exploited = {item.get("cveID") for item in kev_json.get("vulnerabilities", []) if item.get("cveID")}

    # CVE → its earliest patch level; month → bulletin details.
    patch_level = {}
    months = defaultdict(lambda: {"published": None, "urls": defaultdict(int), "versions": set(), "cves": set()})
    for entry in osv_entries(osv_zip):
        # ASB-A-…: the Android Security Bulletin. PUB-A-… (Pixel's own bulletin) only applies to Pixels.
        if not str(entry.get("id", "")).startswith("ASB-"):
            continue
        cves = [a for a in entry.get("aliases", []) if isinstance(a, str) and CVE.match(a)]
        if not cves:
            continue
        levels, versions = set(), set()
        for affected in entry.get("affected", []):
            spl = (affected.get("ecosystem_specific") or {}).get("spl")
            if isinstance(spl, str) and DAY.match(spl):
                levels.add(spl)
            versions |= major_versions(affected.get("versions"))
        if not levels:
            continue
        spl = min(levels)
        month = spl[:7]
        bulletin = months[month]
        bulletin["versions"] |= versions
        published = str(entry.get("published", ""))[:10]
        if DAY.match(published) and (bulletin["published"] is None or published < bulletin["published"]):
            bulletin["published"] = published
        for ref in entry.get("references", []):
            url = ref.get("url", "")
            if ref.get("type") == "ADVISORY" and url.startswith("https://source.android.com/"):
                bulletin["urls"][url] += 1
        for cve in cves:
            if cve not in patch_level or spl < patch_level[cve]:
                patch_level[cve] = spl
            bulletin["cves"].add(cve)

    current = today.strftime("%Y-%m")
    kept = sorted((m for m in months if m <= current), reverse=True)[:MONTHS_KEPT]
    if len(kept) < 6:
        fail(f"only {len(kept)} bulletins in OSV's data; expected at least 6")
    newest = dt.date.fromisoformat(kept[0] + "-01")
    if (today - newest).days > 75:
        fail(f"the newest bulletin is {kept[0]}, more than two months old")

    bulletins = []
    for month in kept:
        b = months[month]
        # A CVE fixed in an earlier month is listed under that month only.
        cves = sorted((c for c in b["cves"] if patch_level[c][:7] == month), key=lambda c: (c not in exploited, c))
        url = bulletin_url(month, b["urls"]) if check_links else None
        bulletins.append({
            "month": month,
            "published": b["published"] or month + "-01",
            **({"url": url} if url else {}),
            "cves": [{"id": c, "patchLevel": patch_level[c], "exploited": c in exploited} for c in cves],
        })

    # The Android versions the newest two bulletins still patch.
    supported = set()
    for month in kept[:2]:
        supported |= months[month]["versions"]
    if not supported:
        fail("couldn't tell which Android versions the newest bulletins patch")

    return {
        "feedVersion": 1,
        "generated": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "sources": [OSV_ANDROID, CISA_KEV],
        "supportedVersions": sorted(supported),
        "bulletins": bulletins,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--out", required=True, help="where to write the feed")
    parser.add_argument("--osv-zip", help="a local copy of OSV's Android all.zip, instead of downloading it")
    parser.add_argument("--kev", help="a local copy of CISA's catalog, instead of downloading it")
    args = parser.parse_args()

    osv_zip = open(args.osv_zip, "rb").read() if args.osv_zip else download(OSV_ANDROID)
    kev = json.load(open(args.kev)) if args.kev else json.loads(download(CISA_KEV))
    feed = build(osv_zip, kev, dt.date.today())

    with open(args.out, "w") as out:
        json.dump(feed, out, separators=(",", ":"), ensure_ascii=False)
        out.write("\n")
    total = sum(len(b["cves"]) for b in feed["bulletins"])
    hot = sum(c["exploited"] for b in feed["bulletins"] for c in b["cves"])
    print(f"{args.out}: {len(feed['bulletins'])} bulletins, {feed['bulletins'][0]['month']} newest, "
          f"{total} CVEs, {hot} exploited, Android {', '.join(map(str, feed['supportedVersions']))} supported")


if __name__ == "__main__":
    main()
