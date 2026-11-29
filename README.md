# Sprong's Android release feed

Which known vulnerabilities each monthly [Android Security Bulletin](https://source.android.com/docs/security/bulletin)
fixes, at which patch level, and which of them are exploited in the wild. Sprong for Android compares
a phone's security patch level with it, as Sprong for iPhone does with Apple's releases using
[SOFA](https://sofa.macadmins.io).

**Feed:** https://sprong-io.github.io/SprongApp/android/release-feed.json

It's built every day from two public sources:

- [OSV](https://osv.dev), Google's open vulnerability database, which publishes every Android
  Security Bulletin entry with its patch level.
- [CISA's Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

[make-release-feed.py](make-release-feed.py) does the work, using only Python's standard library.
It stops without publishing anything if the data looks wrong, so a bad day upstream never replaces
a good feed. [.github/workflows/feed.yml](.github/workflows/feed.yml) runs it every day, publishes
it with GitHub Pages, and keeps a copy in [SprongApp/android](SprongApp/android) whenever it
changes.

```bash
python3 make-release-feed.py --out release-feed.json
```

## Format

```json
{
  "feedVersion": 1,
  "generated": "2026-11-29T05:17:00Z",
  "sources": ["…"],
  "supportedVersions": [14, 15, 16, 17],
  "bulletins": [
    {
      "month": "2026-11",
      "published": "2026-11-01",
      "url": "https://source.android.com/docs/security/bulletin/2026/2026-11-01",
      "cves": [{ "id": "CVE-2026-…", "patchLevel": "2026-11-05", "exploited": false }]
    }
  ]
}
```

- `bulletins`: the last 24 months, newest first. Google skips months with nothing to fix.
- `patchLevel`: the 1st of the month for Android itself; the 5th adds the kernel and chip makers' parts.
- `supportedVersions`: the Android versions the newest two bulletins still patch.
- `url`: Google's page for the bulletin, checked to load when the feed was built.
- Pixel's own bulletin isn't included: its fixes only apply to Pixels.
