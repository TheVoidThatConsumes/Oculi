"""GeoIP database fetching for Ocelli.

Explicit, opt-in fetch (never automatic — offline-first). Downloads the free
DB-IP "country lite" MMDB (CC BY 4.0, no licence key) which the ``geoip2``
reader can consume for offline enrichment. After fetching, point
``enrichment.geoip_db`` at the saved file (or leave it at the default path that
``ocelli init`` writes).
"""
from __future__ import annotations

import datetime
import gzip
import shutil
import sys
import urllib.error
import urllib.request
from pathlib import Path

# Free, no-key country MMDB (CC BY 4.0). Alternative mirrors can be passed --url.
DBIP_BASE = "https://download.db-ip.com/free/dbip-country-lite-"


def candidate_urls() -> list[str]:
    """DB-IP publishes dated monthly files (no 'latest' alias). Try this month,
    then the previous two, so a fetch works across month boundaries."""
    now = datetime.date.today()
    urls = []
    for back in range(0, 3):
        y, m = now.year, now.month - back
        while m <= 0:
            m += 12
            y -= 1
        urls.append(f"{DBIP_BASE}{y:04d}-{m:02d}.mmdb.gz")
    return urls


DBIP_COUNTRY_URL = DBIP_BASE + datetime.date.today().strftime("%Y-%m") + ".mmdb.gz"
_UA = "Mozilla/5.0 (X11; Linux x86_64) Ocelli/geoip"


def fetch(url: str | None = None, out: str | Path | None = None,
          config_dir: str | Path | None = None) -> Path:
    from .init import default_config_dir

    config_dir = Path(config_dir) if config_dir else default_config_dir()
    config_dir.mkdir(parents=True, exist_ok=True)
    out = Path(out) if out else config_dir / "GeoLite2-Country.mmdb"
    tmp = out.with_suffix(out.suffix + ".gz")

    urls = [url] if url else candidate_urls()
    last_err = None
    for u in urls:
        try:
            print(f"fetching {u}", file=sys.stderr)
            req = urllib.request.Request(u, headers={"User-Agent": _UA})
            with urllib.request.urlopen(req, timeout=180) as resp, tmp.open("wb") as f:
                shutil.copyfileobj(resp, f)
            last_err = None
            break
        except (urllib.error.URLError, urllib.error.HTTPError, OSError) as exc:
            last_err = exc
    if last_err is not None:
        raise last_err

    # gzip-compressed MMDB
    try:
        with gzip.open(tmp, "rb") as gz, out.open("wb") as o:
            shutil.copyfileobj(gz, o)
    except OSError:
        # already uncompressed
        shutil.move(str(tmp), str(out))
    finally:
        tmp.unlink(missing_ok=True)

    return out
