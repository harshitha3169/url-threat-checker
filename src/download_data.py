"""
Download public malicious and benign URL feeds and build data/urls.csv.

Safety note: This script only downloads the feed files and reads them as text.
It NEVER opens, visits, or sends requests to any URL inside the dataset.
"""

import csv
import io
import os
import random
import urllib.error
import urllib.parse
import urllib.request
import zipfile

# Output file path (relative to project root)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
OUTPUT_CSV = os.path.join(DATA_DIR, "urls.csv")

# Maximum number of URLs per class (50,000 malicious + 50,000 benign = 100,000 total)
MAX_PER_CLASS = 50_000

# Normal browser-like User-Agent and timeout so servers don't block or hang
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) URLThreatChecker/1.0"
}
TIMEOUT_SECONDS = 30

# Public malicious URL feeds (tried in order until we reach MAX_PER_CLASS)
# Note: URLhaus now requires a free Auth-Key from https://auth.abuse.ch/
URLHAUS_KEY = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
MALICIOUS_FEEDS = [
    (
        "URLhaus (recent CSV)",
        f"https://urlhaus-api.abuse.ch/v2/files/exports/{URLHAUS_KEY}/recent.csv"
        if URLHAUS_KEY
        else "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "urlhaus_csv",
    ),
    (
        "URLhaus (online text)",
        f"https://urlhaus-api.abuse.ch/v2/files/exports/{URLHAUS_KEY}/online.txt"
        if URLHAUS_KEY
        else "https://urlhaus.abuse.ch/downloads/text_online/",
        "text",
    ),
    ("OpenPhish (community)", "https://openphish.com/feed.txt", "text"),
    ("PhishTank (online-valid)", "http://data.phishtank.com/data/online-valid.csv", "phishtank_csv"),
]

# Public benign domains feed
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"


def download_bytes(url: str) -> bytes:
    """Download raw bytes from a feed URL with a User-Agent header and timeout."""
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
        return resp.read()


def looks_like_html(raw: bytes) -> bool:
    """Check if the downloaded bytes look like an HTML error page instead of data."""
    sample = raw[:512].lstrip().lower()
    return (
        sample.startswith(b"<!doctype html")
        or sample.startswith(b"<html")
        or b"<head>" in sample
        or b"<title>" in sample
    )


def maybe_unzip_text(raw: bytes) -> str:
    """If raw bytes are a ZIP archive, extract the first file; otherwise decode as UTF-8."""
    if raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            if not names:
                raise ValueError("ZIP archive is empty.")
            with zf.open(names[0]) as f:
                raw = f.read()
    if looks_like_html(raw):
        raise ValueError("Received an HTML page instead of expected feed data.")
    return raw.decode("utf-8", errors="replace")


def parse_urlhaus_csv(text: str) -> list[str]:
    """Extract URLs from URLhaus CSV format (skips '#' comment lines)."""
    urls = []
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    reader = csv.reader(lines)
    for row in reader:
        # URLhaus CSV columns: id, dateadded, url, url_status, ...
        if len(row) >= 3:
            candidate = row[2].strip()
            if candidate.startswith(("http://", "https://")):
                urls.append(candidate)
    return urls


def parse_phishtank_csv(text: str) -> list[str]:
    """Extract URLs from PhishTank CSV format."""
    urls = []
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        candidate = (row.get("url") or "").strip()
        if candidate.startswith(("http://", "https://")):
            urls.append(candidate)
    return urls


def parse_text_feed(text: str) -> list[str]:
    """Extract one URL per line from a plain-text feed (skips '#' comments)."""
    urls = []
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        if candidate.startswith(("http://", "https://")):
            urls.append(candidate)
    return urls


def fetch_malicious_urls() -> tuple[list[str], dict[str, int]]:
    """Try public malicious feeds in order until we collect enough unique URLs."""
    collected: list[str] = []
    seen: set[str] = set()
    source_counts: dict[str, int] = {}

    for name, feed_url, fmt in MALICIOUS_FEEDS:
        if len(collected) >= MAX_PER_CLASS:
            break
        print(f"Downloading malicious feed: {name} ...")
        try:
            raw = download_bytes(feed_url)
            text = maybe_unzip_text(raw)

            if fmt == "urlhaus_csv":
                parsed = parse_urlhaus_csv(text)
            elif fmt == "phishtank_csv":
                parsed = parse_phishtank_csv(text)
            else:
                parsed = parse_text_feed(text)

            if not parsed:
                print(f"  Warning: {name} returned 0 valid URLs.")
                source_counts[name] = 0
                continue

            added = 0
            for u in parsed:
                if u not in seen:
                    seen.add(u)
                    collected.append(u)
                    added += 1
            source_counts[name] = added
            print(f"  Loaded {added} unique URLs from {name} (total so far: {len(collected)}).")
        except urllib.error.HTTPError as exc:
            print(f"  Failed {name}: HTTP {exc.code} ({exc.reason}).")
            if "URLhaus" in name and exc.code in (401, 403, 410):
                print(
                    "  Note: URLhaus now requires a free Auth-Key. "
                    "Get one at https://auth.abuse.ch/ and set URLHAUS_AUTH_KEY before running."
                )
            source_counts[name] = 0
        except Exception as exc:
            print(f"  Failed {name}: {exc}")
            source_counts[name] = 0

    return collected, source_counts


def fetch_benign_urls(target_count: int) -> tuple[list[str], int]:
    """Download Tranco top-1m ZIP, extract domains, and turn each into https://domain."""
    print("Downloading benign feed: Tranco Top 1M ...")
    raw = download_bytes(TRANCO_URL)
    text = maybe_unzip_text(raw)

    urls: list[str] = []
    seen: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or "," not in line:
            continue
        _, domain = line.split(",", 1)
        domain = domain.strip().lower()
        if not domain or "." not in domain:
            continue
        url = f"https://{domain}"
        if url not in seen:
            seen.add(url)
            urls.append(url)
        # Fetch a small buffer above target_count in case of collisions with malicious set
        if len(urls) >= target_count + 1000:
            break

    print(f"  Loaded {len(urls)} benign URLs from Tranco.")
    return urls, len(urls)


def has_non_empty_path(url: str) -> bool:
    """Return True if the URL has a path beyond empty or '/'."""
    try:
        path = urllib.parse.urlsplit(url).path
        return path not in ("", "/")
    except ValueError:
        return False


def main() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)

    malicious_raw, mal_sources = fetch_malicious_urls()
    if not malicious_raw:
        raise RuntimeError(
            "All malicious feeds failed. Please check your internet connection or feed URLs."
        )

    benign_raw, tranco_count = fetch_benign_urls(MAX_PER_CLASS)
    if not benign_raw:
        raise RuntimeError("Failed to load benign URLs from Tranco.")

    # Clean whitespace and remove empty strings
    mal_set = {u.strip() for u in malicious_raw if u and u.strip()}
    ben_set = {u.strip() for u in benign_raw if u and u.strip()}

    # Drop any URL that appears in both classes
    overlap = mal_set & ben_set
    if overlap:
        print(f"Dropping {len(overlap)} URLs that appeared in both classes.")
        mal_set -= overlap
        ben_set -= overlap

    mal_list = sorted(mal_set)
    ben_list = sorted(ben_set)

    # Balance both classes to the exact same size, up to MAX_PER_CLASS
    n_per_class = min(len(mal_list), len(ben_list), MAX_PER_CLASS)
    random.seed(42)
    mal_sampled = random.sample(mal_list, n_per_class)
    ben_sampled = random.sample(ben_list, n_per_class)

    # Combine and shuffle rows
    rows = [(u, 1) for u in mal_sampled] + [(u, 0) for u in ben_sampled]
    random.shuffle(rows)

    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(rows)

    print("\n--- Download Summary ---")
    for src, count in mal_sources.items():
        print(f"  Malicious source '{src}': {count} URLs")
    print(f"  Benign source 'Tranco Top 1M': {tranco_count} URLs loaded")
    print(f"Saved dataset to: {OUTPUT_CSV}")
    print(f"Final class counts -> Malicious (1): {n_per_class}, Benign (0): {n_per_class}")

    # Check the "has a path" limitation
    mal_with_path = sum(1 for u in mal_sampled if has_non_empty_path(u))
    ben_with_path = sum(1 for u in ben_sampled if has_non_empty_path(u))
    print("\n--- Dataset Check: Non-empty URL Path Share ---")
    print(f"  Malicious URLs with a path: {mal_with_path}/{n_per_class} ({mal_with_path / n_per_class:.1%})")
    print(f"  Benign URLs with a path:    {ben_with_path}/{n_per_class} ({ben_with_path / n_per_class:.1%})")

    print("\n--- 5 Sample Malicious Rows (label=1) ---")
    for u in mal_sampled[:5]:
        print(f"  1 | {u}")

    print("\n--- 5 Sample Benign Rows (label=0) ---")
    for u in ben_sampled[:5]:
        print(f"  0 | {u}")


if __name__ == "__main__":
    main()
