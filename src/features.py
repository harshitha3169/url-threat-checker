"""
Extract simple numeric (lexical) features from a URL string.

This module only inspects the URL text itself. It never makes network requests.
"""

import ipaddress
import urllib.parse

# Words commonly used in phishing URLs to trick users
SUSPICIOUS_WORDS = ("login", "verify", "secure", "account", "update", "bank")

# Exact feature order expected by the trained scikit-learn model
FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "num_special_chars",
    "is_ip_host",
    "has_at_symbol",
    "num_subdomains",
    "uses_https",
    "has_suspicious_word",
]


def _parse_url(url: str) -> urllib.parse.SplitResult:
    """Parse a URL safely; prepend http:// if the scheme is missing so hostname works."""
    cleaned = url.strip()
    if "://" not in cleaned:
        return urllib.parse.urlsplit(f"http://{cleaned}")
    return urllib.parse.urlsplit(cleaned)


def _is_ip_address(hostname: str) -> bool:
    """Return True if the hostname is an IPv4 or IPv6 address."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def find_suspicious_words(url: str) -> list[str]:
    """Return any suspicious keywords found in the URL (case-insensitive)."""
    lowered = url.lower()
    return [word for word in SUSPICIOUS_WORDS if word in lowered]


def extract_features(url: str) -> dict[str, int]:
    """Turn a single URL string into a dictionary of numeric lexical features."""
    url = url.strip()
    parsed = _parse_url(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""

    is_ip = _is_ip_address(hostname)

    # Estimate subdomain count (e.g. a.b.example.com -> 4 parts -> 2 subdomains)
    if is_ip or not hostname:
        num_subdomains = 0
    else:
        parts = [p for p in hostname.split(".") if p]
        num_subdomains = max(0, len(parts) - 2)

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(ch.isdigit() for ch in url),
        "num_special_chars": sum(not ch.isalnum() for ch in url),
        "is_ip_host": int(is_ip),
        "has_at_symbol": int("@" in url),
        "num_subdomains": num_subdomains,
        "uses_https": int(url.lower().startswith("https://")),
        "has_suspicious_word": int(len(find_suspicious_words(url)) > 0),
    }


def extract_feature_vector(url: str) -> list[int]:
    """Return feature values as an ordered list matching FEATURE_NAMES."""
    feats = extract_features(url)
    return [feats[name] for name in FEATURE_NAMES]


def format_features_for_ui(url: str, feats: dict[str, int]) -> list[dict]:
    """Convert raw numeric features into readable rows with risk highlights for the UI."""
    matched_words = find_suspicious_words(url)
    word_detail = f"Yes ({', '.join(matched_words)})" if matched_words else "No"

    def risk_level(name: str, val: int) -> str:
        """Classify a feature value as 'high', 'medium', or 'normal' risk."""
        if name == "is_ip_host" and val == 1:
            return "high"
        if name == "has_at_symbol" and val == 1:
            return "high"
        if name == "has_suspicious_word" and val == 1:
            return "high"
        if name == "uses_https" and val == 0:
            return "medium"
        if name == "num_subdomains" and val >= 3:
            return "high"
        if name == "num_subdomains" and val == 2:
            return "medium"
        if name == "url_length" and val > 75:
            return "medium"
        if name == "num_hyphens" and val >= 3:
            return "medium"
        if name == "num_dots" and val >= 4:
            return "medium"
        if name == "num_digits" and val >= 6:
            return "medium"
        return "normal"

    labels = {
        "url_length": ("Total URL length", f"{feats['url_length']} chars"),
        "hostname_length": ("Hostname length", f"{feats['hostname_length']} chars"),
        "path_length": ("Path length", f"{feats['path_length']} chars"),
        "num_dots": ("Number of dots (.)", str(feats["num_dots"])),
        "num_hyphens": ("Number of hyphens (-)", str(feats["num_hyphens"])),
        "num_digits": ("Number of digits", str(feats["num_digits"])),
        "num_special_chars": ("Special characters", str(feats["num_special_chars"])),
        "is_ip_host": ("Uses IP address as host", "Yes" if feats["is_ip_host"] else "No"),
        "has_at_symbol": ("Contains '@' symbol", "Yes" if feats["has_at_symbol"] else "No"),
        "num_subdomains": ("Subdomain count", str(feats["num_subdomains"])),
        "uses_https": ("Uses HTTPS", "Yes" if feats["uses_https"] else "No"),
        "has_suspicious_word": ("Suspicious keywords", word_detail),
    }

    rows = []
    for name in FEATURE_NAMES:
        label, display = labels[name]
        val = feats[name]
        rows.append(
            {
                "key": name,
                "label": label,
                "value": val,
                "display": display,
                "risk": risk_level(name, val),
            }
        )
    return rows


def build_explanation(url: str, feats: dict[str, int], is_malicious: bool) -> str:
    """Create a plain-language one-sentence explanation for the prediction."""
    reasons = []
    if feats["is_ip_host"]:
        reasons.append("uses an IP address instead of a domain name")
    if feats["has_at_symbol"]:
        reasons.append("contains an '@' symbol")
    matched = find_suspicious_words(url)
    if matched:
        quoted = ", ".join(f"'{w}'" for w in matched[:3])
        reasons.append(f"has suspicious keyword(s) ({quoted})")
    if feats["num_subdomains"] >= 3:
        reasons.append(f"has {feats['num_subdomains']} subdomains")
    if not feats["uses_https"]:
        reasons.append("does not use HTTPS")
    if feats["url_length"] > 75:
        reasons.append("is unusually long")
    if feats["num_hyphens"] >= 3:
        reasons.append("contains many hyphens")

    if is_malicious:
        if reasons:
            if len(reasons) == 1:
                joined = reasons[0]
            else:
                joined = ", ".join(reasons[:-1]) + f" and {reasons[-1]}"
            return f"This URL looks suspicious because it {joined}."
        return "This URL looks suspicious based on its overall structure and character patterns."

    # Benign explanation
    if reasons:
        return (
            f"This URL appears benign overall, though note it {reasons[0]}."
        )
    return "This URL appears benign with a clean domain structure and no obvious phishing cues."
