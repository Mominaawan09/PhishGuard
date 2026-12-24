"""PhishGuard detection logic. Only the URL TEXT is analysed; no website is opened."""
import ipaddress
from urllib.parse import urlparse

KEYWORDS = ["login", "verify", "secure", "account", "update", "bank"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly"]
# Endings made of two parts, e.g. uow.edu.pk
TWO_PART_ENDINGS = ["com.pk", "edu.pk", "gov.pk", "org.pk", "net.pk", "co.uk", "ac.uk", "com.au"]


def validate_url(url):
    """Return (parsed_url, assumed_https). Raise ValueError if the input is not a URL."""
    url = url.strip()
    if not url:
        raise ValueError("Please enter a URL.")
    if len(url) > 2048:
        raise ValueError("URL is too long (maximum 2048 characters).")
    if any(ch.isspace() for ch in url):
        raise ValueError("A URL cannot contain spaces.")

    assumed_https = "://" not in url
    if assumed_https:
        url = "https://" + url

    try:
        parsed = urlparse(url)
        parsed.port  # raises ValueError for a bad port such as :abc
    except ValueError:
        raise ValueError("This URL is not written correctly.")

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs are supported.")
    host = parsed.hostname
    if not host or ("." not in host and not is_ip(host) and host != "localhost" and not host.isdigit()):
        raise ValueError("Please enter a valid domain, such as example.com")
    return parsed, assumed_https


def is_ip(host):
    """True if the host is an IP address instead of a name."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def count_subdomains(host):
    """mail.google.com has 1 subdomain (mail)."""
    parts = host.rstrip(".").split(".")
    ending = ".".join(parts[-2:])
    main_parts = 3 if ending in TWO_PART_ENDINGS else 2
    return max(len(parts) - main_parts, 0)


def analyze_url(url):
    """Apply every rule, add up the points and return a result dictionary."""
    parsed, assumed_https = validate_url(url)
    full_url = parsed.geturl()
    host = parsed.hostname.rstrip(".")
    ip_host = is_ip(host) or host.isdigit()
    reasons = []

    def add(points, text):
        reasons.append({"points": points, "text": text})

    if ip_host:
        add(35, "Uses an IP address instead of a domain name.")
    if "@" in parsed.netloc:
        add(30, "Has an '@' symbol, which can hide the real destination.")
    if not host.isascii() or any(label.startswith("xn--") for label in host.split(".")):
        add(25, "Domain uses special (punycode) characters that can imitate other letters.")
    if parsed.scheme != "https":
        add(20, "Does not use HTTPS, so data is not encrypted.")
    if host.removeprefix("www.") in SHORTENERS:
        add(20, "Uses a URL shortener, so the real destination is hidden.")

    found = [word for word in KEYWORDS if word in full_url.lower()]
    if found:
        add(min(len(found) * 10, 30), "Contains suspicious keywords: " + ", ".join(found))

    subdomains = 0 if ip_host else count_subdomains(host)
    if subdomains > 2:
        add(15, f"Has too many subdomains ({subdomains}).")
    if len(full_url) > 75:
        add(15, f"URL is unusually long ({len(full_url)} characters).")

    hyphens = sum(label.count("-") for label in host.split(".") if not label.startswith("xn--"))
    if hyphens >= 2:
        add(10, f"Domain name has {hyphens} hyphens.")

    score = min(sum(r["points"] for r in reasons), 100)
    if score >= 60:
        status = "High Risk"
    elif score >= 30:
        status = "Suspicious"
    else:
        status = "Safe"

    return {
        "url": full_url,
        "score": score,
        "status": status,
        "reasons": reasons,
        "analysis": {
            "Protocol": parsed.scheme.upper() + (" (assumed, you did not type it)" if assumed_https else ""),
            "Host": host,
            "Path": parsed.path or "/",
            "URL length": len(full_url),
            "Subdomains": subdomains,
            "IP address used": "Yes" if ip_host else "No",
        },
    }
