#!/usr/bin/env python3
"""
url_checker.py - A command-line tool for detecting suspicious URLs.

Checks for:
  - HTTPS usage
  - Random-looking or unusually long domains
  - Suspicious keywords in the URL
  - Known malicious URLs (blocklist)
  - Misleading subdomains
  - Excessive subdomains
  - IP addresses used as hostnames
  - Suspicious file extensions
"""

import re
import sys
import math
import argparse
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Small blocklist of known malicious / phishing URLs (demo purposes).
# In production you would pull from a threat-intelligence feed.
# ---------------------------------------------------------------------------
KNOWN_MALICIOUS = {
    "http://malware-site.com/payload.exe",
    "http://phishing-login.net/bank/verify",
    "http://free-iphone-giveaway.ru/claim",
    "http://update-your-account.info/login",
    "http://secure-paypal-login.com/verify",
}

# ---------------------------------------------------------------------------
# Keywords that frequently appear in phishing / malware URLs.
# ---------------------------------------------------------------------------
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "confirm", "password", "credential", "paypal",
    "apple", "microsoft", "google", "amazon", "netflix",
    "free", "giveaway", "prize", "winner", "claim", "lucky",
    "support", "helpdesk", "authenticate",
]

# ---------------------------------------------------------------------------
# File extensions that are commonly associated with malware downloads.
# ---------------------------------------------------------------------------
DANGEROUS_EXTENSIONS = [
    ".exe", ".bat", ".cmd", ".msi", ".scr", ".vbs",
    ".js", ".jar", ".ps1", ".sh", ".dmg", ".apk",
]

# ---------------------------------------------------------------------------
# Scoring thresholds
# ---------------------------------------------------------------------------
SCORE_SAFE      = 0   # No issues found
SCORE_WARNING   = 2   # Low-level concern
SCORE_DANGER    = 5   # Likely suspicious


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def shannon_entropy(text: str) -> float:
    """
    Calculate the Shannon entropy of a string.
    High entropy (> ~3.5) suggests randomly generated text,
    which is a common trait of algorithmically generated domain names.
    """
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length)
                for count in freq.values())


def is_ip_address(hostname: str) -> bool:
    """Return True if the hostname is a raw IPv4 or IPv6 address."""
    ipv4 = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname)
    # Rough IPv6 check – looks for colons
    ipv6 = ":" in hostname
    return bool(ipv4 or ipv6)


def count_subdomains(hostname: str) -> int:
    """
    Count the number of subdomain labels.
    e.g. 'login.paypal.account.evil.com' → 3 subdomains (excluding TLD + second-level).
    """
    parts = hostname.split(".")
    # Subtract the registered domain (second-level + TLD = 2 parts)
    return max(len(parts) - 2, 0)


# ---------------------------------------------------------------------------
# Main analysis function
# ---------------------------------------------------------------------------

def analyze_url(url: str) -> dict:
    """
    Analyze a URL for suspicious characteristics.

    Returns a dict with:
        score    (int)  – cumulative risk score
        flags    (list) – human-readable warning messages
        verdict  (str)  – 'SAFE', 'WARNING', or 'DANGER'
    """
    flags = []
    score = 0

    # --- 1. Parse the URL ---------------------------------------------------
    parsed = urlparse(url)

    # urlparse needs a scheme to work properly; add a temporary one if missing
    if not parsed.scheme:
        parsed = urlparse("http://" + url)

    scheme   = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    path     = parsed.path.lower()
    query    = parsed.query.lower()
    full_url = url.lower()

    # --- 2. Blocklist check -------------------------------------------------
    if url in KNOWN_MALICIOUS:
        flags.append("BLOCKLIST: URL is on the known malicious URL list.")
        score += 10  # Instant danger

    # --- 3. HTTPS check -----------------------------------------------------
    if scheme != "https":
        flags.append(
            f"NO HTTPS: The URL uses '{scheme}://' instead of 'https://'. "
            "Data sent over this connection is NOT encrypted."
        )
        score += 2

    # --- 4. IP address as hostname ------------------------------------------
    if hostname and is_ip_address(hostname):
        flags.append(
            f"IP HOSTNAME: The domain is a raw IP address ({hostname}). "
            "Legitimate services almost always use a named domain."
        )
        score += 3

    # --- 5. Excessive subdomain depth ---------------------------------------
    subdomain_count = count_subdomains(hostname)
    if subdomain_count >= 3:
        flags.append(
            f"DEEP SUBDOMAINS: The hostname has {subdomain_count} subdomain levels "
            f"({hostname}). Phishing sites often mimic brands using subdomains "
            "(e.g. paypal.com.evil.net)."
        )
        score += 2

    # --- 6. Misleading brand in subdomain -----------------------------------
    # Warn when a well-known brand name appears anywhere to the *left* of the
    # registered domain (i.e. in a subdomain rather than as the actual domain).
    known_brands = [
        "paypal", "apple", "microsoft", "google", "amazon",
        "netflix", "facebook", "instagram", "twitter",
    ]
    parts = hostname.split(".")
    # Registered domain = last two parts (rough heuristic)
    subdomains_only = ".".join(parts[:-2]) if len(parts) > 2 else ""
    for brand in known_brands:
        if brand in subdomains_only:
            flags.append(
                f"BRAND SPOOFING: '{brand}' appears in a subdomain of '{hostname}'. "
                "This is a classic phishing technique."
            )
            score += 4
            break  # One brand warning is enough

    # --- 7. Suspicious keywords in the URL ----------------------------------
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_url]
    if matched_keywords:
        flags.append(
            f"SUSPICIOUS KEYWORDS: The URL contains potentially deceptive "
            f"keywords: {', '.join(matched_keywords)}."
        )
        score += min(len(matched_keywords), 3)  # Cap contribution at 3

    # --- 8. Dangerous file extension ----------------------------------------
    for ext in DANGEROUS_EXTENSIONS:
        if path.endswith(ext):
            flags.append(
                f"DANGEROUS EXTENSION: The URL points to a '{ext}' file, "
                "which is commonly used to distribute malware."
            )
            score += 3
            break

    # --- 9. High-entropy domain (random-looking) ----------------------------
    # Strip TLD and analyze the second-level domain name for randomness.
    sld = parts[-2] if len(parts) >= 2 else hostname  # second-level domain
    entropy = shannon_entropy(sld)
    if len(sld) > 6 and entropy > 3.5:
        flags.append(
            f"RANDOM DOMAIN: '{sld}' has high character entropy ({entropy:.2f}), "
            "suggesting it may be algorithmically generated (DGA domain)."
        )
        score += 3

    # --- 10. Unusually long URL ---------------------------------------------
    if len(url) > 100:
        flags.append(
            f"LONG URL: The URL is {len(url)} characters long. "
            "Very long URLs are often used to obscure the true destination."
        )
        score += 1

    # --- 11. Presence of '@' in URL -----------------------------------------
    # Browsers interpret everything before '@' as credentials and ignore it,
    # so http://paypal.com@evil.com actually takes you to evil.com.
    if "@" in (parsed.netloc or ""):
        flags.append(
            "AT-SIGN TRICK: The URL contains '@' in the host part. "
            "Everything before '@' is ignored by browsers — this is a classic trick "
            "to make URLs look legitimate."
        )
        score += 5

    # --- 12. Encoded characters in path / query -----------------------------
    encoded_count = full_url.count("%")
    if encoded_count >= 3:
        flags.append(
            f"HEAVY ENCODING: The URL contains {encoded_count} percent-encoded "
            "characters, which can be used to hide malicious content from filters."
        )
        score += 2

    # --- Determine verdict --------------------------------------------------
    if score >= SCORE_DANGER:
        verdict = "DANGER"
    elif score >= SCORE_WARNING:
        verdict = "WARNING"
    else:
        verdict = "SAFE"

    return {"score": score, "flags": flags, "verdict": verdict}


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

COLORS = {
    "reset":  "\033[0m",
    "bold":   "\033[1m",
    "red":    "\033[91m",
    "yellow": "\033[93m",
    "green":  "\033[92m",
    "cyan":   "\033[96m",
    "gray":   "\033[90m",
}


def colorize(text: str, *styles: str) -> str:
    """Wrap text in ANSI color codes (skipped if stdout is not a TTY)."""
    if not sys.stdout.isatty():
        return text
    codes = "".join(COLORS.get(s, "") for s in styles)
    return f"{codes}{text}{COLORS['reset']}"


def print_banner():
    banner = r"""
  _   _ ____  _        ____ _               _
 | | | |  _ \| |      / ___| |__   ___  ___| | _____ _ __
 | | | | |_) | |     | |   | '_ \ / _ \/ __| |/ / _ \ '__|
 | |_| |  _ <| |___  | |___| | | |  __/ (__|   <  __/ |
  \___/|_| \_\_____|  \____|_| |_|\___|\___|_|\_\___|_|
"""
    print(colorize(banner, "cyan", "bold"))
    print(colorize("  Suspicious URL Detector — stay safe online\n", "gray"))


def print_result(url: str, result: dict):
    """Pretty-print the analysis result for a single URL."""
    verdict  = result["verdict"]
    score    = result["score"]
    flags    = result["flags"]

    # Choose color and icon based on verdict
    if verdict == "DANGER":
        color = "red"
        icon  = "[!] DANGER"
    elif verdict == "WARNING":
        color = "yellow"
        icon  = "[~] WARNING"
    else:
        color = "green"
        icon  = "[✓] SAFE"

    print(colorize("─" * 60, "gray"))
    print(f"  URL     : {colorize(url, 'bold')}")
    print(f"  Verdict : {colorize(icon, color, 'bold')}")
    print(f"  Score   : {colorize(str(score), color)}  "
          f"{colorize('(higher = more suspicious)', 'gray')}")

    if flags:
        print(f"\n  {colorize('Issues found:', 'bold')}")
        for flag in flags:
            # Split the flag into a short label and description
            if ":" in flag:
                label, _, detail = flag.partition(":")
                print(f"    {colorize('▸ ' + label + ':', color, 'bold')} {detail.strip()}")
            else:
                print(f"    {colorize('▸', color)} {flag}")
    else:
        print(f"\n  {colorize('No issues detected.', 'green')}")

    print(colorize("─" * 60, "gray"))
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="Detect suspicious URLs from the command line.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python url_checker.py https://example.com
  python url_checker.py http://free-iphone-giveaway.ru/claim
  python url_checker.py --file urls.txt
        """,
    )
    parser.add_argument(
        "urls",
        nargs="*",
        help="One or more URLs to check.",
    )
    parser.add_argument(
        "--file", "-f",
        metavar="FILE",
        help="Path to a text file containing one URL per line.",
    )
    args = parser.parse_args()

    # Collect all URLs to check
    urls_to_check = list(args.urls)

    if args.file:
        try:
            with open(args.file, "r") as fh:
                file_urls = [line.strip() for line in fh if line.strip()]
            urls_to_check.extend(file_urls)
        except FileNotFoundError:
            print(colorize(f"Error: File '{args.file}' not found.", "red"))
            sys.exit(1)

    if not urls_to_check:
        # Interactive mode: prompt the user
        print("No URL provided. Enter URLs one per line (blank line to finish):\n")
        while True:
            try:
                line = input("  URL> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not line:
                break
            urls_to_check.append(line)

    if not urls_to_check:
        print(colorize("No URLs to check. Exiting.", "gray"))
        sys.exit(0)

    # Analyze each URL and print results
    danger_count  = 0
    warning_count = 0
    safe_count    = 0

    for url in urls_to_check:
        result = analyze_url(url)
        print_result(url, result)

        if result["verdict"] == "DANGER":
            danger_count += 1
        elif result["verdict"] == "WARNING":
            warning_count += 1
        else:
            safe_count += 1

    # Summary line when checking multiple URLs
    if len(urls_to_check) > 1:
        print(colorize("SUMMARY", "bold"))
        print(f"  Checked : {len(urls_to_check)} URLs")
        print(f"  {colorize('Safe',    'green')}    : {safe_count}")
        print(f"  {colorize('Warning', 'yellow')}  : {warning_count}")
        print(f"  {colorize('Danger',  'red')}   : {danger_count}")
        print()


if __name__ == "__main__":
    main()
