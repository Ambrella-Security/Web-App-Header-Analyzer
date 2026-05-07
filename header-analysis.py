#!/usr/bin/env python3
# Minimal HTTP security header checker
# Usage:
#   python3 header_check.py https://example.com
#   python3 header_check.py hosts.txt

import sys
import urllib.request
import urllib.error

TIMEOUT = 10

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Missing HSTS; HTTPS downgrade/SSL stripping risk.",
    "Content-Security-Policy": "Missing CSP; increased XSS/content injection risk.",
    "X-Frame-Options": "Missing clickjacking protection.",
    "X-Content-Type-Options": "Missing nosniff; MIME-sniffing risk.",
    "Referrer-Policy": "Missing referrer policy; possible URL/data leakage.",
    "Permissions-Policy": "Missing browser feature restrictions.",
    "Cross-Origin-Opener-Policy": "Missing COOP; weaker cross-origin isolation.",
    "Cross-Origin-Resource-Policy": "Missing CORP; weaker resource isolation.",
    "Cross-Origin-Embedder-Policy": "Missing COEP; weaker embedder isolation.",
}

BAD_HEADERS = {
    "Server": "Server banner exposed; may disclose technology/version.",
    "X-Powered-By": "Technology disclosure.",
    "X-AspNet-Version": "ASP.NET version disclosure.",
    "X-AspNetMvc-Version": "ASP.NET MVC version disclosure.",
}

def load_targets(arg):
    try:
        with open(arg, "r") as f:
            return [x.strip() for x in f if x.strip()]
    except FileNotFoundError:
        return [arg]

def normalize_url(target):
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    return target

def get_headers(url):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "minimal-header-checker/1.0"}
    )

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
            return dict(response.headers), response.status, response.url, None
    except urllib.error.HTTPError as e:
        return dict(e.headers), e.code, url, None
    except Exception as e:
        return {}, None, url, str(e)

def check_header_value(name, value):
    issues = []

    lname = name.lower()
    lvalue = value.lower()

    if lname == "strict-transport-security":
        if "max-age" not in lvalue:
            issues.append("HSTS missing max-age.")
        elif "max-age=0" in lvalue:
            issues.append("HSTS disabled with max-age=0.")
        if "includesubdomains" not in lvalue:
            issues.append("HSTS does not include subdomains.")

    if lname == "content-security-policy":
        if "unsafe-inline" in lvalue:
            issues.append("CSP allows unsafe-inline.")
        if "unsafe-eval" in lvalue:
            issues.append("CSP allows unsafe-eval.")
        if "*" in lvalue:
            issues.append("CSP contains wildcard source.")

    if lname == "x-frame-options":
        if lvalue not in ["deny", "sameorigin"]:
            issues.append("X-Frame-Options value is weak/unusual.")

    if lname == "x-content-type-options":
        if lvalue != "nosniff":
            issues.append("X-Content-Type-Options should be nosniff.")

    if lname == "referrer-policy":
        weak = ["unsafe-url", "no-referrer-when-downgrade"]
        if lvalue in weak:
            issues.append("Weak Referrer-Policy value.")

    return issues

def scan(url):
    url = normalize_url(url)
    headers, status, final_url, error = get_headers(url)

    print("=" * 72)
    print(f"Target: {url}")
    print(f"Final : {final_url}")
    print(f"Status: {status}")
    print("=" * 72)

    if error:
        print(f"ERROR: {error}\n")
        return

    lower_headers = {k.lower(): (k, v) for k, v in headers.items()}

    print("\nSecurity Headers:")
    for header, missing_issue in SECURITY_HEADERS.items():
        found = lower_headers.get(header.lower())

        if not found:
            print(f"  {header:<35} MISSING  - {missing_issue}")
            continue

        real_name, value = found
        issues = check_header_value(real_name, value)

        if issues:
            print(f"  {real_name:<35} PRESENT  - ISSUE: {' '.join(issues)}")
        else:
            print(f"  {real_name:<35} PRESENT  - OK")

    print("\nInformation Disclosure Headers:")
    for header, issue in BAD_HEADERS.items():
        found = lower_headers.get(header.lower())

        if found:
            real_name, value = found
            print(f"  {real_name:<35} PRESENT  - ISSUE: {issue} Value: {value}")
        else:
            print(f"  {header:<35} ABSENT   - OK")

    print("\nAll Response Headers:")
    for name, value in headers.items():
        print(f"  {name}: {value}")

    print()

if len(sys.argv) != 2:
    print("Usage:")
    print("  python3 header_check.py https://example.com")
    print("  python3 header_check.py hosts.txt")
    sys.exit(1)

for target in load_targets(sys.argv[1]):
    scan(target)
