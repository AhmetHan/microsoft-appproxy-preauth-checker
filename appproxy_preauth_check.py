#!/usr/bin/env python3
"""
appproxy_preauth_check.py

Black-box checker that discovers Microsoft Entra Application Proxy apps that are
NOT protected by Entra ID pre-authentication (i.e. published as "Passthrough").

Core logic:
  When pre-authentication is enabled, an unauthenticated request never reaches the
  backend; the proxy immediately redirects (302) to login.microsoftonline.com and the
  OAuth "state" parameter starts with "AppProxyState". ANY other response (200, 401,
  403, 404, 5xx, the app's own login page, etc.) means the app is published as
  Passthrough and the backend is directly reachable from the internet.
"""
import argparse
import csv
import hashlib
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse, parse_qs, urljoin

import requests
import urllib3

ENTRA_LOGIN_HOSTS = {
    "login.microsoftonline.com", "login.windows.net", "login.microsoft.com",
    "login.microsoftonline.us", "login.partner.microsoftonline.cn",
}
ADFS_PATH_HINTS = ("/adfs/ls", "/adfs/oauth2")
LOGIN_PATH_HINTS = ("login", "signin", "sign-in", "logon", "auth", "sso", "account")
APPPROXY_ERROR_HINTS = ("corporate app can", "can't be accessed", "cannot be accessed")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")
BODY_LIMIT = 512 * 1024

# category -> (risk, description)
CATEGORIES = {
    "ENTRA_PREAUTH":       ("OK",       "App Proxy Entra pre-authentication enabled (AppProxyState)"),
    "APP_LEVEL_ENTRA":     ("MEDIUM",   "Proxy passthrough; the app starts its own Entra OIDC/SAML flow"),
    "OTHER_IDP_REDIRECT":  ("MEDIUM",   "Proxy passthrough; redirects to ADFS or another IdP"),
    "BACKEND_HTTP_AUTH":   ("HIGH",     "Proxy passthrough; backend 401 (NTLM/Negotiate/Basic) exposed to the internet"),
    "BACKEND_LOGIN_FORM":  ("HIGH",     "Proxy passthrough; the app's own login form is exposed to the internet"),
    "OPEN_NO_AUTH":        ("CRITICAL", "Proxy passthrough; returns 2xx content without authentication"),
    "PASSTHRU_4XX":        ("REVIEW",   "Proxy passthrough; backend returns 4xx (backend is reachable)"),
    "PASSTHRU_5XX":        ("REVIEW",   "Proxy passthrough; backend/connector returns 5xx"),
    "APPPROXY_ERROR_PAGE": ("REVIEW",   "App Proxy error page (connector/backend unreachable) - no pre-auth"),
    "REDIRECT_LOOP":       ("REVIEW",   "Maximum number of redirects exceeded"),
    "CONN_ERROR":          ("UNKNOWN",  "DNS/TLS/timeout error - could not be evaluated"),
}
RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "REVIEW": 3, "UNKNOWN": 4, "OK": 5}


def normalize_input(line):
    """Clean an input line; if an Entra login URL is given, extract its redirect_uri."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if not re.match(r"^https?://", line, re.I):
        line = "https://" + line
    p = urlparse(line)
    if p.hostname and p.hostname.lower() in ENTRA_LOGIN_HOSTS:
        ru = parse_qs(p.query).get("redirect_uri")
        if ru:
            return ru[0]
        return None
    return line


def read_limited(resp, limit=BODY_LIMIT):
    """Read the response body up to a size limit."""
    data = b""
    try:
        for chunk in resp.iter_content(8192):
            data += chunk
            if len(data) >= limit:
                break
    except Exception:
        pass
    enc = resp.encoding or "utf-8"
    try:
        return data.decode(enc, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def get_title(body):
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:150] if m else ""


def has_login_form(body):
    return bool(re.search(r"<input[^>]+type\s*=\s*[\"']?password", body, re.I))


def analyse_entra_redirect(location):
    q = parse_qs(urlparse(location).query)
    state = (q.get("state") or [""])[0]
    return {
        "is_appproxy": state.startswith("AppProxyState"),
        "client_id": (q.get("client_id") or [""])[0],
        "redirect_uri": (q.get("redirect_uri") or [""])[0],
    }


def check_url(url, timeout, verify, max_hops, proxies):
    result = {
        "input_url": url, "category": "", "risk": "", "description": "",
        "status_chain": "", "final_url": "", "final_status": "",
        "entra_client_id": "", "entra_redirect_uri": "", "title": "",
        "server": "", "www_authenticate": "", "login_form": False,
        "body_len": 0, "body_sha1": "", "redirect_chain": "", "error": "",
    }
    s = requests.Session()  # clean session per URL, no cookies
    s.headers.update({"User-Agent": UA, "Accept": "text/html,application/json,*/*"})
    current = url
    chain, statuses = [current], []
    try:
        for _ in range(max_hops):
            r = s.get(current, allow_redirects=False, timeout=timeout,
                      verify=verify, proxies=proxies, stream=True)
            statuses.append(str(r.status_code))
            result["server"] = r.headers.get("Server", "")
            loc = r.headers.get("Location")

            if r.is_redirect and loc:
                nxt = urljoin(current, loc)
                chain.append(nxt)
                r.close()
                np = urlparse(nxt)
                host = (np.hostname or "").lower()
                if host in ENTRA_LOGIN_HOSTS:
                    info = analyse_entra_redirect(nxt)
                    result["entra_client_id"] = info["client_id"]
                    result["entra_redirect_uri"] = info["redirect_uri"]
                    result["category"] = "ENTRA_PREAUTH" if info["is_appproxy"] else "APP_LEVEL_ENTRA"
                    result["final_url"] = nxt
                    break
                if any(h in np.path.lower() for h in ADFS_PATH_HINTS):
                    result["category"] = "OTHER_IDP_REDIRECT"
                    result["final_url"] = nxt
                    break
                current = nxt
                continue

            # Not a redirect -> final response
            body = read_limited(r)
            r.close()
            code = r.status_code
            result.update({
                "final_url": current, "final_status": code,
                "title": get_title(body),
                "www_authenticate": r.headers.get("WWW-Authenticate", ""),
                "login_form": has_login_form(body),
                "body_len": len(body),
                "body_sha1": hashlib.sha1(body.encode("utf-8", "replace")).hexdigest(),
            })
            low = body.lower()
            if any(h in low for h in APPPROXY_ERROR_HINTS):
                result["category"] = "APPPROXY_ERROR_PAGE"
            elif code == 401:
                result["category"] = "BACKEND_HTTP_AUTH"
            elif 200 <= code < 300:
                path_l = urlparse(current).path.lower()
                if result["login_form"] or (len(chain) > 1 and any(h in path_l for h in LOGIN_PATH_HINTS)):
                    result["category"] = "BACKEND_LOGIN_FORM"
                else:
                    result["category"] = "OPEN_NO_AUTH"
            elif 400 <= code < 500:
                result["category"] = "PASSTHRU_4XX"
            elif code >= 500:
                result["category"] = "PASSTHRU_5XX"
            else:
                result["category"] = "PASSTHRU_4XX"
            break
        else:
            result["category"] = "REDIRECT_LOOP"
    except requests.exceptions.RequestException as e:
        result["category"] = "CONN_ERROR"
        result["error"] = f"{type(e).__name__}: {str(e)[:200]}"

    result["risk"], result["description"] = CATEGORIES[result["category"]]
    result["status_chain"] = " -> ".join(statuses)
    result["redirect_chain"] = " | ".join(chain)
    return result


def main():
    ap = argparse.ArgumentParser(description="Entra Application Proxy pre-authentication (SSO) checker")
    ap.add_argument("-i", "--input", required=True, help="URL list file (one URL per line)")
    ap.add_argument("-o", "--output", default="appproxy_report", help="Output file prefix")
    ap.add_argument("-t", "--threads", type=int, default=10, help="Concurrent workers (default: 10)")
    ap.add_argument("--timeout", type=int, default=15, help="Per-request timeout in seconds (default: 15)")
    ap.add_argument("--max-hops", type=int, default=8, help="Maximum redirects to follow (default: 8)")
    ap.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    ap.add_argument("--proxy", help="HTTP(S) proxy, e.g. http://127.0.0.1:8080")
    args = ap.parse_args()

    if args.insecure:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    proxies = {"http": args.proxy, "https": args.proxy} if args.proxy else None

    with open(args.input, encoding="utf-8-sig") as f:
        urls, seen = [], set()
        for line in f:
            u = normalize_input(line)
            if u and u.lower() not in seen:
                seen.add(u.lower())
                urls.append(u)
    if not urls:
        sys.exit("No valid URLs found.")
    print(f"[*] Checking {len(urls)} unique URLs...\n")

    results = []
    with ThreadPoolExecutor(max_workers=args.threads) as ex:
        futs = {ex.submit(check_url, u, args.timeout, not args.insecure,
                          args.max_hops, proxies): u for u in urls}
        for fut in as_completed(futs):
            r = fut.result()
            results.append(r)
            print(f"  [{r['risk']:<8}] {r['category']:<20} {r['status_chain']:<15} {r['input_url']}")

    results.sort(key=lambda x: (RISK_ORDER[x["risk"]], x["input_url"].lower()))
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path, json_path = f"{args.output}_{ts}.csv", f"{args.output}_{ts}.json"
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0].keys()), delimiter=";")
        w.writeheader()
        w.writerows(results)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)

    print("\n================ SUMMARY ================")
    summary = {}
    for r in results:
        summary.setdefault((r["risk"], r["category"]), []).append(r["input_url"])
    for (risk, cat), lst in sorted(summary.items(), key=lambda k: RISK_ORDER[k[0][0]]):
        print(f"\n[{risk}] {cat} ({len(lst)}) - {CATEGORIES[cat][1]}")
        for u in lst:
            print(f"    {u}")
    no_preauth = [r for r in results if r["category"] not in ("ENTRA_PREAUTH", "CONN_ERROR")]
    print(f"\n[!] Apps WITHOUT pre-authentication (passthrough): {len(no_preauth)} / {len(results)}")
    print(f"[+] Report: {csv_path}\n[+] Report: {json_path}")


if __name__ == "__main__":
    main()
