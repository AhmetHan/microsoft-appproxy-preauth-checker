# appproxy-preauth-check

Find **Microsoft Entra Application Proxy** apps that are exposed to the internet **without Entra ID pre-authentication**.

## Why

App Proxy is often treated as "secure by default", but that is only true when pre-authentication is enabled. An app published as **Passthrough** forwards anonymous internet traffic straight to an internal server. Without a WAF in front, nothing filters these requests. This creates **hidden attack surface**:

- Internal apps, test environments and APIs reachable from the internet with no authentication
- Legacy NTLM/Basic auth or local login forms exposed to password spraying and brute force
- Unpatched internal web servers directly reachable through a trusted Microsoft domain (`*.msappproxy.net`)
- No Conditional Access, MFA or Entra sign-in logs for these requests

I built this tool as part of **attack surface management**: discover these apps from an attacker's point of view, prioritize them by risk, and move them toward a defensible posture (pre-auth + Conditional Access + WAF).

## How it works

With pre-authentication enabled, an anonymous request is redirected straight to `login.microsoftonline.com`, and the OAuth `state` parameter starts with `AppProxyState`. **Any other response means the app is Passthrough.** That includes 200, 401, 403, 404, 5xx and the app's own login page.

| Category | Risk | Meaning |
|---|---|---|
| `ENTRA_PREAUTH` | OK | Pre-authentication enabled |
| `OPEN_NO_AUTH` | CRITICAL | 2xx content without authentication |
| `BACKEND_HTTP_AUTH` | HIGH | NTLM/Negotiate/Basic 401 exposed |
| `BACKEND_LOGIN_FORM` | HIGH | App's own login form exposed |
| `APP_LEVEL_ENTRA` | MEDIUM | App does its own Entra sign-in (no proxy pre-auth) |
| `OTHER_IDP_REDIRECT` | MEDIUM | Redirects to ADFS / another IdP |
| `PASSTHRU_4XX` / `PASSTHRU_5XX` | REVIEW | Backend reachable, returns error |
| `APPPROXY_ERROR_PAGE` | REVIEW | Connector/backend unreachable, no pre-auth |
| `REDIRECT_LOOP` | REVIEW | Too many redirects |
| `CONN_ERROR` | UNKNOWN | DNS/TLS/timeout |

## Usage

```bash
pip install -r requirements.txt
python appproxy_preauth_check.py -i urls.txt
```

| Parameter | Default | Description |
|---|---|---|
| `-i`, `--input` | *(required)* | File with one URL per line. `#` comments allowed. Full Entra login URLs are accepted (their `redirect_uri` is tested). |
| `-o`, `--output` | `appproxy_report` | Output file prefix |
| `-t`, `--threads` | `10` | Concurrent workers |
| `--timeout` | `15` | Per-request timeout (seconds) |
| `--max-hops` | `8` | Maximum redirects to follow |
| `--insecure` | off | Disable TLS certificate verification |
| `--proxy` | none | Route traffic through a proxy (e.g. Burp: `http://127.0.0.1:8080`) |

Examples:

```bash
python appproxy_preauth_check.py -i urls.txt -t 20 --timeout 10
python appproxy_preauth_check.py -i urls.txt --proxy http://127.0.0.1:8080 --insecure
```

**Output:**
- A console summary sorted by risk.
- `appproxy_report_<timestamp>.csv` (`;` separated) and `.json`.

Each report includes the status chain, redirect chain, Entra `client_id` (for pre-auth apps), page title, `Server` and `WWW-Authenticate` headers, and a body hash.

## Notes

- Run it from **outside** the corporate network to see what an attacker sees. Each URL uses a fresh session with no cookies.
- This is a black-box check: only the given path is tested. Login form and error-page detection are heuristic. A `200` from a single-page app (SPA) shell should be verified manually.
- For an authoritative view, cross-check results with the Entra configuration. On the Microsoft Graph beta `application` resource, read `onPremisesPublishing.externalAuthenticationType` (`aadPreAuthentication` or `passthru`).
- Scan results can reveal internal app names and structure. Do not commit them (see `.gitignore`).
- **Only scan applications you own or are authorized to test.**

## License

MIT
