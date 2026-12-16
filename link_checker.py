import base64
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request


LINK_PATTERN = re.compile(
    r"""(?ix)(?<![@\w.-])(?:https?://|www\.)[^\s<>"']+|(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?:/[^\s<>"']*)?"""
)


def extract_links(text):
    links = []
    seen = set()
    for match in LINK_PATTERN.finditer(text):
        candidate = match.group(0).rstrip(".,;:!?)]}")
        if candidate.lower().startswith("www."):
            candidate = f"https://{candidate}"
        elif not re.match(r"(?i)^https?://", candidate):
            candidate = f"https://{candidate}"

        parsed = urllib.parse.urlsplit(candidate)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            continue

        normalized = urllib.parse.urlunsplit(
            (parsed.scheme.lower(), parsed.netloc, parsed.path, parsed.query, "")
        )
        if normalized not in seen:
            links.append(normalized)
            seen.add(normalized)
    return links


def virustotal_request(path, api_key, form_data=None, allow_not_found=False):
    endpoint = f"https://www.virustotal.com/api/v3/{path}"
    headers = {"x-apikey": api_key, "accept": "application/json"}
    body = None
    if form_data is not None:
        body = urllib.parse.urlencode(form_data).encode("utf-8")
        headers["content-type"] = "application/x-www-form-urlencoded"

    request = urllib.request.Request(endpoint, data=body, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=12) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        if error.code == 404 and allow_not_found:
            raise
        if error.code in (401, 403):
            raise RuntimeError("VirusTotal rejected the API key. Check VT_API_KEY.") from error
        if error.code == 429:
            raise RuntimeError("VirusTotal rate limit reached. Try again later.") from error
        raise RuntimeError(f"VirusTotal returned an HTTP {error.code} error.") from error
    except urllib.error.URLError as error:
        raise RuntimeError("Could not connect to VirusTotal. Check your internet connection.") from error
    except TimeoutError as error:
        raise RuntimeError("VirusTotal timed out. Try again later.") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("VirusTotal returned an unreadable response.") from error


def _not_checked(url, detail):
    return {"url": url, "status": "not_checked", "detail": detail}


def _count_stat(stats, name):
    try:
        return int(stats.get(name, 0) or 0)
    except (TypeError, ValueError):
        return 0


def check_link_with_virustotal(url, api_key):
    parsed = urllib.parse.urlsplit(url)
    hostname = parsed.hostname or ""

    if parsed.username or parsed.password:
        return _not_checked(url, "Link contains embedded credentials; not sent to VirusTotal.")

    try:
        address = ipaddress.ip_address(hostname)
        if not address.is_global:
            return _not_checked(url, "Private or non-public IP address; not sent to VirusTotal.")
    except ValueError:
        if hostname.lower().endswith((".local", ".localhost", ".internal")):
            return _not_checked(url, "Local or internal address; not sent to VirusTotal.")

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        report = virustotal_request(
            f"urls/{urllib.parse.quote(url_id, safe='')}",
            api_key,
            allow_not_found=True,
        )
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise RuntimeError(f"VirusTotal returned an HTTP {error.code} error.") from error
        virustotal_request("urls", api_key, {"url": url})
        return {
            "url": url,
            "status": "pending",
            "detail": "No existing report. Submitted to VirusTotal for scanning; check again shortly.",
        }

    attributes = report.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats") or {}
    malicious = _count_stat(stats, "malicious")
    suspicious = _count_stat(stats, "suspicious")
    scan_count = sum(_count_stat(stats, key) for key in stats)

    if malicious:
        status = "malicious"
        detail = f"{malicious} security vendor(s) flagged this link as malicious."
    elif suspicious:
        status = "suspicious"
        detail = f"{suspicious} security vendor(s) flagged this link as suspicious."
    elif scan_count:
        status = "no_detections"
        detail = "No security vendor detections in the current report. This does not guarantee safety."
    else:
        status = "pending"
        detail = "VirusTotal has no completed scan results for this link yet."

    return {"url": url, "status": status, "detail": detail}
