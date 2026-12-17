import ipaddress
import math
import re
import unicodedata
from urllib.parse import urlparse

from app.schemas import UrlAnalyzeResponse, UrlFinding
from app.services.threat_intel import threat_intel_client

UNSAFE_SCHEMES = {"javascript", "data", "vbscript", "file"}
SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "work", "loan", "buzz"
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly"
}
PROTECTED_BRANDS = {
    "google", "paypal", "amazon", "linkedin", "microsoft", "instagram",
    "facebook", "github", "apple", "netflix", "hdfcbank", "icicibank", "sbi"
}
SENSITIVE_PATH_KEYWORDS = {"login", "verify", "update", "secure", "account", "password", "otp", "kyc"}

SEVERITY_WEIGHTS = {"LOW": 0.15, "MEDIUM": 0.35, "HIGH": 0.65}


def defang_url(raw_url: str) -> str:
    """Return a non-clickable defanged representation for safe display."""
    defanged = re.sub(r"^https://", "hxxps://", raw_url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    return defanged.replace(".", "[.]")


def _refang_for_parse(raw_url: str) -> str:
    cleaned = re.sub(r"^hxxps://", "https://", raw_url.strip(), flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    return cleaned.replace("[.]", ".")


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_lookalike(label: str) -> str:
    return (
        label.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _extract_registered_domain(hostname: str | None) -> str | None:
    if not hostname:
        return None
    parts = [p for p in hostname.rstrip(".").split(".") if p]
    if len(parts) < 2:
        return hostname
    return ".".join(parts[-2:])


def _check_ssrf_and_ip(hostname: str, findings: list[UrlFinding]) -> None:
    lower_host = hostname.lower().strip("[]")
    if lower_host in {"localhost", "localhost.localdomain"} or lower_host.endswith((".local", ".internal")):
        findings.append(UrlFinding(
            indicator="INTERNAL_OR_SSRF_TARGET",
            severity="HIGH",
            explanation=f"Hostname '{hostname}' points to a local or internal address."
        ))
        return

    try:
        ip_obj = ipaddress.ip_address(lower_host)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            findings.append(UrlFinding(
                indicator="INTERNAL_OR_SSRF_TARGET",
                severity="HIGH",
                explanation=f"IP address '{hostname}' belongs to a private, loopback, or cloud-metadata range."
            ))
        else:
            findings.append(UrlFinding(
                indicator="RAW_IP_HOSTNAME",
                severity="MEDIUM",
                explanation="URL uses a raw IP address instead of a standard domain name."
            ))
    except ValueError:
        pass


def _check_homograph_and_punycode(hostname: str, findings: list[UrlFinding]) -> None:
    labels = hostname.split(".")
    if any(label.lower().startswith("xn--") for label in labels):
        findings.append(UrlFinding(
            indicator="PUNYCODE_IDN_DOMAIN",
            severity="HIGH",
            explanation="Domain uses Punycode (xn--), which can disguise lookalike characters (IDN homograph risk)."
        ))

    scripts = set()
    has_non_ascii = False
    for ch in hostname:
        if ord(ch) > 127 and ch.isalpha():
            has_non_ascii = True
            name = unicodedata.name(ch, "")
            if name:
                scripts.add(name.split()[0])
    if has_non_ascii:
        findings.append(UrlFinding(
            indicator="UNICODE_HOMOGRAPH_RISK",
            severity="HIGH",
            explanation=f"Domain contains non-ASCII characters ({', '.join(sorted(scripts)) or 'Unicode'}), a common homograph phishing technique."
        ))


def _check_typosquatting(hostname: str, findings: list[UrlFinding]) -> None:
    parts = [p.lower() for p in hostname.split(".") if p]
    if len(parts) < 2:
        return
    sld = parts[-2]
    tokens = [t for t in re.split(r"[-_]", sld) if t]
    candidates = [sld, *tokens]

    for candidate in candidates:
        normalized = _normalize_lookalike(candidate)
        for brand in PROTECTED_BRANDS:
            if candidate == brand:
                continue
            if normalized == brand or (len(brand) >= 5 and _levenshtein(normalized, brand) == 1):
                findings.append(UrlFinding(
                    indicator="TYPOSQUATTING_LOOKALIKE",
                    severity="HIGH",
                    explanation=f"Domain label '{sld}' closely resembles protected brand '{brand}'."
                ))
                return


def analyze_url(raw_url: str) -> UrlAnalyzeResponse:
    findings: list[UrlFinding] = []
    defanged = defang_url(raw_url)
    candidate = _refang_for_parse(raw_url)

    parsed = urlparse(candidate if "://" in candidate or candidate.startswith(tuple(f"{s}:" for s in UNSAFE_SCHEMES)) else f"http://{candidate}")
    scheme = (parsed.scheme or "unknown").lower()

    if scheme in UNSAFE_SCHEMES:
        findings.append(UrlFinding(
            indicator="UNSAFE_SCHEME",
            severity="HIGH",
            explanation=f"URL uses dangerous '{scheme}:' scheme capable of script execution or local file access."
        ))
    elif scheme == "http":
        findings.append(UrlFinding(
            indicator="INSECURE_HTTP",
            severity="LOW",
            explanation="URL uses unencrypted HTTP instead of HTTPS."
        ))

    if parsed.username is not None or parsed.password is not None:
        findings.append(UrlFinding(
            indicator="USERINFO_OBFUSCATION",
            severity="HIGH",
            explanation="URL contains '@' userinfo credentials syntax, often used to mask the true destination host."
        ))

    hostname = parsed.hostname
    registered_domain = _extract_registered_domain(hostname)

    if hostname:
        _check_ssrf_and_ip(hostname, findings)
        _check_homograph_and_punycode(hostname, findings)
        _check_typosquatting(hostname, findings)

        tld = hostname.rstrip(".").split(".")[-1].lower() if "." in hostname else ""
        if tld in SUSPICIOUS_TLDS:
            findings.append(UrlFinding(
                indicator="SUSPICIOUS_TLD",
                severity="MEDIUM",
                explanation=f"Top-level domain '.{tld}' is frequently abused in phishing and scam campaigns."
            ))

        if registered_domain and registered_domain.lower() in URL_SHORTENERS:
            findings.append(UrlFinding(
                indicator="URL_SHORTENER",
                severity="MEDIUM",
                explanation=f"'{registered_domain}' is a URL shortener that hides the final destination."
            ))

        subdomain_count = len([p for p in hostname.split(".") if p])
        if subdomain_count >= 4:
            findings.append(UrlFinding(
                indicator="EXCESSIVE_SUBDOMAINS",
                severity="MEDIUM",
                explanation=f"Hostname has {subdomain_count} labels, which is often used to mimic trusted brands."
            ))

        if len(hostname) >= 15 and _shannon_entropy(hostname.replace(".", "")) > 3.8:
            findings.append(UrlFinding(
                indicator="HIGH_DOMAIN_ENTROPY",
                severity="LOW",
                explanation="Domain name has unusually high character randomness."
            ))

    if len(candidate) > 120:
        findings.append(UrlFinding(
            indicator="EXCESSIVE_URL_LENGTH",
            severity="LOW",
            explanation="URL is unusually long, which can hide misleading parameters or redirects."
        ))

    path_lower = (parsed.path or "").lower()
    if any(kw in path_lower for kw in SENSITIVE_PATH_KEYWORDS) and any(f.severity in {"MEDIUM", "HIGH"} for f in findings):
        findings.append(UrlFinding(
            indicator="CREDENTIAL_LURE_PATH",
            severity="MEDIUM",
            explanation="URL path contains credential-harvesting keywords alongside other risk signals."
        ))

    indicators = {f.indicator for f in findings}
    skip_reason = None
    if "INTERNAL_OR_SSRF_TARGET" in indicators or "UNSAFE_SCHEME" in indicators:
        skip_reason = "Skipped external threat-intel lookup to prevent leaking internal or unsafe URLs."

    threat_intel = threat_intel_client.lookup_url(candidate, skip_reason=skip_reason)
    if threat_intel.verdict == "MALICIOUS":
        findings.append(UrlFinding(
            indicator="THREAT_INTEL_MATCH",
            severity="HIGH",
            explanation=threat_intel.details
        ))
    elif threat_intel.verdict == "SUSPICIOUS":
        findings.append(UrlFinding(
            indicator="THREAT_INTEL_SUSPICIOUS",
            severity="MEDIUM",
            explanation=threat_intel.details
        ))

    raw_score = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    risk_score = round(min(1.0, raw_score), 3)

    if risk_score >= 0.65:
        risk_level = "HIGH"
    elif risk_score >= 0.30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return UrlAnalyzeResponse(
        defanged_url=defanged,
        scheme=scheme,
        hostname=hostname,
        registered_domain=registered_domain,
        risk_score=risk_score,
        risk_level=risk_level,
        findings=findings,
        threat_intel=threat_intel,
        ssrf_safe_note="Analyzed statically without fetching the target URL; external checks only query approved threat-intel APIs."
    )
