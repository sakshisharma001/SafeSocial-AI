import base64
import hashlib
import os
import threading
import time
from typing import Literal

import httpx
from pydantic import BaseModel


class ThreatIntelResult(BaseModel):
    provider: str
    verdict: Literal["CLEAN", "MALICIOUS", "SUSPICIOUS", "UNAVAILABLE", "SKIPPED"]
    malicious_count: int = 0
    cached: bool = False
    details: str


class _TTLCache:
    def __init__(self, ttl_seconds: int = 900, max_size: int = 1000) -> None:
        self._ttl = ttl_seconds
        self._max_size = max_size
        self._store: dict[str, tuple[float, ThreatIntelResult]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> ThreatIntelResult | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                return None
            expires_at, value = entry
            if now >= expires_at:
                del self._store[key]
                return None
            return value.model_copy(update={"cached": True})

    def set(self, key: str, value: ThreatIntelResult) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._store) >= self._max_size:
                oldest_key = min(self._store, key=lambda k: self._store[k][0])
                del self._store[oldest_key]
            self._store[key] = (now + self._ttl, value.model_copy(update={"cached": False}))

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


class ThreatIntelClient:
    """Approved threat-intelligence lookup client with TTL caching and graceful fallback."""

    def __init__(self, ttl_seconds: int = 900) -> None:
        self._cache = _TTLCache(ttl_seconds=ttl_seconds)

    def clear_cache(self) -> None:
        self._cache.clear()

    def lookup_url(self, normalized_url: str, skip_reason: str | None = None) -> ThreatIntelResult:
        if skip_reason:
            return ThreatIntelResult(
                provider="none",
                verdict="SKIPPED",
                malicious_count=0,
                cached=False,
                details=skip_reason,
            )

        enabled = os.getenv("THREAT_INTEL_ENABLED", "true").lower() == "true"
        if not enabled:
            return ThreatIntelResult(
                provider="none",
                verdict="SKIPPED",
                malicious_count=0,
                cached=False,
                details="Threat-intel lookup disabled by configuration.",
            )

        cache_key = hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()
        cached_result = self._cache.get(cache_key)
        if cached_result is not None:
            return cached_result

        timeout_s = float(os.getenv("THREAT_INTEL_TIMEOUT_SECONDS", "3"))
        api_key = os.getenv("THREAT_INTEL_API_KEY", "").strip()

        if api_key:
            result = self._query_virustotal(normalized_url, api_key, timeout_s)
        else:
            result = self._query_urlhaus(normalized_url, timeout_s)

        if result.verdict != "UNAVAILABLE":
            self._cache.set(cache_key, result)
        return result

    def _query_virustotal(self, url: str, api_key: str, timeout_s: float) -> ThreatIntelResult:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        try:
            with httpx.Client(timeout=timeout_s) as client:
                resp = client.get(endpoint, headers={"x-apikey": api_key})
            if resp.status_code == 404:
                return ThreatIntelResult(
                    provider="virustotal",
                    verdict="CLEAN",
                    details="URL not present in VirusTotal threat database.",
                )
            if resp.status_code != 200:
                return ThreatIntelResult(
                    provider="virustotal",
                    verdict="UNAVAILABLE",
                    details=f"Threat-intel provider returned HTTP {resp.status_code}.",
                )
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            if malicious > 0:
                return ThreatIntelResult(
                    provider="virustotal",
                    verdict="MALICIOUS",
                    malicious_count=malicious,
                    details=f"Flagged as malicious by {malicious} security vendor(s).",
                )
            if suspicious > 0:
                return ThreatIntelResult(
                    provider="virustotal",
                    verdict="SUSPICIOUS",
                    malicious_count=suspicious,
                    details=f"Flagged as suspicious by {suspicious} security vendor(s).",
                )
            return ThreatIntelResult(
                provider="virustotal",
                verdict="CLEAN",
                details="No malicious detections reported by VirusTotal.",
            )
        except (httpx.HTTPError, ValueError):
            return ThreatIntelResult(
                provider="virustotal",
                verdict="UNAVAILABLE",
                details="Threat-intel lookup timed out or failed; falling back to static analysis.",
            )

    def _query_urlhaus(self, url: str, timeout_s: float) -> ThreatIntelResult:
        endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
        try:
            with httpx.Client(timeout=timeout_s) as client:
                resp = client.post(endpoint, data={"url": url})
            if resp.status_code != 200:
                return ThreatIntelResult(
                    provider="urlhaus",
                    verdict="UNAVAILABLE",
                    details=f"URLhaus returned HTTP {resp.status_code}.",
                )
            data = resp.json()
            query_status = data.get("query_status")
            if query_status == "ok":
                threat = data.get("threat", "malware/phishing")
                return ThreatIntelResult(
                    provider="urlhaus",
                    verdict="MALICIOUS",
                    malicious_count=1,
                    details=f"Listed in URLhaus threat feed ({threat}).",
                )
            return ThreatIntelResult(
                provider="urlhaus",
                verdict="CLEAN",
                details="Not listed in URLhaus active threat feed.",
            )
        except (httpx.HTTPError, ValueError):
            return ThreatIntelResult(
                provider="urlhaus",
                verdict="UNAVAILABLE",
                details="URLhaus lookup timed out or failed; falling back to static analysis.",
            )


threat_intel_client = ThreatIntelClient()
