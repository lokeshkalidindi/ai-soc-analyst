"""A small, read-only client for the Splunk REST API.

It talks to the management port (8089) directly with httpx:
  * server_info()  -> basic facts about the Splunk server (version, license)
  * search(query)  -> runs an SPL search and returns the results as a list of dicts

Safety: this client only READS. Searches that contain commands able to change or
delete data, or send data elsewhere (delete, collect, outputlookup, sendemail, ...)
are refused before they reach Splunk.
"""

from __future__ import annotations

import json
import re

import httpx

from .config import settings


class SplunkError(RuntimeError):
    """Splunk could not be reached, or it returned an error."""


# SPL commands that write, delete or send data. A read-only client must never run them.
BLOCKED_COMMANDS = (
    "delete", "collect", "mcollect", "meventcollect", "tscollect",
    "outputlookup", "outputcsv", "sendemail", "sendalert", "script", "run",
)
_BLOCKED_PATTERN = re.compile(
    r"\|\s*(" + "|".join(BLOCKED_COMMANDS) + r")\b", re.IGNORECASE
)


def prepare_query(query: str, max_results: int) -> str:
    """Turn an SPL string into a safe search Splunk will accept.

    - Splunk's API needs the word 'search' in front, unless the query starts with '|'.
    - A '| head N' at the end caps how many results come back.
    - Commands that change data are refused.
    """
    query = query.strip()
    if not query:
        raise ValueError("Empty search")

    if _BLOCKED_PATTERN.search(query):
        raise ValueError(f"Refused: the search uses a command that changes data: {query!r}")

    if not query.startswith("|") and not query.lower().startswith("search "):
        query = "search " + query

    return f"{query} | head {int(max_results)}"


class SplunkClient:
    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        verify_tls: bool | None = None,
        timeout: float | None = None,
        transport: httpx.BaseTransport | None = None,  # lets tests use a fake Splunk
    ) -> None:
        headers = {}
        token = token if token is not None else settings.splunk_token
        if token:  # Splunk Free: no token, so no header
            headers["Authorization"] = f"Bearer {token}"

        self._http = httpx.Client(
            base_url=(base_url or settings.splunk_url).rstrip("/"),
            headers=headers,
            verify=settings.splunk_verify_tls if verify_tls is None else verify_tls,
            timeout=timeout or settings.splunk_timeout,
            transport=transport,
        )

    # Allows: `with SplunkClient() as splunk:` so the connection is always closed.
    def __enter__(self) -> "SplunkClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    # ------------------------------------------------------------------
    def server_info(self) -> dict:
        """Return Splunk's server info (version, license, health, ...)."""
        try:
            response = self._http.get("/services/server/info", params={"output_mode": "json"})
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise SplunkError(f"Cannot reach Splunk at {self._http.base_url}: {exc}") from exc
        return response.json()["entry"][0]["content"]

    def search(
        self,
        query: str,
        earliest: str = "-24h",
        latest: str = "now",
        max_results: int = 1000,
    ) -> list[dict]:
        """Run an SPL search and return the results.

        Uses the 'export' endpoint: Splunk runs the search and streams the results
        back as one JSON object per line, so we don't have to create a job and poll it.
        earliest/latest use Splunk time syntax, e.g. "-15m", "-24h", "0" (all time).
        """
        payload = {
            "search": prepare_query(query, max_results),
            "earliest_time": earliest,
            "latest_time": latest,
            "output_mode": "json",
        }

        results: list[dict] = []
        errors: list[str] = []
        try:
            with self._http.stream("POST", "/services/search/jobs/export", data=payload) as response:
                if response.status_code >= 400:
                    response.read()
                    raise SplunkError(
                        f"Splunk returned HTTP {response.status_code}: {response.text[:500]}"
                    )
                for line in response.iter_lines():
                    if not line.strip():
                        continue
                    item = json.loads(line)
                    # Splunk reports problems (bad SPL, unknown macro, ...) as messages.
                    for msg in item.get("messages", []):
                        if msg.get("type") in ("ERROR", "FATAL"):
                            errors.append(msg.get("text", ""))
                    # Final (non-preview) rows are the real results.
                    if "result" in item and not item.get("preview", False):
                        results.append(item["result"])
        except httpx.HTTPError as exc:
            raise SplunkError(f"Cannot reach Splunk at {self._http.base_url}: {exc}") from exc

        if errors:
            raise SplunkError("Splunk search failed: " + " | ".join(errors))
        return results
