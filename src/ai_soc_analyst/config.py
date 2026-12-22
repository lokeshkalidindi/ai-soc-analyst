"""Project settings.

Every value has a safe default for the home lab, and can be overridden with an
environment variable (for example SPLUNK_URL or OLLAMA_MODEL) without changing code.
Secrets such as SPLUNK_TOKEN must never be written in this file or committed to Git.
"""

import os
from dataclasses import dataclass


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # --- Splunk ---------------------------------------------------------------
    # Management (REST API) port on the host. Only reachable from localhost (checked in C3).
    splunk_url: str = os.getenv("SPLUNK_URL", "https://localhost:8089")
    # Splunk Free has no login, so this stays empty. Set it only for a licensed Splunk.
    splunk_token: str | None = os.getenv("SPLUNK_TOKEN") or None
    # Local Splunk uses a self-signed certificate, so TLS verification is off by default.
    splunk_verify_tls: bool = _env_bool("SPLUNK_VERIFY_TLS", False)
    # Seconds to wait for a search before giving up.
    splunk_timeout: float = float(os.getenv("SPLUNK_TIMEOUT", "120"))

    # --- Ollama (used from Phase 4) -------------------------------------------
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen3:8b")
    # 8192 is the largest context that keeps qwen3:8b 100% on the RTX 4060 (tested).
    ollama_num_ctx: int = int(os.getenv("OLLAMA_NUM_CTX", "8192"))


settings = Settings()
