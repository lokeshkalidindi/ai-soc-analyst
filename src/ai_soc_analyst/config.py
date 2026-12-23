"""Project settings.

Every value has a safe default for the home lab, and can be overridden with an
environment variable (for example SPLUNK_URL or OLLAMA_MODEL) without changing code.
Secrets such as SPLUNK_TOKEN must never be written in this file or committed to Git.
"""

import os
from dataclasses import dataclass
from pathlib import Path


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

    # --- Local data (alert database). Ignored by Git. ----------------------------
    data_dir: Path = Path(os.getenv("AI_SOC_DATA_DIR", "data"))

    # --- Alert collector (Phase 2) ----------------------------------------------
    # Wait this long after a hit before taking it, so late-arriving logs are included.
    collector_settle_seconds: int = int(os.getenv("COLLECTOR_SETTLE_SECONDS", "120"))
    # Each run looks back this far before the previous run, so nothing slips through.
    collector_overlap_seconds: int = int(os.getenv("COLLECTOR_OVERLAP_SECONDS", "900"))
    # On the very first run (no history yet), look back this far.
    collector_first_lookback_seconds: int = int(os.getenv("COLLECTOR_FIRST_LOOKBACK", "86400"))

    # --- Ollama / AI agent (Phase 4) ------------------------------------------
    ollama_host: str = os.getenv("OLLAMA_HOST_URL", "http://127.0.0.1:11434")
    # qwen3.5:9b won the Phase 7 comparison (false alarms 100% -> 50% vs qwen3:8b, same
    # detection). At 8K context ~13% of it runs on the CPU, which costs only a few seconds.
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen3.5:9b")
    # 8192: the largest context that keeps qwen3:8b fully on the RTX 4060 (tested).
    ollama_num_ctx: int = int(os.getenv("OLLAMA_NUM_CTX", "8192"))
    # "Thinking" makes qwen models reason before answering: slower, sometimes more accurate.
    ollama_think: bool = _env_bool("OLLAMA_THINK", False)
    ollama_timeout: float = float(os.getenv("OLLAMA_TIMEOUT", "600"))
    # Most tool-calling rounds per investigation (each round can call several tools).
    agent_max_rounds: int = int(os.getenv("AGENT_MAX_ROUNDS", "6"))

    # --- Runner (Phase 6) ---------------------------------------------------------
    runner_interval_seconds: int = int(os.getenv("RUNNER_INTERVAL_SECONDS", "60"))
    # Investigations per round, so new alerts are collected regularly even with a backlog.
    runner_max_per_round: int = int(os.getenv("RUNNER_MAX_PER_ROUND", "3"))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "alerts.db"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"


settings = Settings()
