"""The lab's asset inventory (config/lab_inventory.json).

Answers questions like "is this IP one of ours?" and "is this an approved account?",
the way a real SOC would look an address up in the company's asset database.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from .knowledge import BUILTIN_ACCOUNTS

DEFAULT_PATH = Path("config") / "lab_inventory.json"


class Inventory:
    def __init__(self, data: dict) -> None:
        self.ips: dict[str, str] = data.get("ips", {})
        self.hosts: dict[str, str] = {k.upper(): v for k, v in data.get("hosts", {}).items()}
        self.accounts: dict[str, str] = {k.lower(): v for k, v in data.get("accounts", {}).items()}
        self.networks: dict[str, str] = data.get("networks", {})

    @classmethod
    def load(cls, path: Path | str = DEFAULT_PATH) -> "Inventory":
        path = Path(path)
        if not path.exists():
            return cls({})
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def describe_ip(self, ip: str) -> str:
        if ip in self.ips:
            return f"KNOWN asset: {self.ips[ip]}"
        for network, note in self.networks.items():
            if ipaddress.ip_address(ip) in ipaddress.ip_network(network):
                return f"NOT in asset inventory (unknown device) inside {network}: {note}"
        return "NOT in asset inventory (unknown device, outside known networks)"

    def describe_account(self, user: str) -> str:
        note = self.accounts.get(user.lower())
        if note:
            return f"APPROVED account: {note}"
        builtin = BUILTIN_ACCOUNTS.get(user.lower())
        if builtin:
            return f"Windows built-in account: {builtin}. Not in the approved account list."
        return "NOT in the approved account list"

    def describe_host(self, host: str) -> str:
        note = self.hosts.get(host.upper())
        return f"KNOWN host: {note}" if note else "NOT in asset inventory"
