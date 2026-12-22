"""Data shapes shared across the project.

Pydantic models check their data when they are created: a missing field or a wrong
type raises an error immediately, instead of causing a strange bug later.
"""

from datetime import datetime

from pydantic import BaseModel


class Alert(BaseModel):
    """One detection hit from Splunk, ready to be investigated."""

    alert_id: str          # stable ID, e.g. ALT-3f9a1c0b2e (same hit -> same ID, every time)
    det_id: str            # e.g. DET-002
    detection_name: str    # e.g. Brute-force logon       (from detection_catalog.csv)
    mitre: str             # e.g. T1110
    tactic: str            # e.g. Credential Access        (from detection_catalog.csv)
    severity: str          # e.g. Medium                   (the detection's default severity)
    host: str              # e.g. WIN10-VICTIM
    time: datetime         # when the activity happened (timezone-aware)
    detail: str            # e.g. "15 failed logons for socadmin from 192.168.50.20"
