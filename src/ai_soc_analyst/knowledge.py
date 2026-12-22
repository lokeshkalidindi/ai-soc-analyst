"""Verified reference tables.

The model is NOT trusted to remember what an Event ID or code means (in testing,
qwen3:8b called 4732 "account locked out" and 1102 "user logged off" - both wrong).
Every event the model sees is labelled from these tables instead.

Sources: Microsoft "Audit ..." event documentation, Sysinternals Sysmon documentation,
Microsoft Defender Antivirus event IDs.
"""

# Windows event logs (index=wineventlog)
WINDOWS_EVENTS = {
    "4624": "An account successfully logged on",
    "4625": "An account failed to log on",
    "4634": "An account was logged off",
    "4648": "A logon was attempted using explicit credentials",
    "4672": "Special privileges assigned to new logon",
    "4698": "A scheduled task was created",
    "4699": "A scheduled task was deleted",
    "4702": "A scheduled task was updated",
    "4720": "A user account was created",
    "4722": "A user account was enabled",
    "4724": "An attempt was made to reset an account's password",
    "4725": "A user account was disabled",
    "4726": "A user account was deleted",
    "4728": "A member was added to a security-enabled global group",
    "4732": "A member was added to a security-enabled local group",
    "4733": "A member was removed from a security-enabled local group",
    "4738": "A user account was changed",
    "4740": "A user account was locked out",
    "1102": "The Security audit log was cleared",
    "104": "An event log was cleared (System log)",
    "7045": "A new service was installed",
    "5152": "Windows Firewall blocked a packet",
    "5156": "Windows Firewall allowed a connection",
    "5157": "Windows Firewall blocked a connection",
    "4104": "PowerShell script block logged (the actual code that ran)",
    "1116": "Microsoft Defender detected malware or unwanted software",
    "1117": "Microsoft Defender took action against malware",
}

# Sysmon (index=sysmon) - same numbers mean different things than in Windows logs!
SYSMON_EVENTS = {
    "1": "Sysmon: process created",
    "3": "Sysmon: network connection",
    "11": "Sysmon: file created",
    "13": "Sysmon: registry value set",
}

LOGON_TYPES = {
    "2": "Interactive (at the keyboard)",
    "3": "Network (e.g. SMB file share)",
    "4": "Batch (scheduled task)",
    "5": "Service",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "9": "NewCredentials (runas /netonly)",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
}

# Status / SubStatus codes in 4625 (failed logon) and 4740-related failures
LOGON_FAILURE_CODES = {
    "0xc000006d": "bad user name or password",
    "0xc000006a": "correct user name, wrong password",
    "0xc0000064": "user name does not exist",
    "0xc0000234": "account is locked out",
    "0xc0000072": "account is disabled",
    "0xc000006f": "logon outside allowed hours",
    "0xc0000070": "logon from a workstation that is not allowed",
    "0xc0000071": "password has expired",
    "0xc0000193": "account has expired",
    "0xc0000133": "clocks out of sync",
    "0xc000015b": "logon type not granted to this user",
}


def describe_event(index: str, code: str) -> str:
    table = SYSMON_EVENTS if index == "sysmon" else WINDOWS_EVENTS
    return table.get(str(code), f"event {code} (no description on file)")


def logon_type_name(code: str) -> str:
    code = str(code).strip()
    return f"{code} {LOGON_TYPES[code]}" if code in LOGON_TYPES else (code or "unknown")


def failure_reason(*codes: str) -> str:
    """Pick the most specific known reason from Status/SubStatus codes."""
    for code in codes:
        reason = LOGON_FAILURE_CODES.get(str(code).strip().lower())
        if reason and code.lower() != "0xc000006d":  # prefer a specific reason
            return reason
    for code in codes:
        reason = LOGON_FAILURE_CODES.get(str(code).strip().lower())
        if reason:
            return reason
    return "unknown reason"
