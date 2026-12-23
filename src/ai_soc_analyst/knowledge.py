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


# MITRE ATT&CK Enterprise techniques relevant to Windows endpoint alerts.
# The model is not trusted to remember IDs or names (it confused T1052/T1098 and
# called T1547.001 "Exploitation for Credential Access" in testing). Python keeps only IDs
# found here and replaces the model's name with the official one.
# Source: attack.mitre.org (Enterprise ATT&CK).
MITRE_TECHNIQUES = {
    "T1003": "OS Credential Dumping",
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1016": "System Network Configuration Discovery",
    "T1018": "Remote System Discovery",
    "T1021": "Remote Services",
    "T1021.001": "Remote Services: Remote Desktop Protocol",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1027": "Obfuscated Files or Information",
    "T1033": "System Owner/User Discovery",
    "T1036": "Masquerading",
    "T1036.005": "Masquerading: Match Legitimate Name or Location",
    "T1046": "Network Service Discovery",
    "T1049": "System Network Connections Discovery",
    "T1053": "Scheduled Task/Job",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1057": "Process Discovery",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
    "T1069": "Permission Groups Discovery",
    "T1069.001": "Permission Groups Discovery: Local Groups",
    "T1070": "Indicator Removal",
    "T1070.001": "Indicator Removal: Clear Windows Event Logs",
    "T1070.004": "Indicator Removal: File Deletion",
    "T1071": "Application Layer Protocol",
    "T1078": "Valid Accounts",
    "T1078.003": "Valid Accounts: Local Accounts",
    "T1082": "System Information Discovery",
    "T1083": "File and Directory Discovery",
    "T1087": "Account Discovery",
    "T1087.001": "Account Discovery: Local Account",
    "T1098": "Account Manipulation",
    "T1105": "Ingress Tool Transfer",
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1112": "Modify Registry",
    "T1135": "Network Share Discovery",
    "T1136": "Create Account",
    "T1136.001": "Create Account: Local Account",
    "T1204": "User Execution",
    "T1218": "System Binary Proxy Execution",
    "T1543": "Create or Modify System Process",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1547": "Boot or Logon Autostart Execution",
    "T1547.001": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1548.002": "Abuse Elevation Control Mechanism: Bypass User Account Control",
    "T1562": "Impair Defenses",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1562.002": "Impair Defenses: Disable Windows Event Logging",
    "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
    "T1569": "System Services",
    "T1569.002": "System Services: Service Execution",
}


# Windows built-in accounts. Seeing one created or used is often normal Windows behaviour;
# the model is told what each one is instead of guessing.
# Source: Microsoft documentation on local accounts and Windows Setup (OOBE).
BUILTIN_ACCOUNTS = {
    "administrator": "the built-in local Administrator account (disabled by default)",
    "guest": "the built-in Guest account (disabled by default)",
    "defaultaccount": "a built-in account managed by the system (DSMA), disabled by default",
    "wdagutilityaccount": "a built-in account used by Windows Defender Application Guard",
    "defaultuser0": "a temporary account that Windows Setup creates during installation (first-run setup)",
    "defaultuser100000": "a temporary account that Windows Setup creates during installation (first-run setup)",
}


def describe_account_name(name: str) -> str:
    """Label an account name if it is a computer account or a Windows built-in account."""
    clean = name.strip()
    if not clean:
        return clean
    if clean.endswith("$"):
        return f"{clean} (computer account: done by Windows itself as SYSTEM, not by a person)"
    builtin = BUILTIN_ACCOUNTS.get(clean.lower())
    if builtin:
        return f"{clean} (Windows built-in account: {builtin})"
    return clean
