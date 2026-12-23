"""Phase 3: the investigation tools.

These are the ONLY ways the AI can look at data. Each tool:
  * runs a fixed, read-only Splunk search (the model never writes SPL itself)
  * checks every value the model passes in (so it can't inject SPL)
  * returns a SHORT text summary with every event labelled from knowledge.py,
    so it fits in the model's 8K context and the model doesn't have to guess meanings

Tools (all scoped to the alert's host and time):
  host_timeline(minutes_before, minutes_after)  - what happened on the host around the alert
  user_activity(user)                           - logons and account changes for one account
  ip_activity(ip)                               - everything one IP address did
  process_activity(keyword)                     - processes/scripts matching a name, and what they did
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from datetime import datetime

from .inventory import Inventory
from .knowledge import describe_account_name, describe_event, failure_reason, logon_type_name
from .models import Alert

MAX_OUTPUT_CHARS = 2500       # ~600 tokens per tool result
TIMELINE_MAX_LINES = 30
NEAR_ALERT_SECONDS = 2 * 3600  # "near the alert" = within 2 hours
DAY = 86400
HOUR = 3600


class ToolInputError(ValueError):
    """The model passed a value that isn't allowed. The message is shown to the model."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _v(row: dict, name: str) -> str:
    """Field value as clean text. '-' (Windows' 'empty') becomes ''."""
    value = row.get(name, "")
    if isinstance(value, list):
        value = value[0] if value else ""
    value = str(value).strip()
    return "" if value == "-" else value


def _q(value: str) -> str:
    """Quote a value for SPL so it can never break out of the string."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ts(epoch: float) -> str:
    return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S")


def _short(text: str, limit: int = 160) -> str:
    text = " ".join(text.split())  # collapse newlines/spaces
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _cap(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    return text[: MAX_OUTPUT_CHARS - 60] + "\n... (output shortened to fit the context window)"


# ---------------------------------------------------------------------------
# Input checks: the model's arguments are untrusted
# ---------------------------------------------------------------------------
_USER_RE = re.compile(r"^[A-Za-z0-9._$ -]{1,64}$")
_KEYWORD_RE = re.compile(r"^[A-Za-z0-9._\-\\/: ]{2,80}$")
_GUID_RE = re.compile(r"^\{[0-9A-Fa-f-]{36}\}$")
_SID_RE = re.compile(r"^S-1-[0-9-]+$")


def clean_user(user: str) -> str:
    user = str(user).strip().split("\\")[-1]  # WIN10-VICTIM\socadmin -> socadmin
    if not _USER_RE.match(user):
        raise ToolInputError(f"invalid user name {user!r}: use a plain account name like socadmin")
    return user


def clean_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        raise ToolInputError(f"invalid IP address {ip!r}: use a plain address like 192.168.50.20") from None


def clean_keyword(keyword: str) -> str:
    keyword = str(keyword).strip()
    if not _KEYWORD_RE.match(keyword):
        raise ToolInputError(
            f"invalid keyword {keyword!r}: use 2-80 letters/digits, e.g. a file name like updater.exe"
        )
    return keyword


def clamp_minutes(value, low: int = 1, high: int = 240) -> int:
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        raise ToolInputError(f"minutes must be a whole number, got {value!r}") from None


# ---------------------------------------------------------------------------
# Hints for the agent: entities mentioned in the alert text
# ---------------------------------------------------------------------------
_IP_IN_TEXT = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USER_PATTERNS = [
    re.compile(r"failed logons for ([^\s,]+)"),
    re.compile(r"New admin account (\S+)"),
    re.compile(r"\bby (?:\S+\\)?(\S+)$"),
]
_FILE_IN_TEXT = re.compile(r"([\w.-]+\.(?:exe|ps1|bat|cmd|dll|vbs|js|txt))", re.IGNORECASE)
_TASK_IN_TEXT = re.compile(r"Scheduled task \\?(\S+) created")


def alert_entities(alert: Alert) -> dict[str, list[str]]:
    """Pull IPs, users and file/task names out of the alert's detail text."""
    detail = alert.detail
    ips = sorted({ip for ip in _IP_IN_TEXT.findall(detail)})
    users: list[str] = []
    for pattern in _USER_PATTERNS:
        for match in pattern.findall(detail):
            for user in match.split(","):
                user = user.strip().split("\\")[-1]
                if user and user not in users:
                    users.append(user)
    keywords = [m for m in _FILE_IN_TEXT.findall(detail)]
    keywords += [m for m in _TASK_IN_TEXT.findall(detail)]
    return {"ips": ips, "users": users, "keywords": list(dict.fromkeys(keywords))}


# ---------------------------------------------------------------------------
# Turning one event into one labelled line
# ---------------------------------------------------------------------------
_NOISE_ACCOUNT = re.compile(
    r"(\$$|^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE)$|^(DWM|UMFD)-\d+$)", re.IGNORECASE
)

# Registry keys attackers use for persistence or defence evasion. Other registry writes
# (firewall rule caches, BAM, task cache, ...) are routine Windows background activity.
_PERSISTENCE_KEY = re.compile(
    r"\\CurrentVersion\\(Run|RunOnce|RunServices|RunServicesOnce)(\\|$)"
    r"|\\Policies\\Explorer\\Run(\\|$)"
    r"|\\Winlogon\\(Shell|Userinit|Notify)"
    r"|\\Image File Execution Options\\"
    r"|\\Services\\[^\\]+\\ImagePath$"
    r"|\\Windows Defender\\"
    r"|\\AppInit_DLLs"
    r"|\\Explorer\\(User )?Shell Folders\\(Common )?Startup",
    re.IGNORECASE,
)

# PowerShell logs its own console internals as 4104 too; these are not commands.
_ROUTINE_SCRIPT = re.compile(
    r"^(prompt|\$global:\?|exit|\{ Set-StrictMode -Version 1; \$_\.\w+ \})$", re.IGNORECASE
)


# 4104 also logs the code of Windows' own PowerShell modules when they load. That code
# comes from these folders (or is auto-generated "cmdletization" code); it is not a command.
_WINDOWS_MODULE_PATH = re.compile(
    r"\\(System32|SysWOW64)\\WindowsPowerShell\\|\\Program Files( \(x86\))?\\WindowsPowerShell\\Modules\\",
    re.IGNORECASE,
)


# Markers of auto-generated module code. Long scripts are logged in several chunks, and
# later chunks have no Path, so they are recognised by these markers instead.
_GENERATED_CODE_MARKERS = ("cmdletization", "ciminstance#root/")


def is_windows_module_code(script: str, path: str) -> bool:
    if _WINDOWS_MODULE_PATH.search(path):
        return True
    lowered = script.lower()
    return any(marker in lowered for marker in _GENERATED_CODE_MARKERS)


# Where a program lives says a lot about it. Program Files and Windows folders need
# administrator rights to write to; user-writable folders are where malware usually drops
# files (the same logic as DET-007's "suspicious_path"). This is a verified fact the model
# can use, like the Event ID labels.
_USER_WRITABLE = re.compile(
    r"\\Users\\Public\\|\\AppData\\|\\Temp\\|\\Downloads\\|\\ProgramData\\|\\Desktop\\",
    re.IGNORECASE,
)
_PATH_IN_TEXT = re.compile(r"[A-Za-z]:\\[^\"'|<>]*?\.(?:exe|dll|ps1|bat|cmd|vbs|js|scr)", re.IGNORECASE)


def describe_location(path: str) -> str:
    """Label a program path: installed software, Windows itself, or a user-writable folder."""
    if not path:
        return "location unknown"
    if _USER_WRITABLE.search(path):
        return "USER-WRITABLE folder (any user can put files here; often abused by malware)"
    if re.search(r"\\Program Files( \(x86\))?\\", path, re.IGNORECASE):
        return "Program Files (installed software; writing here needs administrator rights)"
    if re.search(r"\\Windows\\", path, re.IGNORECASE):
        return "Windows system folder"
    return "other location"


def locate_program(text: str) -> str:
    """Find the program path inside a command line or registry value and label it."""
    match = _PATH_IN_TEXT.search(text or "")
    return f"{match.group(0)} -> {describe_location(match.group(0))}" if match else ""


def describe_gap(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 3600:
        return f"{seconds // 60} minutes"
    if seconds < 2 * 86400:
        return f"{seconds // 3600} hours"
    return f"{seconds // 86400} days"


def _tail(text: str, limit: int) -> str:
    """Shorten from the start: for registry paths and file paths the END matters."""
    text = " ".join(text.split())
    return text if len(text) <= limit else "..." + text[-(limit - 3):]


TIMELINE_FIELDS = (
    "t index EventCode TargetUserName SubjectUserName IpAddress LogonType Status SubStatus "
    "MemberSid MemberName TaskName ServiceName ImagePath Image CommandLine ParentImage User "
    "DestinationIp DestinationPort TargetFilename TargetObject Details ScriptBlockText Path threat"
)


def summarize_event(row: dict) -> tuple[int, str] | None:
    """(priority, labelled line) for one event, or None if it's routine noise.
    Priority 0 = security-relevant, 1 = process/file activity, 2 = network chatter."""
    index, code = _v(row, "index"), _v(row, "EventCode")
    label = f"[{code} {describe_event(index, code)}]"

    if index == "sysmon":
        image = _v(row, "Image").split("\\")[-1] or "?"
        if code == "1":
            return 1, (f"{label} {image} cmd={_short(_v(row, 'CommandLine'), 140)!r} "
                       f"parent={_v(row, 'ParentImage').split(chr(92))[-1]} user={_v(row, 'User')}")
        if code == "3":
            return 2, f"{label} {image} -> {_v(row, 'DestinationIp')}:{_v(row, 'DestinationPort')}"
        if code == "11":
            return 1, f"{label} {_tail(_v(row, 'TargetFilename'), 110)} by {image}"
        if code == "13":
            target_object = _v(row, "TargetObject")
            if not _PERSISTENCE_KEY.search(target_object):
                return None  # routine registry activity
            location = locate_program(_v(row, "Details"))
            return 0, (f"{label} {_tail(target_object, 100)} = "
                       f"{_short(_v(row, 'Details'), 100)!r} by {image}"
                       + (f" [starts: {location}]" if location else ""))
        return 2, label

    target, subject = _v(row, "TargetUserName"), _v(row, "SubjectUserName")
    if code in ("4624", "4625"):
        if _NOISE_ACCOUNT.search(target) or _v(row, "LogonType") == "5":
            return None  # computer accounts / services logging on all the time
        text = (f"{label} user={target} from={_v(row, 'IpAddress') or 'local'} "
                f"type={logon_type_name(_v(row, 'LogonType'))}")
        if code == "4625":
            text += f" reason={failure_reason(_v(row, 'SubStatus'), _v(row, 'Status'))}"
        return 0, text
    who = describe_account_name(subject)
    if code in ("4720", "4722", "4724", "4725", "4726", "4738"):
        return 0, f"{label} account={describe_account_name(target)} by={who}"
    if code in ("4728", "4732", "4733"):
        member = _v(row, "MemberName") or _v(row, "MemberSid")
        if target == "None":
            target = "'None' (Windows' default group for every new local account, routine)"
        return 0, f"{label} member={member} group={target} by={who}"
    if code == "4740":
        return 0, f"{label} account={target}"
    if code in ("4698", "4699", "4702"):
        if code == "4702" and subject.endswith("$"):
            return None  # Windows updating its own maintenance tasks
        return 0, f"{label} task={_v(row, 'TaskName')} by={who}"
    if code in ("1102", "104"):
        return 0, f"{label} by={who or 'unknown'}"
    if code == "7045":
        return 0, f"{label} service={_v(row, 'ServiceName')} path={_short(_v(row, 'ImagePath'), 120)!r}"
    if code == "4104":
        script = _v(row, "ScriptBlockText")
        if _ROUTINE_SCRIPT.match(" ".join(script.split())):
            return None  # PowerShell console internals, not a command
        if is_windows_module_code(script, _v(row, "Path")):
            return None  # Windows' own module code loading, not a command
        return 0, f"{label} script={_short(script, 200)!r}"
    if code in ("1116", "1117"):
        return 0, f"{label} threat={_v(row, 'threat') or 'unknown'}"
    if code == "4648":
        return 0, f"{label} by={who} as={target}"
    return 2, label


# ---------------------------------------------------------------------------
# The tools
# ---------------------------------------------------------------------------
class InvestigationTools:
    """All tools for ONE alert: they search only that alert's host, around its time."""

    def __init__(self, splunk, alert: Alert, inventory: Inventory) -> None:
        self.splunk = splunk
        self.alert = alert
        self.inventory = inventory
        self.t = alert.time.timestamp()
        self.host = alert.host

    def _search(self, query: str, start: float, end: float, max_results: int = 3000) -> list[dict]:
        return self.splunk.search(query, earliest=str(int(start)), latest=str(int(end) + 1),
                                  max_results=max_results)

    # -- host history (shown at the top of the timeline) --------------------------
    def host_history(self) -> str:
        """When did this host's logs start? An alert minutes after the very first event
        happened while Windows was being installed and set up."""
        try:
            rows = self.splunk.search(
                f"| tstats min(_time) as first where index=wineventlog host={_q(self.host)}",
                earliest="0", latest="now", max_results=1,
            )
            first = float(_v(rows[0], "first")) if rows and _v(rows[0], "first") else None
        except Exception:
            first = None
        if first is None:
            return "Host history: unknown."
        return (f"Host history: first event ever recorded from this host at {_ts(first)}; "
                f"this alert is {describe_gap(self.t - first)} after it.")

    # -- 1 ---------------------------------------------------------------------
    def host_timeline(self, minutes_before: int = 15, minutes_after: int = 15) -> str:
        """What happened on the alert's host around the alert time."""
        before, after = clamp_minutes(minutes_before), clamp_minutes(minutes_after)
        start, end = self.t - before * 60, self.t + after * 60
        host = _q(self.host)
        query = (
            f"(index=wineventlog host={host} EventCode IN (4624,4625,4648,4698,4699,4702,4720,4722,"
            f"4724,4725,4726,4728,4732,4733,4738,4740,1102,104,7045,4104,1116,1117))"
            f" OR (index=sysmon host={host} EventCode IN (1,3,11,13))"
            " | rex \"Name='Threat Name'>(?<threat>[^<]+)\""
            f" | eval t=_time | table {TIMELINE_FIELDS}"
        )
        rows = self._search(query, start, end)

        groups: dict[str, list] = {}  # line -> [priority, first_time, count]
        for row in rows:
            summary = summarize_event(row)
            if summary is None:
                continue
            priority, line = summary
            epoch = float(_v(row, "t") or self.t)
            if line in groups:
                groups[line][1] = min(groups[line][1], epoch)
                groups[line][2] += 1
            else:
                groups[line] = [priority, epoch, 1]

        # Most important first: security events before routine ones, then the ones
        # closest to the alert time. Keep as many as fit, show them in time order.
        ranked = sorted(groups.items(), key=lambda kv: (kv[1][0], abs(kv[1][1] - self.t)))
        chosen = ranked[:TIMELINE_MAX_LINES]
        header = [
            f"HOST TIMELINE {self.host}, {_ts(start)} to {_ts(end)} (alert at {_ts(self.t)}).",
            self.host_history(),
            f"{len(rows)} events; routine Windows background activity filtered out; "
            f"{len(groups)} relevant activities.",
        ]

        def render(selection) -> str:
            lines = list(header)
            for line, (_, first, count) in sorted(selection, key=lambda kv: kv[1][1]):
                marker = "  <- ALERT" if abs(first - self.t) < 1 else ""
                lines.append(f"{_ts(first)[11:]} x{count} {line}{marker}")
            hidden = len(groups) - len(selection)
            if hidden:
                lines.append(f"({hidden} more activities not shown: lower priority or further "
                             "from the alert time; use a smaller window to zoom in)")
            if not groups:
                lines.append("No security-relevant events found in this window.")
            return "\n".join(lines)

        text = render(chosen)
        while len(text) > MAX_OUTPUT_CHARS and chosen:
            chosen = chosen[:-1]  # drop the least important line
            text = render(chosen)
        return _cap(text)

    # -- 2 ---------------------------------------------------------------------
    def user_activity(self, user: str) -> str:
        """Logons and account changes for one account: 7 days before the alert to 2 h after."""
        user = clean_user(user)
        start, end = self.t - 7 * DAY, self.t + 2 * HOUR
        query = (
            f"index=wineventlog host={_q(self.host)} EventCode IN (4624,4625,4648,4720,4722,4724,"
            f"4725,4726,4738,4740) (TargetUserName={_q(user)} OR SubjectUserName={_q(user)})"
            " | eval t=_time | table t EventCode TargetUserName SubjectUserName IpAddress LogonType "
            "Status SubStatus TargetSid"
        )
        rows = self._search(query, start, end)

        lines = [f"USER ACTIVITY {user} on {self.host}, {_ts(start)} to {_ts(end)} "
                 f"(alert at {_ts(self.t)}).",
                 f"Inventory: {self.inventory.describe_account(user)}"]

        sids, account_events = set(), []
        logons: Counter = Counter()
        first_seen: dict[tuple, float] = {}
        last_seen: dict[tuple, float] = {}
        for row in rows:
            code, epoch = _v(row, "EventCode"), float(_v(row, "t") or self.t)
            target = _v(row, "TargetUserName")
            if target.lower() == user.lower() and _SID_RE.match(_v(row, "TargetSid")):
                sids.add(_v(row, "TargetSid"))
            if code in ("4624", "4625") and target.lower() == user.lower():
                reason = failure_reason(_v(row, "SubStatus"), _v(row, "Status")) if code == "4625" else ""
                key = (code, _v(row, "IpAddress") or "local", _v(row, "LogonType"), reason)
                logons[key] += 1
                first_seen[key] = min(first_seen.get(key, epoch), epoch)
                last_seen[key] = max(last_seen.get(key, epoch), epoch)
            elif code not in ("4624", "4625"):
                summary = summarize_event({**row, "index": "wineventlog"})
                if summary:
                    account_events.append((epoch, summary[1]))

        # Group memberships are recorded by SID, so look them up with the SIDs found above
        if sids:
            sid_list = ",".join(_q(s) for s in sorted(sids))
            group_rows = self._search(
                f"index=wineventlog host={_q(self.host)} EventCode IN (4728,4732,4733) "
                f"MemberSid IN ({sid_list}) | eval t=_time "
                "| table t EventCode TargetUserName SubjectUserName MemberSid MemberName",
                start, end, max_results=50,
            )
            for row in group_rows:
                summary = summarize_event({**row, "index": "wineventlog"})
                if summary:
                    account_events.append((float(_v(row, "t") or self.t), summary[1]))

        # Separate what happened NEAR this alert from older background, so the model
        # does not mix an unrelated earlier incident into this one.
        def near(epoch: float) -> bool:
            return abs(epoch - self.t) <= NEAR_ALERT_SECONDS

        for title, period in (("NEAR THIS ALERT (within 2 hours)", True),
                              ("EARLIER (background, may be unrelated to this alert)", False)):
            events = sorted((e, text) for e, text in account_events if near(e) == period)
            groups = sorted(((k, c) for k, c in logons.items() if near(first_seen[k]) == period),
                            key=lambda kc: first_seen[kc[0]])
            lines.append(f"{title}:")
            if not events and not groups:
                lines.append("  nothing recorded")
            for epoch, text in events[:10]:
                lines.append(f"  {_ts(epoch)} {text}")
            for key, count in groups:
                code, ip, logon_type, reason = key
                outcome = "logon SUCCESS" if code == "4624" else f"logon FAILED ({reason})"
                lines.append(
                    f"  {outcome} x{count} from {ip} type={logon_type_name(logon_type)} "
                    f"first={_ts(first_seen[key])} last={_ts(last_seen[key])}"
                )
        return _cap("\n".join(lines))

    # -- 3 ---------------------------------------------------------------------
    def ip_activity(self, ip: str) -> str:
        """Everything one IP did towards the host: 7 days before the alert to 2 h after."""
        ip = clean_ip(ip)
        start, end = self.t - 7 * DAY, self.t + 2 * HOUR
        host, qip = _q(self.host), _q(ip)
        query = (
            f"(index=wineventlog host={host} ((EventCode IN (4624,4625) IpAddress={qip})"
            f" OR (EventCode IN (5152,5156,5157) (SourceAddress={qip} OR DestAddress={qip}))))"
            f" OR (index=sysmon host={host} EventCode=3 (DestinationIp={qip} OR SourceIp={qip}))"
            " | eval t=_time | table t index EventCode TargetUserName LogonType Status SubStatus "
            "SourceAddress DestAddress DestPort Image DestinationIp DestinationPort SourceIp"
        )
        rows = self._search(query, start, end, max_results=5000)

        lines = [f"IP ACTIVITY {ip} with {self.host}, {_ts(start)} to {_ts(end)} "
                 f"(alert at {_ts(self.t)}).",
                 f"Inventory: {self.inventory.describe_ip(ip)}"]

        # Everything is split into NEAR THIS ALERT and EARLIER, so activity from an older,
        # unrelated incident is not mistaken for part of this alert.
        def near(epoch: float) -> bool:
            return abs(epoch - self.t) <= NEAR_ALERT_SECONDS

        logons: Counter = Counter()
        first_seen: dict[tuple, float] = {}
        blocked: dict[bool, list[float]] = {True: [], False: []}
        blocked_ports: dict[bool, set[str]] = {True: set(), False: set()}
        connections: Counter = Counter()
        for row in rows:
            index, code, epoch = _v(row, "index"), _v(row, "EventCode"), float(_v(row, "t") or self.t)
            when = near(epoch)
            if index == "wineventlog" and code in ("4624", "4625"):
                reason = failure_reason(_v(row, "SubStatus"), _v(row, "Status")) if code == "4625" else ""
                key = (when, code, _v(row, "TargetUserName"), _v(row, "LogonType"), reason)
                logons[key] += 1
                first_seen[key] = min(first_seen.get(key, epoch), epoch)
            elif index == "wineventlog":
                blocked[when].append(epoch)
                if _v(row, "DestPort"):
                    blocked_ports[when].add(_v(row, "DestPort"))
            elif index == "sysmon":
                image = _v(row, "Image").split("\\")[-1]
                port = _v(row, "DestinationPort")
                direction = "to" if _v(row, "DestinationIp") == ip else "from"
                connections[(when, image, direction, port)] += 1

        for title, period in (("NEAR THIS ALERT (within 2 hours)", True),
                              ("EARLIER (background, may be unrelated to this alert)", False)):
            lines.append(f"{title}:")
            period_logons = sorted(((k, c) for k, c in logons.items() if k[0] == period),
                                   key=lambda kc: first_seen[kc[0]])
            for key, count in period_logons:
                _, code, user, logon_type, reason = key
                outcome = "logon SUCCESS" if code == "4624" else f"logon FAILED ({reason})"
                lines.append(f"  {outcome} x{count} user={user or '?'} "
                             f"type={logon_type_name(logon_type)} first={_ts(first_seen[key])}")
            if blocked[period]:
                ports = sorted(blocked_ports[period], key=lambda p: int(p) if p.isdigit() else 0)
                sample = ", ".join(ports[:15]) + (" ..." if len(ports) > 15 else "")
                lines.append(f"  firewall blocked/dropped {len(blocked[period])} packets, {len(ports)} "
                             f"distinct ports (e.g. {sample}), {_ts(min(blocked[period]))} to "
                             f"{_ts(max(blocked[period]))}")
            for (when, image, direction, port), count in connections.most_common():
                if when == period:
                    lines.append(f"  {image} connected {direction} {ip} port {port} x{count}")
            if not period_logons and not blocked[period] and not any(k[0] == period for k in connections):
                lines.append("  nothing recorded")
        return _cap("\n".join(lines))

    # -- 4 ---------------------------------------------------------------------
    def process_activity(self, keyword: str) -> str:
        """Processes, scripts and registry writes matching a name (e.g. updater.exe),
        24 h before the alert to 2 h after, plus what those processes did next."""
        keyword = clean_keyword(keyword)
        start, end = self.t - DAY, self.t + 2 * HOUR
        host, pattern = _q(self.host), _q(f"*{keyword}*")

        processes = self._search(
            f"index=sysmon host={host} EventCode=1 (Image={pattern} OR CommandLine={pattern}"
            f" OR ParentImage={pattern}) | eval t=_time | table t Image CommandLine ParentImage "
            "User Company Description IntegrityLevel ProcessGuid",
            start, end, max_results=20,
        )
        registry = self._search(
            f"index=sysmon host={host} EventCode=13 (Details={pattern} OR TargetObject={pattern})"
            " | eval t=_time | table t Image TargetObject Details",
            start, end, max_results=10,
        )
        scripts = self._search(
            f"index=wineventlog host={host} EventCode=4104 ScriptBlockText={pattern}"
            " | eval t=_time | table t ScriptBlockText",
            start, end, max_results=5,
        )

        lines = [f"PROCESS ACTIVITY matching {keyword!r} on {self.host}, {_ts(start)} to {_ts(end)} "
                 f"(alert at {_ts(self.t)})."]

        # Most relevant first: auto-start registry values that mention it.
        if registry:
            lines.append("Registry values mentioning it:")
            seen = set()
            for row in registry:
                key = (_v(row, "TargetObject"), _v(row, "Details"))
                if key in seen:
                    continue
                seen.add(key)
                writer = _v(row, "Image")
                location = locate_program(_v(row, "Details"))
                started = location.split(" -> ")[0] if location else ""
                if started and writer and started.lower() == writer.lower():
                    location += " (the program registered ITSELF to start at logon)"
                lines.append(
                    f"  {_ts(float(_v(row, 't') or self.t))} {_tail(_v(row, 'TargetObject'), 100)} "
                    f"= {_short(_v(row, 'Details'), 100)!r}\n"
                    f"    written by {writer} -> {describe_location(writer)}"
                    + (f"\n    program it starts: {location}" if location else "")
                )
                if len(seen) == 3:
                    break

        unique_processes, seen = [], set()
        for row in processes:
            key = (_v(row, "Image").lower(), _short(_v(row, "CommandLine"), 200))
            if key not in seen:
                seen.add(key)
                unique_processes.append(row)
        if unique_processes:
            lines.append(f"Processes started ({len(processes)}, {len(unique_processes)} distinct):")
            for row in unique_processes[:3]:
                image = _v(row, "Image")
                company = _v(row, "Company") or "no publisher info"
                lines.append(
                    f"  {_ts(float(_v(row, 't') or self.t))} {image} (publisher: {company}) "
                    f"user={_v(row, 'User')} integrity={_v(row, 'IntegrityLevel')}\n"
                    f"    location: {describe_location(image)}\n"
                    f"    cmd={_short(_v(row, 'CommandLine'), 160)!r}\n"
                    f"    parent={_v(row, 'ParentImage')}"
                )
        else:
            lines.append("Processes started: none matching.")

        # What did those processes do next? (linked by Sysmon's ProcessGuid)
        guids = [_v(r, "ProcessGuid") for r in unique_processes[:3] if _GUID_RE.match(_v(r, "ProcessGuid"))]
        if guids:
            follow = self._search(
                f"index=sysmon host={host} EventCode IN (3,11,13) ProcessGuid IN "
                f"({','.join(_q(g) for g in guids)}) | eval t=_time | table t index EventCode Image "
                "DestinationIp DestinationPort TargetFilename TargetObject Details",
                start, end, max_results=30,
            )
            shown: list[str] = []
            for row in follow:
                summary = summarize_event({**row, "index": "sysmon"})
                if summary and summary[1] not in shown:
                    shown.append(summary[1])
                    if len(shown) == 1:
                        lines.append("Activity by those processes:")
                    lines.append(f"  {_ts(float(_v(row, 't') or self.t))} {summary[1]}")
                if len(shown) == 5:
                    break

        if scripts:
            lines.append("PowerShell scripts mentioning it (4104):")
            for row in scripts[:3]:
                lines.append(f"  {_ts(float(_v(row, 't') or self.t))} "
                             f"{_short(_v(row, 'ScriptBlockText'), 220)!r}")
        if not (processes or registry or scripts):
            lines.append("Nothing else matched this keyword in the window.")
        return _cap("\n".join(lines))

    # ---------------------------------------------------------------------
    def run(self, name: str, arguments: dict) -> str:
        """Run a tool by name with the model's arguments. Errors come back as text,
        so the model can read the problem and try again."""
        tools = {
            "host_timeline": self.host_timeline,
            "user_activity": self.user_activity,
            "ip_activity": self.ip_activity,
            "process_activity": self.process_activity,
        }
        if name not in tools:
            return f"ERROR: unknown tool {name!r}. Available: {', '.join(tools)}"
        try:
            return tools[name](**(arguments or {}))
        except ToolInputError as exc:
            return f"ERROR: {exc}"
        except TypeError as exc:
            return f"ERROR: wrong arguments for {name}: {exc}"
