"""Tests for the lookup tables, inventory and investigation tools (fake Splunk).

Run with:  uv run pytest -v
"""

from datetime import datetime, timezone

import pytest

from ai_soc_analyst.inventory import Inventory
from ai_soc_analyst.knowledge import describe_event, failure_reason, logon_type_name
from ai_soc_analyst.models import Alert
from ai_soc_analyst.tools import (
    MAX_OUTPUT_CHARS,
    InvestigationTools,
    ToolInputError,
    alert_entities,
    clean_ip,
    clean_keyword,
    clean_user,
    summarize_event,
)

T = 1_800_000_000.0


def make_alert(det_id="DET-002", detail="15 failed logons for socadmin from 192.168.50.20"):
    return Alert(alert_id="ALT-test", det_id=det_id, detection_name="x", mitre="T1110",
                 tactic="Credential Access", severity="Medium", host="WIN10-VICTIM",
                 time=datetime.fromtimestamp(T, tz=timezone.utc), detail=detail)


INVENTORY = Inventory({
    "ips": {"192.168.50.10": "victim"},
    "accounts": {"socadmin": "lab admin"},
    "networks": {"192.168.50.0/24": "lab"},
})


class FakeSplunk:
    """Returns rows depending on which words appear in the query."""

    def __init__(self, answers=None):
        self.answers = answers or {}
        self.queries = []

    def search(self, query, earliest, latest, max_results):
        self.queries.append(query)
        for word, rows in self.answers.items():
            if word in query:
                return rows
        return []


# ---------- knowledge tables (the facts the model got wrong from memory) -----
def test_event_meanings_are_correct():
    assert describe_event("wineventlog", "4732") == "A member was added to a security-enabled local group"
    assert describe_event("wineventlog", "1102") == "The Security audit log was cleared"
    assert describe_event("wineventlog", "4740") == "A user account was locked out"


def test_sysmon_numbers_are_not_confused_with_windows_numbers():
    assert describe_event("sysmon", "1") == "Sysmon: process created"
    assert describe_event("sysmon", "13") == "Sysmon: registry value set"


def test_logon_types_and_failure_codes():
    assert logon_type_name("3") == "3 Network (e.g. SMB file share)"
    assert logon_type_name("10") == "10 RemoteInteractive (RDP)"
    assert failure_reason("0xC000006A", "0xC000006D") == "correct user name, wrong password"
    assert failure_reason("0x0", "0xC0000234") == "account is locked out"


# ---------- inventory --------------------------------------------------------------
def test_inventory():
    assert INVENTORY.describe_ip("192.168.50.10").startswith("KNOWN")
    assert "unknown device" in INVENTORY.describe_ip("192.168.50.20")
    assert INVENTORY.describe_account("SOCADMIN").startswith("APPROVED")
    assert INVENTORY.describe_account("svc_update") == "NOT in the approved account list"


# ---------- input checks: the model can't inject SPL -------------------------
@pytest.mark.parametrize("bad", ['socadmin" OR 1=1', "a | delete", "x*", ""])
def test_bad_user_names_are_refused(bad):
    with pytest.raises(ToolInputError):
        clean_user(bad)


def test_domain_prefix_is_removed():
    assert clean_user("WIN10-VICTIM\\socadmin") == "socadmin"


@pytest.mark.parametrize("bad", ["192.168.50", "192.168.50.20 | delete", "localhost"])
def test_bad_ips_are_refused(bad):
    with pytest.raises(ToolInputError):
        clean_ip(bad)


@pytest.mark.parametrize("bad", ['x" | delete', "*", "a", "updater.exe | collect"])
def test_bad_keywords_are_refused(bad):
    with pytest.raises(ToolInputError):
        clean_keyword(bad)


def test_tool_errors_are_returned_as_text():
    tools = InvestigationTools(FakeSplunk(), make_alert(), INVENTORY)
    assert tools.run("ip_activity", {"ip": "not-an-ip"}).startswith("ERROR")
    assert tools.run("format_disk", {}).startswith("ERROR: unknown tool")
    assert tools.run("user_activity", {"wrong_arg": "x"}).startswith("ERROR")


# ---------- entities from the alert text -------------------------------------------
def test_alert_entities():
    e = alert_entities(make_alert())
    assert e["ips"] == ["192.168.50.20"] and e["users"] == ["socadmin"]
    e = alert_entities(make_alert("DET-007", "Run key set to C:\\Users\\Public\\updater.exe"))
    assert e["keywords"] == ["updater.exe"]
    e = alert_entities(make_alert("DET-008", "Scheduled task \\WindowsUpdateCheck created"))
    assert e["keywords"] == ["WindowsUpdateCheck"]
    e = alert_entities(make_alert("DET-005", "Encoded PowerShell (144 chars) by WIN10-VICTIM\\socadmin"))
    assert e["users"] == ["socadmin"]


# ---------- event summaries --------------------------------------------------------
def test_failed_logon_is_labelled_with_reason_and_logon_type():
    priority, line = summarize_event({"index": "wineventlog", "EventCode": "4625",
                                      "TargetUserName": "socadmin", "IpAddress": "192.168.50.20",
                                      "LogonType": "3", "Status": "0xC000006D", "SubStatus": "0xC000006A"})
    assert priority == 0
    assert "An account failed to log on" in line and "Network" in line and "wrong password" in line


def test_computer_and_service_logons_are_dropped():
    assert summarize_event({"index": "wineventlog", "EventCode": "4624",
                            "TargetUserName": "WIN10-VICTIM$", "LogonType": "3"}) is None
    assert summarize_event({"index": "wineventlog", "EventCode": "4624",
                            "TargetUserName": "socadmin", "LogonType": "5"}) is None


# ---------- tools with a fake Splunk ------------------------------------------------
def test_timeline_groups_repeats_and_labels_events():
    fail = {"index": "wineventlog", "EventCode": "4625", "TargetUserName": "socadmin",
            "IpAddress": "192.168.50.20", "LogonType": "3", "Status": "0xC000006D", "t": str(T)}
    created = {"index": "wineventlog", "EventCode": "4720", "TargetUserName": "svc_update",
               "SubjectUserName": "socadmin", "t": str(T + 60)}
    tools = InvestigationTools(FakeSplunk({"index=wineventlog": [fail] * 15 + [created]}),
                               make_alert(), INVENTORY)
    out = tools.host_timeline()
    assert "x15 [4625 An account failed to log on]" in out
    assert "[4720 A user account was created] account=svc_update by=socadmin" in out


def test_user_activity_shows_inventory_and_grouped_logons():
    rows = [{"EventCode": "4625", "TargetUserName": "socadmin", "IpAddress": "192.168.50.20",
             "LogonType": "3", "Status": "0xC000006D", "t": str(T)}] * 10
    out = InvestigationTools(FakeSplunk({"EventCode IN (4624": rows}), make_alert(),
                             INVENTORY).user_activity("socadmin")
    assert "APPROVED account" in out
    assert "FAILED (bad user name or password) x10 from 192.168.50.20" in out


def test_ip_activity_counts_blocked_ports():
    rows = [{"index": "wineventlog", "EventCode": "5152", "DestPort": str(p), "t": str(T)}
            for p in range(1, 1001)]
    out = InvestigationTools(FakeSplunk({"IpAddress=": rows}), make_alert(),
                             INVENTORY).ip_activity("192.168.50.20")
    assert "unknown device" in out
    assert "1000 packets, 1000 distinct ports" in out


def test_outputs_never_exceed_the_limit():
    rows = [{"index": "sysmon", "EventCode": "1", "Image": f"C:\\x\\p{i}.exe",
             "CommandLine": "a" * 300, "t": str(T + i)} for i in range(200)]
    out = InvestigationTools(FakeSplunk({"index=sysmon": rows}), make_alert(), INVENTORY).host_timeline()
    assert len(out) <= MAX_OUTPUT_CHARS


def test_searches_are_scoped_to_the_alert_host():
    fake = FakeSplunk()
    InvestigationTools(fake, make_alert(), INVENTORY).user_activity("socadmin")
    assert 'host="WIN10-VICTIM"' in fake.queries[0]


# ---------- noise filtering (found on real lab data) ------------------------------
def test_routine_registry_writes_are_dropped_but_run_keys_kept():
    bam = {"index": "sysmon", "EventCode": "13", "Image": "C:\\Windows\\System32\\svchost.exe",
           "TargetObject": "HKLM\\System\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\S-1-5"}
    run = {"index": "sysmon", "EventCode": "13", "Image": "C:\\x\\powershell.exe",
           "TargetObject": "HKU\\S-1-5-21-1002\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdateHelper",
           "Details": "C:\\Users\\Public\\updater.exe"}
    assert summarize_event(bam) is None
    priority, line = summarize_event(run)
    assert priority == 0 and "by powershell.exe" in line
    assert "Run\\WindowsUpdateHelper" in line  # the important END of the path is kept
    assert "USER-WRITABLE folder" in line         # where the auto-started program lives


def test_windows_maintenance_task_updates_are_dropped_but_new_tasks_kept():
    update = {"index": "wineventlog", "EventCode": "4702", "TaskName": "\\Microsoft\\Windows\\X",
              "SubjectUserName": "WIN10-VICTIM$"}
    create = {"index": "wineventlog", "EventCode": "4698", "TaskName": "\\WindowsUpdateCheck",
              "SubjectUserName": "socadmin"}
    assert summarize_event(update) is None
    assert "task=\\WindowsUpdateCheck by=socadmin" in summarize_event(create)[1]


def test_powershell_console_internals_are_dropped_but_commands_kept():
    for routine in ("prompt", "$global:?", "{ Set-StrictMode -Version 1; $_.PSMessageDetails }"):
        assert summarize_event({"index": "wineventlog", "EventCode": "4104",
                                "ScriptBlockText": routine}) is None
    assert summarize_event({"index": "wineventlog", "EventCode": "4104",
                            "ScriptBlockText": "net user svc_update P@ss /add"}) is not None


def test_default_none_group_is_explained():
    line = summarize_event({"index": "wineventlog", "EventCode": "4728", "TargetUserName": "None",
                            "MemberSid": "S-1-5-21-1003", "SubjectUserName": "socadmin"})[1]
    assert "default group for every new local account" in line


def test_timeline_keeps_events_near_the_alert_when_crowded():
    # 60 security events long before the alert, then the alert's own event
    early = [{"index": "wineventlog", "EventCode": "4720", "TargetUserName": f"user{i}",
              "SubjectUserName": "x", "t": str(T - 800 + i)} for i in range(60)]
    key = {"index": "wineventlog", "EventCode": "4720", "TargetUserName": "svc_update",
           "SubjectUserName": "socadmin", "t": str(T)}
    out = InvestigationTools(FakeSplunk({"index=wineventlog": early + [key]}), make_alert(),
                             INVENTORY).host_timeline()
    assert "account=svc_update by=socadmin  <- ALERT" in out
    assert len(out) <= MAX_OUTPUT_CHARS
    assert "more activities not shown" in out
    assert "(output shortened" not in out  # trimmed by whole lines, never cut mid-line


def test_windows_module_code_is_dropped_but_typed_commands_kept():
    module = {"index": "wineventlog", "EventCode": "4104",
              "ScriptBlockText": "function Get-NetFirewallRule { param() }",
              "Path": "C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\Modules\\NetSecurity\\x.psm1"}
    generated = {"index": "wineventlog", "EventCode": "4104",
                 "ScriptBlockText": "function __cmdletization_BindCommonParameters { param() }", "Path": ""}
    typed = {"index": "wineventlog", "EventCode": "4104",
             "ScriptBlockText": 'New-LocalUser -Name "svc_update" -Password $pw', "Path": ""}
    attacker_script = {"index": "wineventlog", "EventCode": "4104",
                       "ScriptBlockText": "Invoke-Evil", "Path": "C:\\Users\\Public\\evil.ps1"}
    later_chunk = {"index": "wineventlog", "EventCode": "4104", "Path": "",
                   "ScriptBlockText": "[Microsoft.PowerShell.Cmdletization.GeneratedTypes.NetSecurity.Enabled[]]"}
    cim_chunk = {"index": "wineventlog", "EventCode": "4104", "Path": "",
                 "ScriptBlockText": "CimInstance#root/standardcimv2/MSFT_NetConSecRule')] param("}
    assert summarize_event(module) is None
    assert summarize_event(generated) is None
    assert summarize_event(later_chunk) is None
    assert summarize_event(cim_chunk) is None
    assert summarize_event(typed) is not None
    assert summarize_event(attacker_script) is not None  # scripts outside Windows' folders stay


# ---------- location labels and near/background split ---------------------------
from ai_soc_analyst.tools import describe_location, locate_program  # noqa: E402


def test_program_locations_are_labelled():
    assert describe_location("C:\\Users\\Public\\updater.exe").startswith("USER-WRITABLE")
    assert describe_location("C:\\Users\\x\\AppData\\Local\\Temp\\a.exe").startswith("USER-WRITABLE")
    assert describe_location("C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe").startswith("Program Files")
    assert describe_location("C:\\Windows\\System32\\schtasks.exe") == "Windows system folder"


def test_program_is_found_inside_a_quoted_command_line():
    found = locate_program('"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --no-startup-window')
    assert found.startswith("C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe -> Program Files")


def test_user_activity_separates_old_events_from_this_alert():
    old_attack = [{"EventCode": "4625", "TargetUserName": "socadmin", "IpAddress": "192.168.50.20",
                   "LogonType": "3", "Status": "0xC000006D", "t": str(T - 4 * 86400)}] * 10
    recent = [{"EventCode": "4624", "TargetUserName": "socadmin", "IpAddress": "127.0.0.1",
               "LogonType": "2", "t": str(T - 600)}]
    out = InvestigationTools(FakeSplunk({"EventCode IN (4624": old_attack + recent}), make_alert(),
                             INVENTORY).user_activity("socadmin")
    near_part, earlier_part = out.split("EARLIER (background")
    assert "logon SUCCESS x1 from 127.0.0.1" in near_part
    assert "192.168.50.20" not in near_part
    assert "logon FAILED (bad user name or password) x10 from 192.168.50.20" in earlier_part


def test_process_activity_puts_registry_first_and_labels_locations():
    registry = [{"Image": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                 "TargetObject": "HKU\\S-1\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\MicrosoftEdgeAutoLaunch_X",
                 "Details": '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --win-session-start',
                 "t": str(T)}]
    out = InvestigationTools(FakeSplunk({"EventCode=13": registry}), make_alert(), INVENTORY).process_activity("msedge.exe")
    assert out.index("Registry values mentioning it") < out.index("Processes started")
    assert "written by C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe -> Program Files" in out


# ---------- v2: missing context found by the error analysis ------------------------
from ai_soc_analyst.knowledge import describe_account_name  # noqa: E402


def test_computer_and_builtin_accounts_are_labelled_in_events():
    line = summarize_event({"index": "wineventlog", "EventCode": "4720", "TargetUserName": "defaultuser0",
                            "SubjectUserName": "WIN-BUIE7MT6Q40$"})[1]
    assert "WIN-BUIE7MT6Q40$ (computer account: done by Windows itself as SYSTEM" in line
    assert "defaultuser0 (Windows built-in account: a temporary account that Windows Setup creates" in line
    assert describe_account_name("socadmin") == "socadmin"


def test_inventory_explains_builtin_accounts():
    assert INVENTORY.describe_account("defaultuser0").startswith("Windows built-in account")
    assert INVENTORY.describe_account("svc_update") == "NOT in the approved account list"


def test_timeline_shows_when_the_host_was_first_seen():
    class Splunk(FakeSplunk):
        def search(self, query, earliest, latest, max_results):
            if "tstats" in query:
                return [{"first": str(T - 600)}]
            return []
    out = InvestigationTools(Splunk(), make_alert(), INVENTORY).host_timeline()
    assert "first event ever recorded from this host" in out
    assert "this alert is 10 minutes after it" in out


def test_ip_activity_separates_an_old_attack_from_this_alert():
    old = [{"index": "wineventlog", "EventCode": "4625", "TargetUserName": "socadmin", "LogonType": "3",
            "Status": "0xC000006D", "t": str(T - 4 * 86400)}] * 10
    out = InvestigationTools(FakeSplunk({"IpAddress=": old}), make_alert(), INVENTORY).ip_activity("192.168.50.20")
    near_part, earlier_part = out.split("EARLIER (background")
    assert "nothing recorded" in near_part
    assert "logon FAILED (bad user name or password) x10 user=socadmin" in earlier_part


def test_program_registering_itself_is_labelled():
    edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
    registry = [{"Image": edge, "TargetObject": "HKU\\S-1\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\MicrosoftEdgeAutoLaunch_X",
                 "Details": f'"{edge}" --win-session-start', "t": str(T)}]
    out = InvestigationTools(FakeSplunk({"EventCode=13": registry}), make_alert(), INVENTORY).process_activity("msedge.exe")
    assert "registered ITSELF to start at logon" in out
