"""Tests for the agent loop and the report checks, using a FAKE model and a fake Splunk.

The fake model follows a script (call this tool, then that one, then write this JSON),
so the agent's logic can be tested without Ollama or Splunk running.

Run with:  uv run pytest -v
"""

import json
from datetime import datetime, timezone
from types import SimpleNamespace

from ai_soc_analyst.agent import Agent, wrap_tool_result
from ai_soc_analyst.inventory import Inventory
from ai_soc_analyst.models import Alert
from ai_soc_analyst.report import ReportDraft, finalize_report, is_grounded

T = 1_800_000_000.0
ALERT = Alert(alert_id="ALT-test", det_id="DET-002", detection_name="Brute-force logon", mitre="T1110",
              tactic="Credential Access", severity="Medium", host="WIN10-VICTIM",
              time=datetime.fromtimestamp(T, tz=timezone.utc),
              detail="15 failed logons for socadmin from 192.168.50.20")
INVENTORY = Inventory({"accounts": {"socadmin": "lab admin"}, "networks": {"192.168.50.0/24": "lab"}})

FAILED_LOGONS = [{"index": "wineventlog", "EventCode": "4625", "TargetUserName": "socadmin",
                  "IpAddress": "192.168.50.20", "LogonType": "3", "Status": "0xC000006D",
                  "SubStatus": "0xC000006A", "t": str(T)}] * 10


class FakeSplunk:
    def search(self, query, earliest, latest, max_results):
        return FAILED_LOGONS if "4625" in query else []


def tool_call(name, **arguments):
    return SimpleNamespace(function=SimpleNamespace(name=name, arguments=arguments))


def reply(content="", tool_calls=None):
    return SimpleNamespace(message=SimpleNamespace(role="assistant", content=content, tool_calls=tool_calls))


def good_report(**changes):
    report = {
        "benign_explanation": "A user mistyped a password; contradicted by the unknown source.",
        "hostile_explanation": "Password guessing from an unknown device; supported by 10 failures.",
        "verdict": "malicious", "severity": "high", "confidence": "high",
        "summary": "An unknown device guessed socadmin's password over SMB until the account locked.",
        "evidence": [
            {"fact": "Ten wrong-password failures from the Kali IP",
             "quote": "FAILED (correct user name, wrong password) x10 from 192.168.50.20"},
            {"fact": "The source is not a known asset",
             "quote": "NOT in asset inventory (unknown device)"},
        ],
        "mitre_techniques": [{"id": "T1110.001", "name": "Brute Force: Password Guessing"}],
        "recommended_actions": ["Block 192.168.50.20", "Confirm with the socadmin owner"],
        "unknowns": [],
    }
    report.update(changes)
    return json.dumps(report)


class FakeModel:
    """Plays back a list of replies, and records every request it receives."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def chat(self, model, messages, options, **kwargs):
        self.requests.append({"messages": list(messages), **kwargs})
        return self.replies.pop(0)


def run(replies, **agent_args):
    model = FakeModel(replies)
    agent = Agent(model, FakeSplunk(), INVENTORY, model="fake", **agent_args)
    return agent.investigate(ALERT), model


# ---------- the investigation loop ------------------------------------------------
def test_full_investigation_produces_a_checked_report():
    result, model = run([
        reply(tool_calls=[tool_call("user_activity", user="socadmin")]),
        reply(tool_calls=[tool_call("ip_activity", ip="192.168.50.20")]),
        reply("DONE"),
        reply(good_report()),
    ])
    report = result.report
    assert report.verdict == "malicious"
    assert report.status == "ready_for_review"
    assert len(report.evidence) == 2 and report.rejected_evidence == []
    assert report.tools_used == ["host_timeline()", "user_activity(user=socadmin)", "ip_activity(ip=192.168.50.20)"]
    # the last request asked for the report in the forced JSON shape
    assert model.requests[-1]["format"] == ReportDraft.model_json_schema()


def test_model_starts_with_the_alert_and_the_timeline():
    _, model = run([reply("DONE"), reply(good_report())])
    first_user_message = model.requests[0]["messages"][1]["content"]
    assert "15 failed logons for socadmin from 192.168.50.20" in first_user_message
    assert '<tool_result tool="host_timeline">' in first_user_message


def test_tool_results_are_marked_as_data():
    assert wrap_tool_result("ip_activity", "x").startswith('<tool_result tool="ip_activity">')


def test_repeated_calls_are_not_run_twice():
    result, model = run([
        reply(tool_calls=[tool_call("user_activity", user="socadmin")]),
        reply(tool_calls=[tool_call("user_activity", user="socadmin")]),
        reply("DONE"),
        reply(good_report()),
    ])
    assert result.report.tools_used.count("user_activity(user=socadmin)") == 1
    last_tool_message = model.requests[2]["messages"][-1]["content"]
    assert "already ran this exact call" in last_tool_message


def test_round_limit_stops_a_model_that_never_finishes():
    endless = [reply(tool_calls=[tool_call("host_timeline", minutes_before=i)]) for i in range(1, 4)]
    result, _ = run(endless + [reply(good_report())], max_rounds=3)
    assert any("limit of 3 rounds" in s for s in result.steps)
    assert result.report is not None


def test_invalid_json_gets_one_retry():
    result, model = run([reply("DONE"), reply("{not json"), reply(good_report())])
    assert result.report is not None
    assert "That JSON was invalid" in model.requests[-1]["messages"][-1]["content"]


def test_gives_up_after_two_invalid_reports():
    result, _ = run([reply("DONE"), reply("{bad"), reply("{still bad")])
    assert result.report is None and "valid report" in result.error


def test_bad_tool_arguments_reach_the_model_as_an_error():
    result, model = run([
        reply(tool_calls=[tool_call("ip_activity", ip="not-an-ip")]),
        reply("DONE"),
        reply(good_report()),
    ])
    assert model.requests[1]["messages"][-1]["content"].count("ERROR: invalid IP address") == 1


# ---------- the grounding check -----------------------------------------------------
OBSERVED = ("FAILED (correct user name, wrong password) x10 from 192.168.50.20 type=3 Network\n"
            "Inventory: NOT in asset inventory (unknown device)")


def test_exact_quotes_are_grounded():
    assert is_grounded("wrong password) x10 from 192.168.50.20", OBSERVED)


def test_invented_ip_or_count_is_rejected():
    assert not is_grounded("wrong password) x10 from 192.168.50.99", OBSERVED)
    assert not is_grounded("wrong password) x500 from 192.168.50.20", OBSERVED)


def test_invented_text_is_rejected():
    assert not is_grounded("mimikatz.exe dumped LSASS memory", OBSERVED)


def test_report_with_made_up_evidence_needs_manual_review():
    draft = ReportDraft.model_validate_json(good_report(evidence=[
        {"fact": "Credentials were dumped", "quote": "mimikatz.exe accessed lsass.exe"},
    ]))
    report = finalize_report(draft, ALERT, OBSERVED, [], "fake", False, 1.0)
    assert report.status == "needs_manual_review"
    assert report.evidence == [] and len(report.rejected_evidence) == 1


def test_unknown_mitre_ids_are_removed():
    draft = ReportDraft.model_validate_json(good_report(mitre_techniques=[
        {"id": "T1110", "name": "Brute Force"}, {"id": "Brute force", "name": "?"},
        {"id": "T1050", "name": "Exploit Public-Facing Application"},
    ]))
    report = finalize_report(draft, ALERT, OBSERVED, [], "fake", False, 1.0)
    assert [m.id for m in report.mitre_techniques] == ["T1110"]
    assert any(r.startswith("unknown MITRE technique IDs were removed") for r in report.review_reasons)


def test_mitre_names_are_replaced_with_the_official_ones():
    # seen in testing: the right ID with a wrong name
    draft = ReportDraft.model_validate_json(good_report(mitre_techniques=[
        {"id": "T1547.001", "name": "Exploitation for Credential Access"},
        {"id": "t1547.001", "name": "duplicate"},
    ]))
    report = finalize_report(draft, ALERT, OBSERVED, [], "fake", False, 1.0)
    assert [(m.id, m.name) for m in report.mitre_techniques] == [
        ("T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder")]


def test_quotes_that_are_too_short_to_prove_anything_are_rejected():
    assert not is_grounded("by=socadmin", "created by=socadmin at 18:52")


def test_report_asks_for_both_explanations_before_the_verdict():
    fields = list(ReportDraft.model_json_schema()["properties"])
    assert fields.index("benign_explanation") < fields.index("verdict")
    assert fields.index("hostile_explanation") < fields.index("verdict")


def test_quote_stitched_from_different_lines_is_rejected():
    # seen in testing: event ID 4722 combined with the text of the 4732 line
    observed = ("2026-12-18 18:52:16 [4722 A user account was enabled] account=svc_update by=socadmin\n"
                "2026-12-18 18:52:23 [4732 A member was added to a security-enabled local group] "
                "member=S-1-5-21-1003 group=Administrators by=socadmin")
    fake = "4722 A member was added to a security-enabled local group] member=S-1-5-21-1003 group=Administrators"
    real = "4732 A member was added to a security-enabled local group] member=S-1-5-21-1003 group=Administrators"
    assert not is_grounded(fake, observed)
    assert is_grounded(real, observed)


def test_near_match_within_one_line_is_still_accepted():
    observed = "FAILED (correct user name, wrong password) x10 from 192.168.50.20 type=3 Network"
    # small copying slip: missing bracket and a changed word order inside one line
    assert is_grounded("FAILED correct user name, wrong password x10 from 192.168.50.20", observed)


def test_a_single_piece_of_evidence_needs_manual_review():
    draft = ReportDraft.model_validate_json(good_report(evidence=[
        {"fact": "Ten failures", "quote": "FAILED (correct user name, wrong password) x10 from 192.168.50.20"},
    ]))
    report = finalize_report(draft, ALERT, OBSERVED, [], "fake", False, 1.0)
    assert report.status == "needs_manual_review"
    assert any("only 1 piece of evidence" in r for r in report.review_reasons)



def test_quote_with_ellipsis_is_accepted_when_every_part_is_real():
    observed = ("2026-12-18 15:51:54 [4720 A user account was created] account=socadmin by=lokes\n"
                "2026-12-18 15:52:14 [4732 A member was added to a security-enabled local group] "
                "member=S-1-5-21-1002 group=Administrators by=lokes")
    real = "[4720 A user account was created] account=socadmin by=lokes ... group=Administrators by=lokes"
    fake = "[4720 A user account was created] account=socadmin by=lokes ... group=Administrators by=hacker"
    assert is_grounded(real, observed)
    assert not is_grounded(fake, observed)


def test_ellipsis_quote_with_an_invented_prefix_is_rejected():
    observed = "...ARE\\Microsoft\\Windows\\CurrentVersion\\Run\\MicrosoftEdgeAutoLaunch_5660 = 'msedge.exe'"
    invented = "HKLM\\System\\CurrentControlSet\\Services\\...Run\\MicrosoftEdgeAutoLaunch_5660 = 'msedge.exe'"
    assert not is_grounded(invented, observed)
