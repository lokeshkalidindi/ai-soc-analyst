"""Tests for the Splunk client. They use a fake Splunk, so Splunk doesn't need to run.

Run with:  uv run pytest -v
"""

import json

import httpx
import pytest

from ai_soc_analyst.splunk_client import SplunkClient, SplunkError, prepare_query


# ---------- prepare_query ----------------------------------------------------
def test_adds_search_keyword():
    assert prepare_query("index=sysmon", 10) == "search index=sysmon | head 10"


def test_keeps_pipe_queries_as_they_are():
    assert prepare_query("| makeresults", 5) == "| makeresults | head 5"


def test_macro_query_gets_search_keyword():
    assert prepare_query("`soc_detection_hits`", 3).startswith("search `soc_detection_hits`")


@pytest.mark.parametrize(
    "bad",
    [
        "index=ai_triage | delete",
        "index=sysmon | collect index=other",
        "| makeresults | outputlookup evil.csv",
        "index=x |   SendEmail to=a@b.c",
    ],
)
def test_refuses_commands_that_change_data(bad):
    with pytest.raises(ValueError):
        prepare_query(bad, 10)


def test_refuses_empty_query():
    with pytest.raises(ValueError):
        prepare_query("   ", 10)


# ---------- search() against a fake Splunk ---------------------------------
def fake_splunk(lines, status=200):
    """Build a fake Splunk that answers every request with the given JSON lines."""
    body = "\n".join(json.dumps(line) for line in lines)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, text=body)

    return SplunkClient(base_url="https://fake:8089", transport=httpx.MockTransport(handler))


def test_search_returns_final_rows_only():
    client = fake_splunk([
        {"preview": True, "result": {"det_id": "preview-row"}},
        {"preview": False, "offset": 0, "result": {"det_id": "DET-001"}},
        {"preview": False, "offset": 1, "lastrow": True, "result": {"det_id": "DET-002"}},
    ])
    assert client.search("`soc_detection_hits`") == [{"det_id": "DET-001"}, {"det_id": "DET-002"}]


def test_search_raises_on_splunk_error_message():
    client = fake_splunk([{"preview": False, "messages": [{"type": "FATAL", "text": "Unknown macro"}]}])
    with pytest.raises(SplunkError, match="Unknown macro"):
        client.search("`no_such_macro`")


def test_search_raises_on_http_error():
    client = fake_splunk([], status=500)
    with pytest.raises(SplunkError, match="HTTP 500"):
        client.search("index=sysmon")


def test_sends_token_only_when_set():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("Authorization")
        return httpx.Response(200, json={"entry": [{"content": {"version": "9.4.18"}}]})

    SplunkClient(base_url="https://fake:8089", token="", transport=httpx.MockTransport(handler)).server_info()
    assert seen["auth"] is None

    SplunkClient(base_url="https://fake:8089", token="abc", transport=httpx.MockTransport(handler)).server_info()
    assert seen["auth"] == "Bearer abc"
