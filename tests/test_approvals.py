"""SlackApproval and PagerDutyPaging against fake Slack and PagerDuty HTTP servers (no real accounts)."""
from __future__ import annotations

import socket

import pytest

from _fake_http import FakeHttp
from kavach.adapters.approvals import PagerDutyPaging, SlackApproval
from kavach.adapters.memory import StaticApproval
from kavach.domain.models import RemedyPlan, Subject, SubjectKind
from kavach.ports import ApprovalPort

PLAN = RemedyPlan("isolate_pod", Subject(SubjectKind.POD, "batch-1", "shop"),
                  {"pod": "batch-1", "namespace": "shop", "incident_id": "inc77"}, "port scan from batch-1 <!channel>")
SUMMARY = "isolate_pod [high] on pod:shop/batch-1\nwhy: port scan from batch-1\nparams: {'pod': 'batch-1'}"
CHECK, CROSS = "white_check_mark", "x"


class FakeSlack:
    """chat.postMessage and reactions.get. `script(poll)` gives the reactions seen at each poll (1, 2, ...)."""

    def __init__(self, script):
        self.script = script
        self.polls = 0
        self.http = FakeHttp(self.route)

    def route(self, method, path, query, body, headers):
        if headers.get("authorization") != "Bearer xoxb-test":
            return 200, {"ok": False, "error": "invalid_auth"}
        if method == "POST" and path == "/api/chat.postMessage":
            return 200, {"ok": True, "channel": "C42", "ts": "1700000000.000100"}
        if method == "GET" and path == "/api/reactions.get":
            assert query == {"channel": "C42", "timestamp": "1700000000.000100", "full": "true"}
            self.polls += 1
            return 200, {"ok": True, "type": "message", "message": {"reactions": self.script(self.polls)}}
        return 404, {"ok": False, "error": "unknown_method"}

    def posts(self):
        return [r["body"] for r in self.http.requests if r["path"] == "/api/chat.postMessage"]


@pytest.fixture
def slack_server(request):
    servers = []

    def start(script):
        s = FakeSlack(script)
        servers.append(s)
        return s

    yield start
    for s in servers:
        s.http.close()


def slack(server, **kw) -> SlackApproval:
    kw.setdefault("timeout_s", 2.0)
    return SlackApproval("C42", {"U1": "Asha", "U2": "Ravi"}, token="xoxb-test", api=server.http.url + "/api",
                         poll_s=0.01, **kw)


def closed_port_url(path: str = "") -> str:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens here: connection refused
    return f"http://127.0.0.1:{port}{path}"


def test_slack_approve(slack_server):
    server = slack_server(lambda poll: [] if poll < 3 else [{"name": CHECK, "users": ["U1"], "count": 1}])
    port = slack(server)
    assert port.request(PLAN, SUMMARY) is True
    assert port.who == "Asha (Slack U1)" and server.polls == 3
    request, result = server.posts()
    text = str(request["blocks"])
    assert request["channel"] == "C42"
    for part in ("isolate_pod", "high", "pod:shop/batch-1", "inc77", "port scan from batch-1"):
        assert part in text
    assert "<!channel>" not in text and "&lt;!channel&gt;" in text  # text from the cluster cannot ping everyone
    assert result["thread_ts"] == "1700000000.000100" and "Approved by <@U1>" in result["text"]


def test_slack_reject(slack_server):
    server = slack_server(lambda poll: [{"name": CROSS, "users": ["U2"], "count": 1}])
    port = slack(server)
    assert port.request(PLAN, SUMMARY) is False
    assert port.who == "Ravi (Slack U2)"
    assert "Rejected by <@U2>" in server.posts()[-1]["text"]


def test_slack_ignores_people_not_on_the_allow_list(slack_server):
    def script(poll):
        stranger = [{"name": CHECK, "users": ["U999"], "count": 1}]  # would approve if it counted
        return stranger if poll < 4 else stranger + [{"name": CROSS, "users": ["U1"], "count": 1}]

    server = slack_server(script)
    port = slack(server)
    assert port.request(PLAN, SUMMARY) is False
    assert port.who == "Asha (Slack U1)" and server.polls == 4


def test_slack_rejection_wins_when_both_answers_arrive_together(slack_server):
    server = slack_server(lambda poll: [{"name": CHECK, "users": ["U1"], "count": 1},
                                        {"name": "x::skin-tone-3", "users": ["U2"], "count": 1}])
    assert slack(server).request(PLAN, SUMMARY) is False


def test_slack_timeout_rejects(slack_server):
    server = slack_server(lambda poll: [{"name": CHECK, "users": ["U999"], "count": 1}])
    port = slack(server, timeout_s=0.3)
    assert port.request(PLAN, SUMMARY) is False
    assert port.who.startswith("nobody (no answer") and server.polls >= 2
    assert "No answer" in server.posts()[-1]["text"]


def test_slack_down_rejects():
    port = SlackApproval("C42", ["U1"], token="xoxb-test", api=closed_port_url("/api"), timeout_s=5, poll_s=0.01)
    assert port.request(PLAN, SUMMARY) is False
    assert "could not be posted" in port.who


def test_slack_needs_an_approver():
    with pytest.raises(ValueError):
        SlackApproval("C42", [], token="xoxb-test")


class Recording(ApprovalPort):
    """Inner port that records how many PagerDuty events had arrived when it was asked."""

    def __init__(self, answer, pd=None):
        self.answer, self.pd, self.seen = answer, pd, None
        self.who = "Recording"

    def request(self, plan, summary):
        self.seen = len(self.pd.requests) if self.pd else None
        return self.answer


@pytest.fixture
def pagerduty():
    server = FakeHttp(lambda m, p, q, b, h: (202, {"status": "success", "message": "Event processed",
                                                   "dedup_key": b["dedup_key"]}))
    yield server
    server.close()


def test_pagerduty_trigger_then_resolve(pagerduty):
    inner = Recording(True, pagerduty)
    port = PagerDutyPaging(inner, routing_key="R0UTING", url=pagerduty.url + "/v2/enqueue")
    assert port.request(PLAN, SUMMARY) is True
    assert inner.seen == 1  # the page went out before the decision
    trigger, resolve = [r["body"] for r in pagerduty.requests]
    assert [r["path"] for r in pagerduty.requests] == ["/v2/enqueue", "/v2/enqueue"]
    assert trigger["event_action"] == "trigger" and trigger["routing_key"] == "R0UTING"
    assert trigger["dedup_key"] == "kavach-inc77-isolate_pod" == resolve["dedup_key"]
    assert trigger["payload"]["severity"] == "critical" and trigger["payload"]["source"] == "kavach"
    assert "isolate_pod" in trigger["payload"]["summary"]
    assert trigger["payload"]["custom_details"]["incident"] == "inc77"
    assert resolve == {"routing_key": "R0UTING", "event_action": "resolve", "dedup_key": "kavach-inc77-isolate_pod"}
    assert port.who == "Recording" and port.failures == []


@pytest.mark.parametrize("answer", [True, False])
def test_pagerduty_down_does_not_change_the_decision(answer):
    port = PagerDutyPaging(StaticApproval(answer, who="Asha"), routing_key="R0UTING",
                           url=closed_port_url("/v2/enqueue"), timeout_s=2)
    assert port.request(PLAN, SUMMARY) is answer
    assert port.who == "Asha" and len(port.failures) == 2 and port.sent == []
    assert "PagerDuty paging failed" in port.note


def test_pagerduty_error_answer_or_no_key_does_not_change_the_decision(monkeypatch):
    monkeypatch.delenv("PAGERDUTY_ROUTING_KEY", raising=False)
    with FakeHttp(lambda m, p, q, b, h: (500, {"status": "error"})) as broken:
        failing = PagerDutyPaging(StaticApproval(False), routing_key="R0UTING", url=broken.url + "/v2/enqueue")
        assert failing.request(PLAN, SUMMARY) is False and len(failing.failures) == 2
    no_key = PagerDutyPaging(StaticApproval(True), url=closed_port_url())
    assert no_key.request(PLAN, SUMMARY) is True and "no routing key" in no_key.failures[0]


def test_pagerduty_around_slack(slack_server, pagerduty):
    server = slack_server(lambda poll: [{"name": CHECK, "users": ["U2"], "count": 1}])
    port = PagerDutyPaging(slack(server), routing_key="R0UTING", url=pagerduty.url + "/v2/enqueue")
    assert port.request(PLAN, SUMMARY) is True
    assert port.who == "Ravi (Slack U2)"
    assert [r["body"]["event_action"] for r in pagerduty.requests] == ["trigger", "resolve"]
    assert "Slack message C42/1700000000.000100" in port.note
