"""Approval adapters for a real team: a Slack message a person answers with a reaction, and PagerDuty
paging around any other approval port.

SlackApproval posts the request (Block Kit) with chat.postMessage and polls reactions.get every few
seconds, so it needs no public callback URL. :white_check_mark: approves, :x: rejects. Only reactions
from Slack user IDs on the allow-list count. The first poll that shows a valid answer decides; if one
poll shows both an approval and a rejection, the rejection wins. No answer before the timeout, or a
message that cannot be posted, means "rejected": it never approves by default. Bot token scopes:
chat:write and reactions:read (the bot must be in the channel).

PagerDutyPaging wraps another ApprovalPort: it sends a PagerDuty Events API v2 `trigger` so the
on-call person is paged, lets the wrapped port decide, then sends `resolve`. A paging failure is
logged and never blocks or changes the decision.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from kavach.adapters.httpjson import HttpError, request_json
from kavach.domain.models import RemedyPlan
from kavach.ports import ApprovalPort

log = logging.getLogger("kavach.approvals")
_RISK = re.compile(r"\[(low|medium|high)\]")


def plan_risk(plan: RemedyPlan, summary: str) -> str:
    """The remedy's risk: from the controller's summary ("remedy [medium] on ..."), else the catalogue."""
    m = _RISK.search(summary or "")
    if m:
        return m.group(1)
    try:
        from kavach.remedies.catalog import RemedyCatalog

        return RemedyCatalog.default().get(plan.remedy).risk.value
    except Exception:  # noqa: BLE001 - an unknown remedy still gets asked about
        return "unknown"


def _incident(plan: RemedyPlan) -> str:
    return str(plan.params.get("incident_id", "") or "")


def _mrkdwn(text: str, limit: int = 2900) -> str:
    """Slack escaping: & < > only. Stops text from the cluster (or a model) mentioning @channel or links."""
    text = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ------------------------------------------------------------------- Slack
class SlackApproval(ApprovalPort):
    who = "nobody yet"

    def __init__(self, channel: str, approvers: Union[Sequence[str], Mapping[str, str]], token: str = "",
                 token_env: str = "SLACK_BOT_TOKEN", api: str = "https://slack.com/api", timeout_s: float = 900.0,
                 poll_s: float = 5.0, approve: Sequence[str] = ("white_check_mark",), reject: Sequence[str] = ("x",),
                 http_timeout_s: float = 10.0, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        """`approvers`: Slack user IDs (e.g. "U012AB3CD"), or a mapping ID -> display name for the audit log."""
        if not channel:
            raise ValueError("SlackApproval needs a channel ID")
        self.approvers: Dict[str, str] = (dict(approvers) if isinstance(approvers, Mapping)
                                          else {str(u): "" for u in approvers})
        if not self.approvers:
            raise ValueError("SlackApproval needs at least one approver (Slack user ID): nobody could approve")
        self.channel = channel
        self._token = token
        self.token_env = token_env
        self.api = api.rstrip("/")
        self.timeout_s = float(timeout_s)
        self.poll_s = float(poll_s)
        self.approve = set(approve)
        self.reject = set(reject)
        self.http_timeout_s = http_timeout_s
        self.clock = clock
        self.sleep = sleep
        self.note = ""

    # ------------------------------------------------------------ port
    def request(self, plan: RemedyPlan, summary: str) -> bool:
        self.who, self.note = "nobody (no answer)", ""
        risk = plan_risk(plan, summary)
        try:
            posted = self._call("chat.postMessage", body={
                "channel": self.channel, "text": f"Kavach needs approval: {plan.remedy} [{risk}] on {plan.subject.key()}",
                "blocks": self._blocks(plan, summary, risk), "unfurl_links": False, "unfurl_media": False})
        except HttpError as e:
            log.error("Slack approval request could not be posted: %s", e)
            self.who, self.note = "nobody (the Slack message could not be posted)", str(e)[:300]
            return False  # fail closed
        channel, ts = posted.get("channel") or self.channel, posted.get("ts", "")
        self.note = f"Slack message {channel}/{ts}"
        answer = self._wait(channel, ts)
        if answer is None:
            minutes = self.timeout_s / 60
            self.who = f"nobody (no answer in {minutes:g} min)"
            self._reply(channel, ts, f"No answer from an approver in {minutes:g} min: rejected. "
                                     "Kavach did not make the change.")
            return False
        approved, user = answer
        name = self.approvers.get(user, "")
        self.who = f"{name} (Slack {user})" if name else f"Slack user {user}"
        self._reply(channel, ts, (f"Approved by <@{user}>. Kavach makes the change now." if approved else
                                  f"Rejected by <@{user}>. Kavach did not make the change."))
        return approved

    # ------------------------------------------------------- internals
    def _call(self, method: str, body: Optional[Dict[str, Any]] = None,
              query: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        token = self._token or os.environ.get(self.token_env, "").strip()
        if not token:
            raise HttpError(0, f"no Slack bot token ({self.token_env} is not set)")
        headers = {"Authorization": f"Bearer {token}"}
        url = f"{self.api}/{method}"
        out = (request_json("POST", url, body, headers, timeout=self.http_timeout_s) if body is not None else
               request_json("GET", url, None, headers, query=query, timeout=self.http_timeout_s))
        if not out.get("ok"):
            raise HttpError(200, f"Slack {method}: {out.get('error', 'not ok')}")
        return out

    def _wait(self, channel: str, ts: str) -> Optional[Tuple[bool, str]]:
        deadline = self.clock() + self.timeout_s
        while True:
            wait = self.poll_s
            try:
                msg = self._call("reactions.get", query={"channel": channel, "timestamp": ts, "full": "true"})
                answer = self._answer((msg.get("message") or {}).get("reactions") or [])
                if answer is not None:
                    return answer
            except HttpError as e:  # keep asking until the deadline; never approve on an error
                log.warning("Slack reactions.get failed: %s", e)
                wait = max(wait, e.retry_after or 0.0)
            remaining = deadline - self.clock()
            if remaining <= 0:
                return None
            self.sleep(min(wait, remaining))

    def _answer(self, reactions: List[Dict[str, Any]]) -> Optional[Tuple[bool, str]]:
        yes: List[str] = []
        no: List[str] = []
        for r in reactions:
            name = str(r.get("name", "")).split("::")[0]  # "x::skin-tone-2" -> "x"
            users = [u for u in r.get("users") or [] if u in self.approvers]
            if name in self.reject:
                no += users
            elif name in self.approve:
                yes += users
        if no:
            return False, no[0]
        if yes:
            return True, yes[0]
        return None

    def _reply(self, channel: str, ts: str, text: str) -> None:
        try:
            self._call("chat.postMessage", body={"channel": channel, "thread_ts": ts, "text": text})
        except HttpError as e:  # the decision stands; only the note in the thread is missing
            log.warning("Slack result reply failed: %s", e)

    def _blocks(self, plan: RemedyPlan, summary: str, risk: str) -> List[Dict[str, Any]]:
        approve = " or ".join(f":{n}:" for n in sorted(self.approve))
        reject = " or ".join(f":{n}:" for n in sorted(self.reject))
        fields = [("Remedy", f"`{plan.remedy}`"), ("Risk", risk), ("Target", f"`{plan.subject.key()}`"),
                  ("Incident", f"`{_incident(plan) or 'not given'}`")]
        return [
            {"type": "header", "text": {"type": "plain_text", "text": "Kavach needs approval"}},
            {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{_mrkdwn(v, 500)}"} for k, v in fields]},
            {"type": "section", "text": {"type": "mrkdwn", "text": "*Why*\n" + _mrkdwn(plan.rationale or "not given")}},
            {"type": "section", "text": {"type": "mrkdwn", "text": "*Request*\n```" + _mrkdwn(summary, 2800) + "```"}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": (
                f"React with {approve} to approve or {reject} to reject. Only listed approvers count. "
                f"No answer in {self.timeout_s / 60:g} min = rejected.")}]},
        ]


# --------------------------------------------------------------- PagerDuty
class PagerDutyPaging(ApprovalPort):
    """Pages the on-call person while the wrapped port waits for the decision."""

    SEVERITY = {"high": "critical", "medium": "error", "low": "warning"}

    def __init__(self, inner: ApprovalPort, routing_key: str = "", routing_key_env: str = "PAGERDUTY_ROUTING_KEY",
                 url: str = "https://events.pagerduty.com/v2/enqueue", source: str = "kavach",
                 timeout_s: float = 10.0):
        self.inner = inner
        self._routing_key = routing_key
        self.routing_key_env = routing_key_env
        self.url = url
        self.source = source
        self.timeout_s = timeout_s
        self.sent: List[Dict[str, Any]] = []  # events PagerDuty accepted
        self.failures: List[str] = []

    @property
    def who(self) -> str:  # type: ignore[override]
        return self.inner.who

    @property
    def note(self) -> str:
        inner = getattr(self.inner, "note", "")
        paging = f"PagerDuty paging failed: {self.failures[-1]}" if self.failures else ""
        return "; ".join(x for x in (inner, paging) if x)

    def request(self, plan: RemedyPlan, summary: str) -> bool:
        dedup = self.dedup_key(plan)
        risk = plan_risk(plan, summary)
        self._send({"event_action": "trigger", "dedup_key": dedup, "client": "Kavach", "payload": {
            "summary": f"Kavach needs approval: {plan.remedy} [{risk}] on {plan.subject.key()}"[:1024],
            "source": self.source, "severity": self.SEVERITY.get(risk, "error"),
            "component": plan.subject.key(), "group": plan.subject.namespace or "cluster", "class": plan.remedy,
            "custom_details": {"incident": _incident(plan), "remedy": plan.remedy, "risk": risk,
                               "target": plan.subject.key(), "why": plan.rationale, "request": summary}}})
        try:
            return self.inner.request(plan, summary)
        finally:
            self._send({"event_action": "resolve", "dedup_key": dedup})

    @staticmethod
    def dedup_key(plan: RemedyPlan) -> str:
        incident = _incident(plan)
        if incident:
            return f"kavach-{incident}-{plan.remedy}"[:255]
        digest = hashlib.sha1(json.dumps([plan.remedy, plan.subject.key(), plan.params], sort_keys=True,
                                         default=str).encode("utf-8")).hexdigest()[:16]
        return f"kavach-plan-{digest}"

    def _send(self, event: Dict[str, Any]) -> None:
        key = self._routing_key or os.environ.get(self.routing_key_env, "").strip()
        action = event["event_action"]
        if not key:
            self._failed(action, f"no routing key ({self.routing_key_env} is not set)")
            return
        try:
            request_json("POST", self.url, {"routing_key": key, **event}, timeout=self.timeout_s)
        except Exception as e:  # noqa: BLE001 - paging must never block or change the decision
            self._failed(action, str(e)[:300])
            return
        self.sent.append(event)

    def _failed(self, action: str, why: str) -> None:
        log.warning("PagerDuty %s failed: %s (the approval goes on without paging)", action, why)
        self.failures.append(f"{action}: {why}")
