"""Bounded local-only runtime block notifications; never authorizes a request."""
from __future__ import annotations

import json
import os
import re
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from miniguard.domain.models import Action
from miniguard.management.app import BLOCK_REPORT_MAX_BYTES, _validate_block_item
from miniguard.projects import finding_value

REPORT_URL_ENV = "MINIGUARD_BLOCK_REPORT_URL"
REPORT_TOKEN_ENV = "MINIGUARD_BLOCK_REPORT_TOKEN"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def block_reporter_from_env():
    """Capture the management capability, only for an exact numeric loopback URL."""
    url, token = os.environ.get(REPORT_URL_ENV, ""), os.environ.get(REPORT_TOKEN_ENV, "")
    try:
        parsed = urlsplit(url)
        valid = (parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
                 and parsed.port is not None and 0 < parsed.port <= 65535
                 and parsed.netloc == f"127.0.0.1:{parsed.port}"
                 and parsed.path == "/internal/project-blocks"
                 and not parsed.query and not parsed.fragment)
    except ValueError:
        valid = False
    if not valid or not re.fullmatch(r"[A-Za-z0-9_-]{16,256}", token):
        return None
    opener = build_opener(ProxyHandler({}), _NoRedirect())

    def report(request_id, segments, findings):
        if not isinstance(request_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", request_id):
            return
        segments = tuple(segments)
        items = []
        size = len(json.dumps({"request_id": request_id, "items": []}).encode("utf-8"))
        seen = set()
        for finding in findings:
            value = finding_value(finding, segments)
            if value is None:
                # Retain visible evidence even when its raw span cannot grant
                # authorization. Never substitute canonical or decoded values.
                matching = [s for s in segments if s.field_path == finding.field_path]
                if (len(matching) == 1 and type(finding.start) is int and type(finding.end) is int
                        and 0 <= finding.start < finding.end <= len(matching[0].text)):
                    value = matching[0].text[finding.start:finding.end]
            if value is None or len(value) > 65536:
                continue
            if len(finding.rule_id) > 128 or len(finding.category) > 128:
                continue
            item = {"value": value, "rule_id": finding.rule_id, "category": finding.category,
                    "high_risk": finding.recommended_action == Action.BLOCK,
                    "evidence_levels": [finding.evidence_level],
                    "reason_codes": list(finding.reason_codes), "context_kinds": [finding.context_kind],
                    "can_allowlist": True,
                    "manual_confirm": not (finding.can_authorize
                                           and not finding.rule_id.startswith("evasion.")
                                           and finding.rule_id != "secret.private_key")}
            try:
                _validate_block_item(item)
            except (ValueError, TypeError):
                continue
            encoded = json.dumps(item, ensure_ascii=True).encode("utf-8")
            key = encoded
            if key in seen:
                continue
            if size + len(encoded) + 2 > BLOCK_REPORT_MAX_BYTES:
                continue
            size += len(encoded) + 2
            seen.add(key)
            items.append(item)
            if len(items) >= 64:
                break
        if not items:
            return
        body = json.dumps({"request_id": request_id, "items": items}).encode("utf-8")
        try:
            request = Request(url, data=body, headers={"Authorization": f"Bearer {token}",
                              "Content-Type": "application/json"}, method="POST")
            with opener.open(request, timeout=0.5) as response:
                # No response body is needed; do not accumulate untrusted data.
                pass
        except Exception:
            # Notification failure cannot affect the gateway's blocking decision.
            pass

    return report
