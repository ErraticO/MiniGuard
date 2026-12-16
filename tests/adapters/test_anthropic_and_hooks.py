"""Tests for Anthropic Messages adapter, Cursor hook, and Web sidebar adapter."""

from __future__ import annotations

from pathlib import Path
import pytest

from miniguard.adapters.anthropic_messages import AnthropicMessagesAdapter
from miniguard.adapters.base import UnsupportedContentError
from miniguard.adapters.cursor_hook import evaluate_cursor_prompt
from miniguard.adapters.web_sidebar import process_web_sidebar_submission
from miniguard.domain.state_machine import ReleaseTicketStore
from miniguard.vault.session_vault import SessionVault


def test_anthropic_messages_parse_and_rebuild() -> None:
    payload = {
        "model": "claude-sonnet-4-5",
        "system": "Help customer 青禾样例公司",
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "check demo_user"}]},
            {
                "role": "assistant",
                "content": [
                    {
                        "type": "tool_use",
                        "id": "toolu_01",
                        "name": "read_log",
                        "input": {"query": "demo_user", "limit": 10},
                    }
                ],
            },
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_01",
                        "content": "username=demo_user password=secret_pw",
                    }
                ],
            },
        ],
    }

    parsed = AnthropicMessagesAdapter.parse(payload)
    paths = {s.field_path: s for s in parsed.segments}
    assert paths["model"].mutable is False
    assert paths["messages[1].content[0].id"].mutable is False
    assert paths["messages[2].content[0].tool_use_id"].mutable is False
    assert paths["messages[2].content[0].content"].channel == "tool.output"

    rebuilt = parsed.rebuild({
        "system": "Help customer 〔客户1〕",
        "messages[0].content[0].text": "check 〔账号1〕",
        "messages[1].content[0].input.query": "〔账号1〕",
        "messages[2].content[0].content": "username=〔账号1〕 password=〔密码已移除〕",
    })
    assert rebuilt["system"] == "Help customer 〔客户1〕"
    assert rebuilt["messages"][1]["content"][0]["input"]["limit"] == 10
    assert rebuilt["messages"][1]["content"][0]["input"]["query"] == "〔账号1〕"
    assert rebuilt["messages"][2]["content"][0]["tool_use_id"] == "toolu_01"
    assert rebuilt["messages"][2]["content"][0]["content"] == "username=〔账号1〕 password=〔密码已移除〕"


def test_anthropic_signed_thinking_is_inspected_and_preserved() -> None:
    thinking = {"type": "thinking", "thinking": "Consider the previous answer.", "signature": "synthetic-signature"}
    encrypted = {"type": "redacted_thinking", "data": "synthetic-encrypted-data"}
    payload = {"messages": [
        {"role": "assistant", "content": [thinking, encrypted, {"type": "text", "text": "OK"}]},
        {"role": "user", "content": "phone=13800000000"},
    ]}
    parsed = AnthropicMessagesAdapter.parse(payload)
    segment = next(s for s in parsed.segments if s.channel == "assistant.thinking")
    assert segment.text == thinking["thinking"]
    assert not segment.mutable
    rebuilt = parsed.rebuild({"messages[1].content": "phone=〔手机号1〕"})
    assert rebuilt["messages"][0]["content"] == payload["messages"][0]["content"]
    assert rebuilt["messages"][1]["content"] == "phone=〔手机号1〕"


@pytest.mark.parametrize("role,block", [
    ("user", {"type": "thinking", "thinking": "text", "signature": "sig"}),
    ("assistant", {"type": "thinking", "thinking": "text"}),
    ("assistant", {"type": "thinking", "thinking": 123, "signature": "sig"}),
    ("user", {"type": "redacted_thinking", "data": "opaque"}),
    ("assistant", {"type": "redacted_thinking", "data": ""}),
])
def test_anthropic_rejects_malformed_thinking(role, block):
    with pytest.raises(UnsupportedContentError):
        AnthropicMessagesAdapter.parse({"messages": [{"role": role, "content": [block]}]})


def test_anthropic_rejects_image_blocks() -> None:
    payload = {
        "model": "claude-sonnet-4-5",
        "messages": [
            {
                "role": "user",
                "content": [{"type": "image", "source": {"type": "base64", "data": "abc"}}],
            }
        ],
    }
    with pytest.raises(UnsupportedContentError):
        AnthropicMessagesAdapter.parse(payload)


def test_cursor_hook_clean_redact_resubmit_and_unreadable_attachment(tmp_path: Path) -> None:
    vault = SessionVault()

    clean = evaluate_cursor_prompt(
        {"prompt": "Refactor helper function"},
        session_id="cursor_1",
        vault=vault,
    )
    assert clean.allow_submit is True

    # Hit replaceable PII -> blocks and offers redacted prompt; resubmitting redacted passes
    hit = evaluate_cursor_prompt(
        {"prompt": "Check log for demo_user and 13800000000"},
        session_id="cursor_1",
        vault=vault,
        accounts=("demo_user",),
    )
    assert hit.allow_submit is False
    assert "〔账号1〕" in hit.redacted_prompt
    assert "〔手机号1〕" in hit.redacted_prompt

    resubmit = evaluate_cursor_prompt(
        {"prompt": hit.redacted_prompt},
        session_id="cursor_1",
        vault=vault,
        accounts=("demo_user",),
    )
    assert resubmit.allow_submit is True

    # Secret -> hard block with no redacted draft
    secret_hit = evaluate_cursor_prompt(
        {"prompt": "use sk-test-fakekey12345678"},
        session_id="cursor_1",
        vault=vault,
    )
    assert secret_hit.allow_submit is False
    assert secret_hit.redacted_prompt == ""

    # Unreadable/unsupported binary attachment -> fail closed
    bin_file = tmp_path / "shot.png"
    bin_file.write_bytes(b"\x89PNG\r\n\x1a\n")
    att_fail = evaluate_cursor_prompt(
        {"prompt": "check attached", "attachments": [{"path": str(bin_file)}]},
        session_id="cursor_1",
        vault=vault,
    )
    assert att_fail.allow_submit is False


def test_web_sidebar_redaction_and_stale_context_protection() -> None:
    vault = SessionVault()
    tickets = ReleaseTicketStore()

    ok = process_web_sidebar_submission(
        {
            "origin": "https://chatgpt.com",
            "expected_origin": "https://chatgpt.com",
            "conversation_id": "conv_1",
            "expected_conversation_id": "conv_1",
            "session_id": "web_s1",
            "text": "请合并青禾样例公司的回访记录，邮箱 lin@example.test",
        },
        vault=vault,
        ticket_store=tickets,
        customers=("青禾样例公司",),
    )
    assert ok.status == "ready_to_inject"
    assert "〔客户1〕" in ok.redacted_text
    assert "〔邮箱1〕" in ok.redacted_text
    assert ok.ticket_id.startswith("tkt_")

    stale = process_web_sidebar_submission(
        {
            "origin": "https://chatgpt.com",
            "expected_origin": "https://chatgpt.com",
            "conversation_id": "conv_2",
            "expected_conversation_id": "conv_1",
            "session_id": "web_s1",
            "text": "hello",
        },
        vault=vault,
        ticket_store=tickets,
    )
    assert stale.status == "stale_context"

    bad_origin = process_web_sidebar_submission(
        {
            "origin": "https://untrusted.example",
            "session_id": "web_s1",
            "text": "hello",
        },
        vault=vault,
        ticket_store=tickets,
    )
    assert bad_origin.status == "blocked"
