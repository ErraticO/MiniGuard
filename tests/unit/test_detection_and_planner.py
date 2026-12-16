"""Unit tests for the 5-tier detection pipeline, overlap resolution, and PlanBuilder."""

from __future__ import annotations

import base64
import pytest

from miniguard.detection.base import InspectionError
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import Action, FieldSegment, Finding, Mode
from miniguard.domain.planner import PASSWORD_MASK_TOKEN, PlanBuilder
from miniguard.domain.policy import PolicySet
from miniguard.vault.session_vault import SessionVault


def _run_plan(
    text: str,
    *,
    accounts: tuple[str, ...] = ("demo_user",),
    customers: tuple[str, ...] = ("青禾样例公司",),
    mode: Mode = Mode.AUTO,
    vault: SessionVault | None = None,
    session_id: str = "sess_1",
    mutable: bool = True,
):
    vault = vault or SessionVault()
    pipeline = DetectionPipeline.default(accounts=accounts, customers=customers)
    seg = FieldSegment(field_path="input[0]", channel="tool.output", text=text, mutable=mutable)
    findings = pipeline.inspect_segments((seg,))
    plan = PlanBuilder.build(
        session_id=session_id,
        segments=(seg,),
        findings=findings,
        policy=PolicySet(mode=mode),
        vault=vault,
    )
    return plan, vault


def test_account_field_and_exact_list_boundary() -> None:
    text = "账号=demo_user 独立出现demo_user 保留demo_user2 但是账号=demo_user2 要替换"
    plan, _ = _run_plan(text, accounts=("demo_user",))
    assert plan.decision == Action.ALLOW
    out = plan.patched_texts["input[0]"]
    assert "账号=〔账号1〕" in out
    assert "独立出现〔账号1〕" in out
    assert "保留demo_user2" in out
    assert "但是账号=〔账号2〕" in out


def test_cn_mobile_normalization_and_no_long_number_slicing() -> None:
    text = "请回电13800000000，或者联系 +86 138 0000 0000；订单号9991380000000011保留"
    plan, _ = _run_plan(text, accounts=(), customers=())
    assert plan.decision == Action.ALLOW
    out = plan.patched_texts["input[0]"]
    assert out.count("〔手机号1〕") == 2
    assert "13800000000" not in out.split("订单号")[0]
    assert "9991380000000011" in out


def test_password_assignment_rules_and_non_credential_boundaries() -> None:
    text = (
        '{"password": "example-only", "empty": "", "note": "密码字段不能为空"} '
        "password=my_secret_pw arbitraryStringWithoutLabel"
    )
    plan, _ = _run_plan(text, accounts=(), customers=())
    assert plan.decision == Action.ALLOW
    out = plan.patched_texts["input[0]"]
    assert f'"password": "{PASSWORD_MASK_TOKEN}"' in out
    assert f"password={PASSWORD_MASK_TOKEN}" in out
    assert "密码字段不能为空" in out
    assert "arbitraryStringWithoutLabel" in out


def test_password_containing_api_key_triggers_block() -> None:
    text = "password=sk-test-fakekey12345678"
    plan, _ = _run_plan(text, accounts=(), customers=())
    assert plan.decision == Action.BLOCK
    assert plan.patched_texts == {}


def test_evasion_decoder_blocks_base64_and_url_encoded_secrets() -> None:
    encoded = base64.b64encode(b"token=sk-test-fakekey12345678").decode("ascii")
    plan_b64, _ = _run_plan(f"payload={encoded}", accounts=(), customers=())
    assert plan_b64.decision == Action.BLOCK
    assert plan_b64.blocked_rule_id.startswith("evasion.base64.")

    plan_url, _ = _run_plan("q=%73%6B%2D%74%65%73%74%2D%66%61%6B%65%6B%65%79%31%32%33%34%35%36", accounts=(), customers=())
    assert plan_url.decision == Action.BLOCK
    assert plan_url.blocked_rule_id.startswith("evasion.url.")


def test_placeholder_collision_avoidance_and_customer_consistency() -> None:
    text = "原文已有〔客户1〕，现在回访青禾样例公司和青禾样例公司，联系 lin@example.test"
    plan, _ = _run_plan(text, accounts=(), customers=("青禾样例公司",))
    assert plan.decision == Action.ALLOW
    out = plan.patched_texts["input[0]"]
    assert "原文已有〔客户1〕" in out
    assert out.count("〔客户2〕") == 2
    assert "〔邮箱1〕" in out


def test_partial_overlap_and_immutable_field_block() -> None:
    seg = FieldSegment(field_path="f", channel="prompt.input", text="abcdef", mutable=True)
    f1 = Finding("r1", "account", "f", 0, 4, "abcd", Action.TOKENIZE)
    f2 = Finding("r2", "email", "f", 2, 6, "cdef", Action.TOKENIZE)
    plan = PlanBuilder.build(
        session_id="s1",
        segments=(seg,),
        findings=[f1, f2],
        policy=PolicySet(mode=Mode.AUTO),
        vault=SessionVault(),
        unattended_agent=True,
    )
    assert plan.decision == Action.BLOCK

    imm_plan, _ = _run_plan("demo_user", accounts=("demo_user",), mutable=False)
    assert imm_plan.decision == Action.BLOCK


def test_fail_closed_on_detector_exception() -> None:
    class _BrokenDetector:
        def detect(self, segment: FieldSegment) -> list[Finding]:
            raise RuntimeError("boom")

    pipeline = DetectionPipeline(detectors=[_BrokenDetector()])
    seg = FieldSegment(field_path="f", channel="prompt.input", text="hello")
    with pytest.raises(InspectionError):
        pipeline.inspect_segments((seg,))
