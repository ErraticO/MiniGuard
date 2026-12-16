"""Codex catalog and custom-tool blocks must be inspected, not silently skipped."""
import pytest
from miniguard.adapters.openai_responses import OpenAIResponsesAdapter
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import Action
from miniguard.domain.planner import PlanBuilder
from miniguard.domain.policy import PolicySet
from miniguard.vault.session_vault import SessionVault


@pytest.mark.parametrize('text', ['safe description', 'sk-test-fakekey12345678'])
def test_catalog_is_inspected_and_never_rewritten(text):
    payload = {'input': [{'type': 'additional_tools', 'tools': [{'type': 'namespace', 'name': 'functions', 'tools': [{'name': 'exec', 'description': text}]}]}]}
    parsed = OpenAIResponsesAdapter.parse(payload)
    findings = DetectionPipeline.default().inspect_segments(parsed.segments)
    plan = PlanBuilder.build(session_id='test', segments=parsed.segments, findings=findings, policy=PolicySet(), vault=SessionVault())
    assert plan.decision == (Action.ALLOW if text.startswith('safe') else Action.BLOCK)
    assert all(not segment.mutable for segment in parsed.segments)


def test_custom_tool_output_is_redacted():
    payload = {'input': [{'type': 'custom_tool_call', 'name': 'exec', 'call_id': 'call_1', 'input': 'text(1)'}, {'type': 'custom_tool_call_output', 'call_id': 'call_1', 'output': 'username=demo_user'}]}
    parsed = OpenAIResponsesAdapter.parse(payload)
    plan = PlanBuilder.build(session_id='test', segments=parsed.segments, findings=DetectionPipeline.default().inspect_segments(parsed.segments), policy=PolicySet(), vault=SessionVault())
    rebuilt = parsed.rebuild(plan.patched_texts)
    assert rebuilt['input'][1]['output'] == 'username=〔账号1〕'
    assert rebuilt['input'][1]['call_id'] == 'call_1'
