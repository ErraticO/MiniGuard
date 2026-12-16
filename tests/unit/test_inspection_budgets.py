"""Shared detector budgets fail closed and never retain cross-request input."""
import base64
from dataclasses import replace

import pytest

from miniguard.detection.base import InspectionError
from miniguard.detection.budget import InspectionLimits, current_budget
from miniguard.detection.bounded_regex import compile
from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import FieldSegment
from miniguard.projects import ProjectStore, scan_project


@pytest.mark.parametrize('limits,text', [
    (InspectionLimits(max_input_chars=5), 'longer'),
    (InspectionLimits(max_candidates=1), 'password="one"\naccount="two"'),
    (InspectionLimits(max_findings=1), 'one@example.invalid two@example.invalid'),
    (InspectionLimits(max_decoded_slices=1), ' '.join(base64.b64encode(v).decode() for v in (b'password=one', b'password=two'))),
    (InspectionLimits(max_decoded_chars=3), base64.b64encode(b'password=one').decode()),
])
def test_shared_budgets_fail_closed(limits, text):
    with pytest.raises(InspectionError):
        DetectionPipeline(limits=limits).inspect_segments((FieldSegment('text', 'test', text),))
    assert current_budget() is None


def test_builtin_regex_timeout():
    pattern = compile('(a+)+$')
    with pytest.raises(InspectionError):
        list(pattern.finditer('a' * 100000 + '!'))


def test_incomplete_structure_is_reported_even_without_findings(tmp_path):
    segment = FieldSegment('sample.json', 'project', '{invalid json', content_hint='sample.json')
    pipeline = DetectionPipeline()
    report = pipeline.inspect_report((segment,))
    assert not report.complete and report.diagnostics
    with pytest.raises(InspectionError):
        pipeline.inspect_segments((segment,))
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    (workspace / 'sample.json').write_text(segment.text)
    store = ProjectStore(tmp_path / 'data', workspace, protected=False)
    result = scan_project(store)
    assert result.status == 'partial'
    assert result.coverage['diagnostics']
    assert result.coverage['limited'] == ['sample.json']


def test_request_cache_is_discarded():
    references = []
    class Observe:
        def detect(self, segment):
            references.append(current_budget())
            return []
    pipeline = DetectionPipeline([Observe()], allow_evasion_decode=False)
    pipeline.inspect_segments((FieldSegment('text', 'test', 'password="sample"'),))
    assert references[0].assignment_reports == {}
    assert current_budget() is None
