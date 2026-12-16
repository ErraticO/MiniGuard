"""Encoding must not promote weak guesses into hard credentials."""
import base64

from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import Action, FieldSegment, Finding


def test_decoding_keeps_explicit_evidence_and_drops_heuristic():
    class Detector:
        def detect(self, segment):
            if segment.text != "synthetic-value":
                return []
            return [Finding("custom." + level, "api_key", segment.field_path,
                            0, len(segment.text), "ignored", Action.BLOCK,
                            evidence_level=level, reason_codes=("test_evidence",), context_kind="prose")
                    for level in ("heuristic_suspect", "explicit_literal", "strong_format")]
    raw = base64.b64encode(b"synthetic-value").decode()
    hits = DetectionPipeline([Detector()]).inspect_segments((FieldSegment("text", "tool.output", raw),))
    assert len(hits) == 2
    assert {hit.evidence_level for hit in hits} == {"explicit_literal", "strong_format"}
    for hit in hits:
        assert raw[hit.start:hit.end] == raw
        assert hit.reason_codes == ("test_evidence", "encoded_content")
        assert hit.context_kind == "prose"
        assert hit.recommended_action == Action.BLOCK
