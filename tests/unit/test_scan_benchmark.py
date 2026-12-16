"""Repeatable summaries contain counts, never candidate values or private paths."""
from miniguard.scan_benchmark import benchmark


def test_safe_repeatable_scan_summary(tmp_path):
    workspace = tmp_path / 'private-project'
    workspace.mkdir()
    (workspace / '.env').write_text('password=DemoPass123')
    one = benchmark(workspace)
    two = benchmark(workspace)
    assert one['unique_values'] == two['unique_values'] == 1
    assert one['rules'] == two['rules']
    assert 'DemoPass123' not in repr(one)
    assert str(workspace) not in repr(one)
    assert one['status'] == 'complete'
