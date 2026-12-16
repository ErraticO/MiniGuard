"""Read-only project quality summaries: python -m miniguard.scan_benchmark PATH ..."""
from collections import Counter
import argparse
import json
from pathlib import Path
import tempfile
import time

from miniguard.projects import ProjectStore, scan_project


def benchmark(workspace: Path) -> dict:
    """Use isolated authorizations; never change project settings or persist values."""
    with tempfile.TemporaryDirectory(prefix='miniguard-benchmark-') as directory:
        store = ProjectStore(directory, workspace, protected=False)
        start = time.monotonic()
        result = scan_project(store)
        coverage = result.coverage
        summary = {
            'status': result.status, 'seconds': round(time.monotonic() - start, 3),
            'files': len(coverage['scanned']), 'bytes': coverage['bytes_read'],
            'unique_values': len(result.findings), 'occurrences': coverage['occurrences'],
            'rule_hits': coverage['rule_hits'], 'stop_reason': coverage['stop_reason'],
            'gaps': {name: len(coverage[name]) for name in ('unsupported', 'limited', 'errors', 'links', 'diagnostics')},
            'rules': dict(sorted(Counter(rule for item in result.findings for rule in item['rules']).items())),
            'evidence': dict(sorted(Counter(level for item in result.findings for level in item['evidence_levels']).items())),
            'diagnostics': dict(sorted(Counter(row['reason'] for row in coverage['diagnostics']).items())),
        }
        result.clear_details()
        return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('paths', nargs='+', type=Path)
    parser.add_argument('--baseline', type=Path, help='Compare with a previously saved JSON summary')
    args = parser.parse_args()
    previous = json.loads(args.baseline.read_text(encoding='utf-8')) if args.baseline else {}
    summaries = {}
    for index, path in enumerate(args.paths, 1):
        key = 'project_' + str(index)  # No private paths or raw values in exported summaries.
        summary = benchmark(path)
        old = previous.get(key, {})
        summary['delta'] = {name: summary[name] - old[name]
                            for name in ('files', 'unique_values', 'occurrences', 'rule_hits')
                            if isinstance(old.get(name), int)}
        summaries[key] = summary
    print(json.dumps(summaries, ensure_ascii=True, indent=2))


if __name__ == '__main__':
    main()
