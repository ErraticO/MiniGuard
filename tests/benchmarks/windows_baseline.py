"""Developer-host baseline, not a clean-install or cold-filesystem benchmark.

Run with PYTHONPATH=src python tests/benchmarks/windows_baseline.py.
Requires psutil in the measurement environment (not an application dependency).
"""
import json
import platform
import statistics
import subprocess
import sys
import time

import psutil

from miniguard.detection.pipeline import DetectionPipeline
from miniguard.domain.models import FieldSegment
from miniguard.domain.planner import PlanBuilder
from miniguard.domain.policy import PolicySet
from miniguard.vault.session_vault import SessionVault


def main():
    startup = []
    peaks = []
    for _ in range(5):
        start = time.perf_counter()
        child = subprocess.Popen([sys.executable, '-c', 'import miniguard.gateway.llm_server; import time; print("ready", flush=True); time.sleep(0.1)'], stdout=subprocess.PIPE)
        child.stdout.readline()
        startup.append((time.perf_counter() - start) * 1000)
        peaks.append(psutil.Process(child.pid).memory_info().rss)
        child.wait(timeout=10)
        child.stdout.close()
    result = {'platform': platform.system(), 'python': platform.python_version(), 'startup_import_ms_median': statistics.median(startup), 'post_import_rss_bytes_max': max(peaks), 'cases': []}
    pipeline = DetectionPipeline.default(accounts=('demo_user',))
    for repetitions in (1, 1000):
        text = 'username=demo_user email=lin@example.test phone=13800000000\n' * repetitions
        segments = (FieldSegment('text', 'tool.output', text),)
        timings = []
        for index in range(31):
            start = time.perf_counter()
            hits = pipeline.inspect_segments(segments)
            PlanBuilder.build(session_id='bench', segments=segments, findings=hits, policy=PolicySet(), vault=SessionVault())
            if index:
                timings.append((time.perf_counter() - start) * 1000)
        result['cases'].append({'utf8_bytes': len(text.encode()), 'samples': len(timings), 'median_ms': statistics.median(timings), 'p95_ms': sorted(timings)[28]})
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
