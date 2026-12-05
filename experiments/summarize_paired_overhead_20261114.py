#!/usr/bin/env python3
"""Audit and summarize one completed fixed-fixture paired timing campaign."""
import hashlib, json, math, os, platform, statistics, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path
import dns, cryptography

base = Path(__file__).resolve().parent
out = base / 'results/overhead_paired_20261114_fresh'
rows = json.loads((out / 'trials.json').read_text())
meta = json.loads((out / 'metadata.json').read_text())
assert meta['pairs'] == 20 and len(rows) == 40
by_pair = {}
for row in rows:
    assert row['answers'] == {'A': '192.0.2.21', 'B': '192.0.2.21'}
    assert row['arm'] in ('baseline', 'vr')
    pair = by_pair.setdefault(row['pair'], {})
    assert row['arm'] not in pair
    pair[row['arm']] = row
assert set(by_pair) == set(range(1, 21))
assert all(set(p) == {'baseline', 'vr'} for p in by_pair.values())
for s in ('A', 'B'):
    assert hashlib.sha256((out / f'candidate-{s}.zone').read_bytes()).hexdigest() == meta['candidate_sha256'][s]
assert hashlib.sha256((out / 'parent.zone').read_bytes()).hexdigest() == meta['parent_sha256']

def stats(values):
    values = sorted(values)
    return {'n': len(values), 'median_ms': statistics.median(values),
            'p95_nearest_rank_ms': values[math.ceil(.95 * len(values)) - 1],
            'min_ms': values[0], 'max_ms': values[-1]}

fields = ('baseline_checks_ms', 'vr_gate_ms', 'local_commit_ms', 'authority_install_load_ms', 'total_ms')
arms = {arm: {field: stats([r[field] for r in rows if r['arm'] == arm]) for field in fields} for arm in ('baseline', 'vr')}
diff = [pair['vr']['total_ms'] - pair['baseline']['total_ms'] for pair in by_pair.values()]
scripts = [base/'overhead_paired_runner_20261113.py',base/'overhead_full_gate_20261113.py',base/'run_live_zone_receipt_gate.py',base/'dnssec_key_challenges.py',base/'source_bundle_placeholder']
scripts = scripts[:-1]
code = base.parent/'source_bundle/DNSSEC_Paper_Handoff_20261013/code/v2_reference/methods'
scripts += [code/'release_transaction.py',code/'verifiable_release_v2.py',Path(__file__).resolve()]
def version(argv):
    p = subprocess.run(argv, text=True, capture_output=True, timeout=10)
    return (p.stdout + p.stderr).strip()
report = {'summarized_at_utc': datetime.now(timezone.utc).isoformat(), 'scope':meta['scope'],
          'arms': arms, 'paired_total_difference_ms': stats(diff),
          'validation': {'complete_pairs': len(by_pair), 'both_authorities_returned_signed_expected_answer': True,
                         'candidate_and_parent_hashes_match_metadata': True},
          'environment': {'platform':platform.platform(), 'python':sys.version, 'logical_cpus':os.cpu_count(),
                          'dnspython':dns.__version__, 'cryptography':cryptography.__version__,
                          'knot':version(['knotd','-V']), 'bind':version(['dnssec-verify','-V'])},
          'source_sha256':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in scripts},
          'limits':'Fixed candidate and keys reused across sequential trials on one WSL2 host. Timing excludes candidate generation, key setup, server startup, live parent/resolver, real networking, and hardware HSM. Baseline policy is weaker than VR; not an equal-security performance comparison.'}
(out/'summary.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps({'arms':arms,'paired_total_difference_ms':stats(diff),'validation':report['validation']},indent=2))
