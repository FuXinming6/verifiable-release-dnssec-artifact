"""Recreate a separate Figure 4 alternative from the archived observation records."""
from pathlib import Path
import hashlib, json
root=Path(__file__).resolve().parent.parent
source=root/'experiments/results/20261027T131200Z/semantic_f67/knot_fault_semantic_f67_r5_retry01/knot_publication_faults.json'
expected='80d31d0805fda2d35b06f6a809c4d46ffad7ca081564c7f478b298152c5f8cfc'
assert hashlib.sha256(source.read_bytes()).hexdigest()==expected, 'Archived data digest changed'
script=root/'source_bundle/DNSSEC_Paper_Handoff_20261013/paper/Computers_and_Security_LaTeX/figures/draw_f6_f7_recovery.py'
out=root/'experiments/results/figure4_record_reproducible_20261114.pdf'
code=script.read_text(encoding='utf8')
old='OUT = HERE / "f6_f7_recovery.pdf"'
assert code.count(old)==1
code=code.replace(old, f'OUT = Path({str(out)!r})')
exec(compile(code,str(script),'exec'),{'__file__':str(script),'__name__':'__main__'})
report={'source_sha256':expected,'script_sha256':hashlib.sha256(script.read_bytes()).hexdigest(),
        'output_sha256':hashlib.sha256(out.read_bytes()).hexdigest(),
        'scope':'Separately regenerated vector alternative from archived observations; not the current embedded Word figure. No independent provenance or production recovery rate is established.'}
(out.parent/'figure4_record_reproducible_20261114.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
