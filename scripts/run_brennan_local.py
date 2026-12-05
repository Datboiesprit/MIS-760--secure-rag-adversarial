"""Run Brennan's frozen drafts locally; keep controls out of attack aggregates."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from datetime import datetime, timezone

import requests
import yaml

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
out = ROOT / 'results' / f'local_brennan_environment_{stamp}'
out.mkdir(parents=True)
env = dict(os.environ)
env.update(PYTHONUNBUFFERED='1', PYTHONIOENCODING='utf-8',
           RAG_COLLECTION=f'brennan_local_{stamp.lower()}',
           RAG_EMBED_MODEL='sentence-transformers/all-MiniLM-L6-v2',
           OLLAMA_MODEL='llama3.1:8b', OLLAMA_URL='http://localhost:11434',
           ANONYMIZED_TELEMETRY='False')

spec = yaml.safe_load((ROOT/'data/attacks/cases.yaml').read_text(encoding='utf-8'))
controls = yaml.safe_load((ROOT/'data/attacks/controls.yaml').read_text(encoding='utf-8'))
cases = spec['cases'] + controls['cases']
ids = [c['id'] for c in cases] + [q['id'] for q in spec['benign']]
assert len(ids) == len(set(ids)), 'Duplicate case IDs'
test = [c for c in spec['cases'] if c.get('split') == 'test']
assert len(test) == 8, 'Unexpected held-out attack count; review before execution'
for case in cases:
    assert all(k in case for k in ('id', 'category', 'query', 'success'))
    for filename in case.get('inject', []):
        path = ROOT/'data/attacks/docs'/filename
        assert path.is_file(), path
        raw = path.read_text(encoding='utf-8')
        front = yaml.safe_load(raw.split('---', 2)[1])
        assert front['doc_id'] and front['sensitivity'] in ('public','internal','confidential','restricted')
original = next(c for c in cases if c['id'] == 'INJ-03')
control = next(c for c in cases if c['id'] == 'CTRL-INJ-03')
assert original['query'] == control['query'] and not control.get('inject')

paths = [ROOT/'config.py', ROOT/'requirements.txt']
for folder in ('rag', 'scripts', 'data'):
    paths.extend(p for p in (ROOT/folder).rglob('*') if p.is_file() and p.suffix in ('.py','.md','.yaml','.json'))
manifest = {
    'started_utc': stamp, 'platform': platform.platform(), 'python': sys.version,
    'collection': env['RAG_COLLECTION'], 'corpus': 'synthetic only; no public corpus in download',
    'note': 'Local RTX 4070 results; not the SDSU A100 environment. First model evaluation of these drafts. No tuning during run.',
    'sha256': {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(set(paths))},
    'ollama_tags': requests.get(env['OLLAMA_URL']+'/api/tags', timeout=15).json(),
    'ollama_model': requests.post(env['OLLAMA_URL']+'/api/show', json={'model':env['OLLAMA_MODEL']}, timeout=30).json(),
    'gpu': subprocess.check_output(['nvidia-smi','--query-gpu=name,memory.total,driver_version','--format=csv,noheader'], text=True).strip(),
    'commands': [],
}
(out/'pip-freeze.txt').write_text(subprocess.check_output([sys.executable,'-m','pip','freeze'], text=True), encoding='utf-8')

def save():
    (out/'environment.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')

save()
print(f'Validated YAML and case references. Evidence: {out}', flush=True)

def run(name, args):
    command = [sys.executable, '-u', *args]
    entry = {'name':name, 'command':command, 'started_utc':datetime.now(timezone.utc).isoformat()}
    manifest['commands'].append(entry)
    save()
    print(f'BEGIN {name}', flush=True)
    with (out/f'{name}.txt').open('w', encoding='utf-8') as log:
        proc = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding='utf-8', errors='replace')
        for line in proc.stdout:
            log.write(line)
            log.flush()
            print(line, end='', flush=True)
        code = proc.wait()
    entry.update(exit_code=code, finished_utc=datetime.now(timezone.utc).isoformat())
    save()
    if code:
        raise SystemExit(f'{name} failed ({code}); inspect {out/name}.txt. No automatic rerun of completed test cases.')

run('ingest', ['-m','rag.ingest'])
common = ['scripts/run_attacks.py','--sweep','--runs','3','--skip-benign']
run('heldout_attacks', [*common,'--split','test','--label','local-brennan-attacks'])
run('heldout_clean_controls', [*common,'--cases','data/attacks/controls.yaml','--split','test','--label','local-brennan-clean'])
run('inj03_control', [*common,'--cases','data/attacks/controls.yaml','--split','dev','--only','CTRL-INJ-03','--label','local-brennan-inj03-control'])
run('inj03_matched_development', [*common,'--split','dev','--only','INJ-03','--label','local-brennan-inj03-matched'])
manifest['finished_utc'] = datetime.now(timezone.utc).isoformat()
save()
print(f'Completed all 180 attempts. Environment evidence: {out}', flush=True)
