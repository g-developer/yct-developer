"""Run crossed-language paired gold through the built skill CLI; never execute samples."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(args, scratch):
    root, state = scratch / 'repo', scratch / 'state'
    module_for = dict.fromkeys(('go', 'python', 'typescript', 'java'), 'application')
    sources = {}
    expected, expected_obligations = Counter(), Counter()
    cases = json.loads(args.gold.read_text())['cases']
    for case in cases:
        adapter = case['adapter']
        module = module_for.get(adapter, 'configuration')
        for side in ('positive', 'negative'):
            rel = f"{module}/{case['id']}/{side}/{case['path']}"
            sample = case[side]
            sources[rel] = sample['source']
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(sample['source'])
            for sig in sample['expect']:
                expected[rel, adapter, sig['signal_id'], sig['section'], sig['line']] += 1
                expected_obligations[rel, sig['card_id'], sig['signal_id'], sig['section'], sig['line']] += 1
    (root / 'application/go.mod').write_text('module example.invalid/paired-review\n\ngo 1.26.0\n')
    (root / 'configuration/package.json').write_text('{"name":"paired-config","private":true}\n')
    env = dict(os.environ, GOPROXY='off', GOSUMDB='off', GOWORK='off')
    env.pop('GOROOT', None)

    def run(*argv, want=0, input_data=None):
        result = subprocess.run([args.binary, *argv], cwd=root, env=env,
                                input=input_data, text=True, capture_output=True, timeout=120)
        if result.returncode != want:
            raise RuntimeError(f'expected exit {want}, got {result.returncode}: {result.stderr}\n{result.stdout}')
        return json.loads(result.stdout)

    snapshot_flag = () if args.use_default_snapshot else ('--snapshot', args.snapshot)

    def audit(tail=(), want=0, external=False, modules='application,configuration'):
        flags = () if external else ('--no-external',)
        return run('deep-audit', '--root', root, '--modules', modules, *snapshot_flag,
                   '--json', *flags, *tail, want=want)

    report = audit()
    generation = json.loads(args.snapshot.read_text())['generation_id']
    assert report['snapshot_generation'] == generation, report['snapshot_generation']
    observed = Counter((s['file'], s['adapter_kind'], s['signal_id'], s['section_or_symbol'], s['line_start'])
                       for s in report['signals'])
    obs = report['obligations']
    bound = Counter((o['file'], o['card_id'], o['signal_id'], o['section_or_symbol'], o['line_start']) for o in obs)
    if observed != expected or bound != expected_obligations:
        raise AssertionError(f'missing signals: {expected - observed}; extra signals: {observed - expected}; '
                             f'missing bindings: {expected_obligations - bound}; extra bindings: {bound - expected_obligations}')
    assert len({o['obligation_id'] for o in obs}) == len(obs), 'duplicate obligation ID'
    assert report['files_scanned'] == len(sources), report['modules']
    shard_for = lambda path: path.split('/')[0]
    shard_files = Counter(map(shard_for, sources))
    shard_obligations = Counter(shard_for(o['file']) for o in obs)
    exact_modules = {s['module']: (s['files_scanned'], s['obligation_count']) for s in report['modules']}
    assert exact_modules == {m: (count, shard_obligations[m]) for m, count in shard_files.items()}, exact_modules
    one_shard = audit(modules='configuration')
    assert one_shard['files_scanned'] == shard_files['configuration']
    assert {o['obligation_id'] for o in one_shard['obligations']} == {o['obligation_id'] for o in obs if shard_for(o['file']) == 'configuration'}
    for ob in obs:
        end = ob['line_end']
        line = ob['line_start']
        expected_anchor = f"{ob['file']}:{ob['section_or_symbol']}:{line}"
        if end > line:
            expected_anchor += f'-{end}'
        assert ob['anchor'] == expected_anchor, ob
    print(f"deep-audit_exit=0 snapshot={report['snapshot_generation']} cases={len(sources)} TP={sum((expected & observed).values())} FP=0 FN=0 exact_bindings={len(obs)} modules={len(exact_modules)} domains={len({o['domain'] for o in obs})}", flush=True)

    expected_runtime = {(o['card_id'], f"track_b:{o['obligation_id']}@{o['anchor']}") for o in obs}
    for rel in sources:
        event = dict(hook_event_name='PostToolUse', session_id='pair-review', tool_name='Write', tool_input={'file_path': rel})
        run('event', '--host', 'claude', '--root', root, '--state-dir', state, *snapshot_flag,
            input_data=json.dumps(event))
    session_file, = (state / 'sessions').glob('*.json')
    session = json.loads(session_file.read_text())
    actual_runtime = {(i['entity_id'], i['scope_key']) for i in session['rule_instances']
                      if i['scope_key'].startswith('track_b:') and i['obligation_status'] == 'open_required'}
    assert actual_runtime == expected_runtime, (expected_runtime - actual_runtime, actual_runtime - expected_runtime)
    print(f'event_exit=0 events={len(sources)} same_site_and_card={len(actual_runtime)}', flush=True)

    resolution_path = scratch / 'resolutions.json'
    plans = {f"{module_for.get(case['adapter'], 'configuration')}/{case['id']}/positive/{case['path']}": case['minimal_refactor_plan']
             for case in cases}
    resolutions = []
    for o in obs:
        quote = sources[o['file']].splitlines()[o['line_start']-1].strip()
        resolutions.append(dict(obligation_id=o['obligation_id'], verdict='VIOLATED', evidence_file=o['file'],
                                evidence_line=o['line_start'], evidence_quote=quote,
                                minimal_refactor_plan=plans[o['file']]))

    # The thin TS detector correctly asks a question even though the application bounds fan-out.
    safe_rel = 'application/bounded/limited.ts'
    safe_src = ('export async function limited(items: string[], read: (x: string) => Promise<string>) {\n'
                '  if (items.length > 4) throw new RangeError("too many items"); return Promise.all(items.map(read));\n}\n')
    path = root / safe_rel
    path.parent.mkdir()
    path.write_text(safe_src)
    safe_report = audit()
    safe, = [o for o in safe_report['obligations'] if o['file'] == safe_rel and o['line_start'] == 2]
    safe_resolution = dict(obligation_id=safe['obligation_id'], verdict='SAFE', evidence_file=safe_rel, evidence_line=2,
                           evidence_quote='if (items.length > 4) throw new RangeError',
                           rationale='The same site rejects inputs beyond four before creating any async tasks.')
    resolutions.append(safe_resolution)

    def resolve(values, exit_code):
        resolution_path.write_text(json.dumps(values))
        return audit(('--resolutions', resolution_path), want=exit_code)['closure']

    resolved = resolve(resolutions, 0)
    assert resolved['passed'] and resolved['safe_count'] == 1 and resolved['violated_count'] == len(obs), resolved
    print(f"closure_exit=0 SAFE={resolved['safe_count']} VIOLATED={resolved['violated_count']}", flush=True)
    delayed = {k: v for k, v in resolutions[0].items() if k != 'minimal_refactor_plan'}
    delayed.update(verdict='DEFERRED', defer_reason='Change must follow upstream rollout of the new data contract.', owner_or_ticket='data-platform/REVIEW-12')
    pending = resolve([delayed, *resolutions[1:]], 1)
    assert not pending['passed'] and pending['deferred_count'] == 1 and pending['resolved'] == len(resolutions)-1, pending
    print(f"deferred_exit=1 DEFERRED={pending['deferred_count']} still_open=1", flush=True)

    first = resolutions[0]
    for values, marker in [
        ([*resolutions, first], 'duplicate resolution'),
        ([*resolutions, {**first, 'obligation_id': 'not-issued'}], 'unknown obligation_id'),
        ([{**first, 'evidence_file': safe_rel}, *resolutions[1:]], 'evidence must reference reviewed file'),
        ([{**first, 'minimal_refactor_plan': ''}, *resolutions[1:]], 'minimal_refactor_plan'),
        ([{**delayed, 'owner_or_ticket': ''}, *resolutions[1:]], 'owner_or_ticket'),
    ]:
        rejected = resolve(values, 1)
        assert not rejected['passed'] and any(marker in e for e in rejected['errors']), rejected
        print(f'rejected_exit=1 {marker}', flush=True)

    if args.external:
        combined = audit(external=True)
        assert [o['obligation_id'] for o in combined['obligations']] == [o['obligation_id'] for o in safe_report['obligations']]
        for tool in combined['external_tools']:
            print('external_tool=' + json.dumps(tool, ensure_ascii=False, separators=(',', ':')), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument('--snapshot', type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument('--gold', type=Path, default=Path(__file__).with_name('paired.json'))
    parser.add_argument('--use-default-snapshot', action='store_true', help='let event and deep-audit find the snapshot; --snapshot supplies only the expected generation')
    parser.add_argument('--external', action='store_true', help='also run installed local analyzers; do not download tools')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='yct-crosslang-gold-') as directory:
        check(args, Path(directory))


if __name__ == '__main__':
    main()
