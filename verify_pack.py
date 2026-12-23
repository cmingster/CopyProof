"""Build, mount, query, export and verify CopyProof with a local Knolo checkout.
No external services, registries or model calls. Output must be a new directory.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parent
QUERIES = {'CP-PAIR': 'declared capture role pair',
 'CP-BYTES': 'exact copy byte verification',
 'CP-COPIES': 'distinct verified copy groups'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    repo = args.checkout.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    box = repo / 'packages/box/bin/knolo-box.mjs'
    cli = repo / 'packages/cli/bin/knolo.mjs'
    mcp = repo / 'packages/mcp/bin/knolo-mcp.mjs'

    def run(script, *argv, home, save=None):
        # Explicit environment: no real HOME, credentials, proxy tokens or API keys.
        env = {'PATH': os.environ['PATH'], 'HOME': str(home), 'LANG': 'C.UTF-8'}
        cmd = ['node', str(script), *map(str, argv)]
        result = subprocess.run(cmd, check=False, capture_output=True, text=True, env=env, cwd=home, timeout=120)
        if save is not None:
            (output / save).write_text(result.stdout, encoding='utf-8')
        if result.returncode:
            raise RuntimeError(f'{script.name} {argv[0]} failed: {result.stdout}\n{result.stderr}')
        return result.stdout

    with tempfile.TemporaryDirectory(prefix='copyproof-') as tmp:
        publisher = Path(tmp) / 'publisher'; publisher.mkdir()
        receiver = Path(tmp) / 'receiver'; receiver.mkdir()
        (publisher / 'skills').mkdir(); (publisher / 'managed-skills').mkdir()
        shutil.copytree(ROOT / 'rules', publisher / 'rules')
        config = publisher / 'box.json'
        run(box, 'init', '--config', config, '--skills', publisher / 'skills', '--managed-skills', publisher / 'managed-skills', '--files', publisher / 'rules', '--agent', 'publisher', home=publisher)
        run(box, 'build', '--config', config, home=publisher, save='build.json')
        run(box, 'export', '--config', config, '--out', output / 'pack', '--license', 'Apache-2.0', home=publisher, save='export.json')
        pack = output / 'pack' / 'files.v5'
        policy = output / 'pack' / 'policy.json'
        # Export copies image bytes; policy is a separately generated artifact.
        box_config = json.loads(config.read_text(encoding='utf-8'))
        shutil.copyfile(Path(box_config['output']) / 'policy.json', policy)
        if not pack.exists() or not policy.exists():
            raise RuntimeError('export did not create expected pack and policy files')
        sha = hashlib.sha256(pack.read_bytes()).hexdigest()
        run(cli, 'verify', pack, home=receiver, save='verify-image.json')
        config = receiver / 'mcp.json'; audit = receiver / 'audit'; audit.mkdir()
        run(cli, 'mount', 'add', f'sha256:{sha}', '--path', pack, '--policy', policy, '--config', config, '--id', 'copyproof', '--agent', 'receiver', '--audit-dir', audit, home=receiver, save='mount.json')
        env = {'PATH': os.environ['PATH'], 'HOME': str(receiver), 'LANG': 'C.UTF-8'}
        with open(output / 'mcp-stderr.log', 'w', encoding='utf-8') as errors:
            proc = subprocess.Popen(['node', str(mcp), '--config', str(config)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, text=True, encoding='utf-8', cwd=receiver, env=env)
            responses = queue.Queue()
            def read():
                for line in proc.stdout:
                    try:
                        responses.put(json.loads(line))
                    except json.JSONDecodeError:
                        responses.put({'unexpected': line})
                responses.put(None)
            threading.Thread(target=read, daemon=True).start()
            counter = 0
            def send(method, params=None, notify=False):
                nonlocal counter
                counter += 1
                message = {'jsonrpc': '2.0', 'method': method}
                if params is not None:
                    message['params'] = params
                if not notify:
                    message['id'] = counter
                proc.stdin.write(json.dumps(message) + '\n'); proc.stdin.flush()
                if notify:
                    return None
                for _ in range(100):
                    response = responses.get(timeout=30)
                    if response is None:
                        raise RuntimeError('MCP ended unexpectedly')
                    if response.get('id') == counter:
                        if 'error' in response:
                            raise RuntimeError(response['error'])
                        return response['result']
                raise RuntimeError('MCP response not received')
            try:
                initial = send('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'copyproof-test', 'version': '1.0.0'}})
                if initial['protocolVersion'] != '2025-11-25':
                    raise RuntimeError('unexpected MCP protocol')
                send('notifications/initialized', notify=True)
                tools = send('tools/list')
                assert 'knolo_search' in [item['name'] for item in tools['tools']]
                summary = {}
                for rule, query in QUERIES.items():
                    result = send('tools/call', {'name': 'knolo_search', 'arguments': {'query': query, 'imageIds': ['copyproof']}})
                    (output / f'{rule}.query.json').write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
                    assert not result.get('isError'), result
                    data = result['structuredContent']
                    hit = data['hits'][0]
                    assert rule in hit['excerpt'], hit
                    assert hit['imageId'] == 'copyproof'
                    receipt = data['receipts'][0]['receiptId']
                    assert (audit / f'{receipt}.json').is_file(), receipt
                    bundle = output / f'{rule}.receipt.json'
                    run(cli, 'receipt', 'export', receipt, '--config', config, '--out', bundle, '--redact', home=receiver, save=f'{rule}.export.json')
                    run(cli, 'receipt', 'verify', bundle, '--pack', pack, home=receiver, save=f'{rule}.verify.json')
                    run(cli, 'receipt', 'cite', bundle, '--pack', pack, '--out', output / f'{rule}.citation.json', home=receiver, save=f'{rule}.cite-log.json')
                    summary[rule] = {'query': query, 'receipt_id': receipt, 'stateRoot': hit['stateRoot'], 'top_hit': hit['excerpt'], 'receipt_verified': True}
                (output / 'summary.json').write_text(json.dumps({'sha256': sha, 'queries': summary}, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
                print(f'PASS: {len(summary)} rules retrieved as top hits; receipts exported, verified and cited; sha256={sha}')
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()

if __name__ == '__main__':
    main()
