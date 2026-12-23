"""Join manifest decisions to independently replayed Knolo rule receipts."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import os
from checker import validate, load_manifest
from verify_pack import QUERIES

RULE_SOURCES = {'CP-PAIR': 'rules/pair.md',
 'CP-BYTES': 'rules/bytes.md',
 'CP-COPIES': 'rules/copies.md'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('checkout', type=Path)
    p.add_argument('evidence', type=Path)
    p.add_argument('manifest', type=Path)
    p.add_argument('root', type=Path)
    args = p.parse_args()
    cli = args.checkout.resolve() / 'packages/cli/bin/knolo.mjs'
    evidence = args.evidence.resolve()
    image = evidence / 'pack/files.v5'
    try:
        result = validate(load_manifest(args.manifest), args.root)
    except (ValueError, OSError) as exc:
        p.exit(2, f"invalid input: {exc}\n")
    summary = json.loads((evidence / 'summary.json').read_text(encoding='utf-8'))
    image_digest = hashlib.sha256(image.read_bytes()).hexdigest()
    if image_digest != summary['sha256']:
        raise ValueError('image digest does not match the recorded pin')
    bindings = {}
    with tempfile.TemporaryDirectory(prefix='copyproof-report-') as home:
        env = {'PATH': os.environ['PATH'], 'HOME': home, 'LANG': 'C.UTF-8'}

        def knolo(*argv):
            run = subprocess.run(['node', str(cli), *map(str, argv)], capture_output=True,
                                 text=True, env=env, cwd=home, timeout=60)
            if run.returncode:
                raise ValueError(f'Knolo {argv[0]} {argv[1]} exited {run.returncode}')
            return json.loads(run.stdout)

        for rule, phrase in QUERIES.items():
            bundle = evidence / f'{rule}.receipt.json'
            record = knolo('receipt', 'verify', bundle, '--pack', image)
            receipt = json.loads(bundle.read_text(encoding='utf-8'))['receipt']
            query = summary['queries'][rule]
            if (not record['ok'] or record['integrity'] != 'record-and-replay' or record['decision'] != 'allow'
                    or record['receiptId'] != query['receipt_id'] or record['stateRoot'] != query['stateRoot']
                    or record['byteSha256'] != image_digest):
                raise ValueError(f'unexpected receipt or pin: {rule}')
            # A valid receipt is not necessarily a receipt for THIS rule. The
            # expected rule and query come from the code, not the saved summary.
            if query['query'] != phrase or receipt['query'] != phrase:
                raise ValueError(f'unexpected rule query: {rule}')
            direct = knolo('v5', 'query', image, f'FROM chunk SEARCH "{phrase}" LIMIT 8', '--json')
            hits = direct['hits']
            expected = [hit for hit in hits
                        if hit['snippet'].startswith(f'source: {RULE_SOURCES[rule]} ')
                        and f'# {rule} — ' in hit['snippet']]
            if direct['stateRoot'] != record['stateRoot'] or len(expected) != 1:
                raise ValueError(f'expected unique rule chunk not found: {rule}')
            object_id = expected[0]['objectId']
            # Raw V5 and MCP may rank the same hits differently. Match the
            # independent set, but require the expected source as MCP top hit.
            independent = {hit['objectId'] for hit in hits}
            returned = [hit['objectId'] for hit in receipt['returned']]
            authorized = receipt['authorization']['allowedHits']
            if (not returned or returned[0] != object_id
                    or receipt['hitCount'] != len(returned)
                    or len(returned) != len(independent)
                    or set(returned) != independent
                    or any(hit['kind'] != 'chunk' for hit in authorized)
                    or len(authorized) != len(independent)
                    or {hit['objectId'] for hit in authorized} != independent):
                raise ValueError(f'receipt did not return expected rule chunk: {rule}')
            # Recompute citation instead of trusting previously stored citation output.
            citation = knolo('receipt', 'cite', bundle, '--pack', image)
            bindings[rule] = {'receipt': bundle.name, 'receiptId': record['receiptId'],
                              'rule_source': RULE_SOURCES[rule], 'rule_object_id': object_id,
                              'citation': citation}
    # Bind every decision to the independently replayed rule receipt.
    rows = result.get('captures', [result])
    for item in rows:
        item['checks'] = {rule: {'decision': decision, 'rule_receipt': bindings[rule]['receipt']} for rule, decision in item['checks'].items()}
    print(json.dumps({'preflight': result, 'rule_receipts': bindings, 'limitation': 'The receipt verifies retrieval of rule text, not the truth or correctness of the decision.'}, indent=2, ensure_ascii=False))

if __name__ == '__main__':
    main()
