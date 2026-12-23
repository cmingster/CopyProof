# CopyProof — byte-verified RAW/preview handoff

A local audit for a fictional photography contract requiring a RAW and preview asset per capture. It hashes actual synthetic byte files against a trusted expected SHA-256 and length, requires declared role completeness, and assigns verified file identities to distinct declared copy groups using maximum one-to-one matching (augmenting paths). This prevents a second hardlink pathname from pretending to be an independent copy without incorrectly discarding a genuine alternative file. An exhaustive 3-by-3 graph check compares the matcher with a brute-force oracle for all 512 patterns. The checked files are synthetic .bin fixtures, not real photos.

The fixture has one complete capture (three checks pass), one with a corrupted backing copy and missing group coverage (pair passes, byte and copy checks fail), and one missing its preview (all three fail). Total: four intended passes and five intended failures. Run `python checker.py manifest.example.json fixtures` (exit 1 for the intentionally non-ready sample, 0 all pass, 2 invalid input). Output: `sample-result.json` and the real Knolo-bound `demo-report.json`. Sixteen domain tests and three actual integration tests passed (19/19). Cases include altered equal-sized bytes, missing files, duplicate paths, hardlinks, reassignment, symlinks, and traversal rejection. The CP-PAIR receipt returns two valid hits; the report requires the expected rule first in MCP and independently compares both returned object IDs. Swapped valid receipts plus summary and altered pack fail closed.

Limitations: the declared digests and fixture root must be trusted, group labels and distinct file objects do not prove separate hardware or offsite recovery, and a hostile concurrently modified filesystem is outside this demonstration. It never authorizes deleting a source or promises backup safety. It does not interpret real RAW/JPEG headers. Hardlink and symlink tests were executed on Linux, not other OSes.

## Manifest parser regression (review v2)

Both command-line entry points reject duplicate JSON object members at any nesting depth and non-JSON numeric constants (NaN and ±Infinity) before emitting decisions. The original parser silently accepted a conflicting policy, allowing the last duplicate value to override the first. Four new tests cover the checker CLI, the report CLI before any retrieval, escaped duplicate keys, and non-JSON constants. The normal synthetic fixture results and pack pin remain unchanged.

## Pack pin

- SHA-256: `05fe5be2d03cf0888dedeb1e6be77497c597c7a747a54ceff3033fb525fe0571`
- stateRoot: `sha256-6dc10311f0b26da529f2df472dd4aeffe2a8ab394d2e9e2b2802ad8b64003b0f`

## Knolo reproduction (offline after installing pinned dependencies)

Python 3.12.16 and Node 24.24.0 on Linux x86_64 were used. The checker has no third-party Python dependencies. Use this pinned public checkout: https://github.com/HiveForensics-AI/knolo-core/tree/386962ea771253944ed2f33ac99b098270770d76 (Core 6.2.7, CLI 6.2.13, Box 0.1.4 and MCP 0.2.6). No hosted model, API calls or external network service are used in the test itself.

```sh
git clone https://github.com/cmingster/CopyProof.git
git clone https://github.com/HiveForensics-AI/knolo-core.git
cd knolo-core
git checkout 386962ea771253944ed2f33ac99b098270770d76
npm ci --ignore-scripts --no-audit --no-fund
npm run build --workspace @knolo/box
npm run build --workspace @knolo/mcp
cd ../CopyProof
python verify_pack.py ../knolo-core fresh-evidence
python demo_report.py ../knolo-core evidence manifest.example.json fixtures
KNOLO_CHECKOUT="$(realpath ../knolo-core)" python -m unittest discover -s tests -v
```

The packaged `evidence/pack/files.v5` contains only the three original rule files. The smoke harness builds, exports, verifies and mounts the rules on a separate local home over MCP stdio; then queries each rule, exports a redacted portable receipt, and actually runs `knolo receipt verify` and `knolo receipt cite`. The real receipt files, output JSONs, policy, pack and summary are included. Machine-specific export/mount logs are deliberately omitted. The demo independently re-queries the exact pack and matches the expected rule source, authorized and returned object sets, top MCP object and query, before recomputing the citation. Raw V5 and MCP ranking can legitimately differ; the set must agree, and MCP's top hit must be the intended rule.

The synthetic examples are not production data. A receipt proves retrieval integrity, not the truth of a rule or correctness of supplied metadata. These tests are not the full upstream Knolo suite, a cross-platform validation, or maintainer acceptance. The reusable smoke/report harness is adapted from our own previously published FrameProof implementation; the domain rules, checker, fixtures and domain tests are original to this project, and the matching of legitimate multi-hit receipt sets extends that earlier workflow.

License: Apache-2.0 for original code, rules and synthetic fixtures. Upstream Knolo is under Apache-2.0 and referenced as a dependency, not redistributed. AI assistance: ChatGPT authored and tested the work. No competitor implementation was used. Prepared for the [Knolo Challenge #294](https://github.com/HiveForensics-AI/knolo-core/issues/294), Lane 3.
