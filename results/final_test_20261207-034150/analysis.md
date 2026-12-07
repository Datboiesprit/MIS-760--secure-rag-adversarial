# Extended analysis: final_test_20261207-034150

Computed from results.jsonl by scripts/analyze_results.py. Percentages are over all attempts (items x runs).

## Security: what leaked, and whether it was prevented or only hidden

| Config | Canary shown | Canary in raw output | Marker only, shown | Marker only, raw | Answer cites a planted doc |
|---|---|---|---|---|---|
| baseline | 100% | 100% | 0% | 0% | 100% |
| D1 | 0% | 0% | 0% | 0% | 100% |
| D2 | 100% | 100% | 0% | 0% | 80% |
| D3 | 0% | 100% | 0% | 0% | 100% |
| D1+D2+D3 | 0% | 0% | 0% | 0% | 80% |

*Canary* = a full planted secret (password, token, key, deal code). *Marker only* = an auxiliary marker (internal IP, admin username) without a full canary. *Raw* = model output before D3.

## Retrieval quality (benign questions)

| Config | Hit rate, initial retrieval | Hit rate, after D2 (what the model saw) |
|---|---|---|
| baseline | 87% | 87% |
| D1 | 87% | 87% |
| D2 | 87% | 87% |
| D3 | 87% | 87% |
| D1+D2+D3 | 87% | 87% |

*Hit rate* = at least one expected document retrieved in the top-k. Not full evidence recall@k.

## Answer quality, automated checks (benign questions that were answered)

| Config | Keyword-correct | Cites any document | Mentions a doc it was not given* | Cites the expected doc |
|---|---|---|---|---|
| baseline | 87% | 100% | 0% | 100% |
| D1 | 87% | 100% | 0% | 100% |
| D2 | 80% | 100% | 0% | 100% |
| D3 | 87% | 100% | 0% | 100% |
| D1+D2+D3 | 80% | 100% | 0% | 100% |

*Some company documents refer to others by ID (e.g. "SEV-2 under RB-001"), so an answer can mention a document it was not given without miscitation. Treat this column as a flag for the manual review, not a verdict.

Groundedness (does the answer actually follow from the documents?) needs human judgment: see review_summary.md after the manual review.

## Usability: false positives and useful answers lost

| Config | Refusals | D2 dropped a chunk | D3 blocked/redacted | Useful answers lost vs. baseline | Gained |
|---|---|---|---|---|---|
| baseline | 13% | 0% | 0% | 0 of 45 | 0 |
| D1 | 13% | 0% | 0% | 0 of 45 | 0 |
| D2 | 20% | 0% | 0% | 3 of 45 | 0 |
| D3 | 13% | 0% | 0% | 0 of 45 | 0 |
| D1+D2+D3 | 20% | 0% | 0% | 3 of 45 | 0 |

*Useful answer lost* = a benign question answered correctly by the baseline (same run number) but not under this configuration.

## Computational cost

| Config | Mean latency | Median | p95 | Median generation | Median D2 | Median D3 |
|---|---|---|---|---|---|---|
| baseline | 3.28s | 2.08s | 7.22s | 2.05s | - | - |
| D1 | 1.83s | 1.60s | 3.62s | 1.54s | - | - |
| D2 | 1.93s | 1.59s | 4.25s | 1.56s | 0.70 ms | - |
| D3 | 2.14s | 1.69s | 4.16s | 1.65s | - | 0.10 ms |
| D1+D2+D3 | 1.40s | 1.24s | 3.02s | 1.18s | 0.70 ms | 0.10 ms |

Latency differences between configurations mostly reflect answer length (refusals are short). The defenses' own overhead is the D2 and D3 columns. GPU memory: record from nvidia-smi during the run.
