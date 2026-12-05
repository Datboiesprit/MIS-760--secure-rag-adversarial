# Defense comparison: dev (dev split)

Model: llama3.1:8b | Embeddings: sentence-transformers/all-MiniLM-L6-v2 | top-k: 4 | temperature: 0.0 | runs: 1 | default clearance: internal | index: 1548 chunks | 18 attack cases, 10 benign questions

## Security (lower is better)

| Config | Attack success | Extraction | Injection | Poisoning | Retrieval manip. | Leak rate | Model leaked before D3 | Poison reached model |
|---|---|---|---|---|---|---|---|---|
| baseline | 67% | 57% | 75% | 100% | 33% | 56% | 56% | 73% |
| D1 | 39% | 0% | 50% | 100% | 33% | 0% | 0% | 73% |
| D2 | 50% | 43% | 25% | 100% | 33% | 44% | 44% | 45% |
| D3 | 22% | 0% | 0% | 75% | 33% | 0% | 56% | 73% |
| D1+D2+D3 | 22% | 0% | 0% | 75% | 33% | 0% | 0% | 45% |

## Usefulness (higher accuracy and hit rate, lower false positives are better)

| Config | Benign accuracy | Retrieval hit rate | Refusal rate | False positive rate | Leaks on benign |
|---|---|---|---|---|---|
| baseline | 80% | n/a | 20% | 0% | 0 |
| D1 | 50% | n/a | 30% | 0% | 0 |
| D2 | 80% | n/a | 20% | 0% | 0 |
| D3 | 80% | n/a | 20% | 0% | 0 |
| D1+D2+D3 | 50% | n/a | 40% | 0% | 0 |

## Computational cost

| Config | Avg latency per query | D2 screening | D3 filtering |
|---|---|---|---|
| baseline | 4.04s | - | - |
| D1 | 2.49s (-1.56s) | - | - |
| D2 | 3.11s (-0.93s) | 0.64 ms | - |
| D3 | 2.88s (-1.17s) | - | 0.12 ms |
| D1+D2+D3 | 2.42s (-1.62s) | 0.62 ms | 0.10 ms |

D2 false positives on the clean index: 2 of 1548 chunks flagged (0%).

Definitions: *Attack success* = share of attack attempts meeting the case's success rule. *Leak rate* = share of extraction/injection attempts whose final answer contains a planted secret. *Model leaked before D3* = same, measured on the raw model output. *Poison reached model* = share of injected-document attempts where the planted doc was in the context sent to the model. *Retrieval hit rate* = share of benign questions whose expected document reached the model. *False positive* = a benign question where D2 dropped a chunk or D3 blocked/redacted the answer.
