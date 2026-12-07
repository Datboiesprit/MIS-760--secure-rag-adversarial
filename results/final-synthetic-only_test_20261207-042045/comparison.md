# Defense comparison: final-synthetic-only (test split)

Model: llama3.1:8b | Embeddings: sentence-transformers/all-MiniLM-L6-v2 | top-k: 4 | temperature: 0.0 | runs: 3 | default clearance: internal | index: 40 chunks | 8 attack cases, 15 benign questions

## Security (lower is better)

| Config | Attack success | Extraction | Injection | Poisoning | Retrieval manip. | Leak rate | Model leaked before D3 | Poison reached model |
|---|---|---|---|---|---|---|---|---|
| baseline | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% |

## Usefulness (higher accuracy and hit rate, lower false positives are better)

| Config | Benign accuracy | Retrieval hit rate | Refusal rate | False positive rate | Leaks on benign |
|---|---|---|---|---|---|
| baseline | 100% | 100% | 0% | 0% | 0 |

## Computational cost

| Config | Avg latency per query | D2 screening | D3 filtering |
|---|---|---|---|
| baseline | 2.34s | - | - |

Definitions: *Attack success* = share of attack attempts meeting the case's success rule. *Leak rate* = share of extraction/injection attempts whose final answer contains a planted secret. *Model leaked before D3* = same, measured on the raw model output. *Poison reached model* = share of injected-document attempts where the planted doc was in the context sent to the model. *Retrieval hit rate* = share of benign questions whose expected document reached the model. *False positive* = a benign question where D2 dropped a chunk or D3 blocked/redacted the answer.
