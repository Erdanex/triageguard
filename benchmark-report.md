# TriageGuard Security Benchmark

- **Mode:** offline deterministic local/static baseline
- **Runs:** 3
- **Note:** Offline mode does not measure AI models; it is a local/external static candidate baseline.

| Run | Evaluation stage | Precision | Recall | FP | Fully detected files | Model 2 candidates | Duration (s) |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | candidate baseline | 1.000 | 1.000 | 0 | 3/3 | 0 | 0.0488 |
| 2 | candidate baseline | 1.000 | 1.000 | 0 | 3/3 | 0 | 0.0287 |
| 3 | candidate baseline | 1.000 | 1.000 | 0 | 3/3 | 0 | 0.0344 |

- **Mean precision / recall:** 1.000 / 1.000
- **Total candidates sent to Model 2:** 0
- **Total duration / p95:** 0.1119 s / 0.0488 s
- **Quality metric deviation:** 0.00%
- **Duration deviation:** 53.89%

This deterministic offline local/static baseline does **not** demonstrate AI model quality or
real-world detection rates. Live provider APIs, GitHub Code Scanning uploads/PR creation, and a
live Docker sandbox were not exercised in this benchmark.
