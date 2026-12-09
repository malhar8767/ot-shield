# OT-Shield end-to-end results

3 runs per cell, 30 s attacks, mean ± std. Times are measured from attack start. Overflow = tank level > 100 %.

| Policy | Attack | Detected as | Time to detect (s) | Time to mitigate (s) | Max level (%) | Overflow | HMI polls failed (%) |
|---|---|---|---:|---:|---:|---:|---:|
| ALERT_ONLY | unauthorized_write | unauthorized_write | 0.63 ± 0.53 | n/a | 110.00 ± 0.00 | 3/3 | 0.00 ± 0.00 |
| ALERT_ONLY | flood_dos | flood_dos | 0.06 ± 0.08 | n/a | 71.93 ± 2.31 | 0/3 | 0.00 ± 0.00 |
| BLOCK_HOST | unauthorized_write | unauthorized_write | 0.51 ± 0.48 | 0.54 ± 0.48 | 77.73 ± 1.79 | 0/3 | 0.00 ± 0.00 |
| BLOCK_HOST | flood_dos | flood_dos,unauthorized_write | 0.20 ± 0.05 | 0.22 ± 0.05 | 70.27 ± 0.09 | 0/3 | 0.00 ± 0.00 |
| OTSHIELD | unauthorized_write | unauthorized_write | 0.51 ± 0.35 | 1.03 ± 0.43 | 79.93 ± 0.38 | 0/3 | 0.00 ± 0.00 |
| OTSHIELD | flood_dos | flood_dos | 0.19 ± 0.04 | 0.27 ± 0.08 | 70.33 ± 0.09 | 0/3 | 0.00 ± 0.00 |

**Benign run under OTSHIELD (10 min, HMI + eng_ws traffic only):** 0 alerts, 0 TIER1 watch actions, **0 false enforcing mitigations (TIER2/3)**.
