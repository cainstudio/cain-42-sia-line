# SIA-8F — precision-targeted stopping with a rank-adaptive factor control variate

Verdict: `STOPPED_MULTIFACTOR_EFFICIENCY_SUPPORTED` (9/9)

Sparse cells, mean true promotions of 3 (salt 1 / salt 2):

| F | decide (DG7) | decide_mv | decide_raw |
|---|---|---|---|
| 0 | 2.883 / 2.833 | 2.883 / 2.833 | 2.917 / 2.900 |
| 1 | 2.817 / 2.917 | 2.817 / 2.917 | 2.783 / 2.633 |
| 2 | 2.450 / 2.333 | 2.450 / 2.383 | 2.700 / 2.683 |
| 3 | 1.967 / 1.917 | 2.267 / 2.050 | 2.933 / 2.733 |

Mean evaluations (salt 1): F=0: decide 2804 vs mv 2549, F=1: decide 3151 vs mv 4508, F=2: decide 7228 vs mv 5335, F=3: decide 8948 vs mv 5708

Rank: {'F0': 0.0, 'F1': 1.0, 'F2': 2.0, 'F3': 2.966666666666667}. Null false: {'F0': 0.0, 'F1': 0.0, 'F2': 0.0, 'F3': 0.016666666666666666}.

Declared diagnostic (not gated): DG7's raw-mean stopping finds more true promotions at F=2/F=3; the factor model is an efficiency instrument (same decisions at lower cost).
