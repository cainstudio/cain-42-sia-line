# SIA-7F — rank-adaptive factor-model control variate

Verdict: `MULTIFACTOR_METHOD_SUPPORTED` (9/9)

Sparse cells, mean true discoveries of 3 (salt 1 / salt 2):

| F | halving | rank1 | mv | rank1_sia6 |
|---|---|---|---|---|
| 0 | 1.746 / 1.796 | 1.183 / 1.104 | 1.279 / 1.175 | 2.229 / 2.263 |
| 1 | 0.329 / 0.396 | 0.971 / 1.025 | 0.883 / 0.946 | 1.800 / 1.812 |
| 2 | 0.183 / 0.142 | 0.617 / 0.562 | 0.829 / 0.767 | 1.221 / 1.196 |
| 3 | 0.146 / 0.113 | 0.354 / 0.333 | 0.608 / 0.642 | 0.796 / 0.725 |

Rank recovered: {'1': 1.0, '2': 1.0, '3': 0.9666666666666667}. Null false discoveries: {'F0': 0.0, 'F1': 0.0, 'F2': 0.0, 'F3': 0.0}.

Declared diagnostic (not gated): mv vs SIA-6 unchanged, F=2 **NEGATIVE -0.392**, F=3 **NEGATIVE -0.188**.
