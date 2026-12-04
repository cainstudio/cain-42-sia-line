# SIA-2 — the sparse discovery frontier

**Verdict: `SPARSE_DISCOVERY_FRONTIER_SUPPORTED`** · AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL

External review: **NOT_OBTAINED**. Model calls: **0**. Two salts × 120 worlds × 3 effects.

## The question

At a fixed 2,400-evaluation budget with **40 candidate changes and only three real ones**, which allocation finds more real improvements without buying false ones?

## Result at δ=0.20

| policy | true @0.20 | false @0.20 | precision @0.20 |
|---|---|---|---|
| fixed | 1.050 | 0.067 | 0.940 |
| halving | 1.708 | 0.008 | 0.995 |
| screen | 0.958 | 0.000 | 1.000 |
| oracle | 3.000 | 0.000 | 1.000 |


Halving finds **1.71 of 3** against fixed's **1.05** and the screen's **0.96**, at **0.995** precision. At δ=0.25 halving finds **2.56 of 3**; at δ=0.15 it finds **0.61**, so 0.15 is still below the frontier at this budget.

## Hypotheses, exactly as frozen

| # | result |
|---|---|
| H1_halving_beats_fixed_at_020 | **PASS** |
| H2_false_discoveries_bounded | **PASS** |
| H3_halving_beats_screen | **PASS** |
| H4_sparse_frontier | **PASS** |
| H5_replication | **PASS** |
| H6_oracle_sanity | **PASS** |

## Limits

- simulated candidate effects; not a model or a customer workload
- K=40 with exactly three true candidates; other sparsity levels are not tested
- common random numbers modelled as a shared world shock plus candidate noise
- SESOI=0.10; a smaller gate needs more budget
- two salts on one host; no external reviewer; no independent reproduction

## Reproduce

```
python3 cain/sia2/verify_sia2_offline.py artifacts/sia2/bundle
```
