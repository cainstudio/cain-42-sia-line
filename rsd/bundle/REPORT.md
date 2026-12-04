# RSD-1 — RSI Decidability Docket

**Verdict: `RSI_DECIDABILITY_AUDITED`** · AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL

External review: **NOT_OBTAINED**. Independent reproductions: **0**. Model calls: **0**.

## The question

Which of the row-level RSI comparisons were actually **decidable** at the n used?
A result that failed to reject is not evidence of no effect unless the design could
have detected the smallest effect of interest. This docket computes that for every
matched comparison, from the studies' own published per-unit rows.

## Headline

- **50** matched contrasts over **1,952** paired units.
- **80.0%** are **UNDERPOWERED** to detect a 5-point effect.
- Median **MDE = 16.4 points**.
- **7** contrasts are decision-grade (CONFIRMED with the whole 95% interval beyond 5 points).

### Classes

| class | n |
|---|---|
| UNDERPOWERED | 28 |
| CONFIRMED | 13 |
| IDENTICAL_BY_CONSTRUCTION | 4 |
| INFORMATIVE_NULL | 4 |
| SIGNIFICANT_BELOW_SESOI | 1 |

## The contrasts that decide something

| study | contrast | salt | n | d | p | MDE | class |
|---|---|---|---|---|---|---|---|
| PRS-1 | I1_vs_I0_inheritance | 7009457c7c | 80 | +0.3000 | 0.0000 | 0.170 | CONFIRMED |
| PRS-1 | I1_vs_I0_inheritance | ab9e64e34b | 80 | +0.3125 | 0.0000 | 0.186 | CONFIRMED |
| META-1 | G2_vs_G1_pipeline | L0 | 18 | +0.1014 | 0.0036 | 0.089 | CONFIRMED |
| META-1 | G4_vs_G3_ordered | L0 | 18 | -0.0039 | 0.5285 | 0.018 | INFORMATIVE_NULL |
| META-1 | G4_vs_G1_cumulative | L0 | 18 | +0.1369 | 0.0007 | 0.099 | CONFIRMED |
| META-1 | G2_vs_G1_pipeline | L1 | 18 | +0.0831 | 0.0066 | 0.080 | CONFIRMED |
| META-1 | G4_vs_G3_ordered | L1 | 18 | -0.0036 | 0.2399 | 0.009 | INFORMATIVE_NULL |
| META-1 | G4_vs_G1_cumulative | L1 | 18 | +0.1167 | 0.0017 | 0.093 | CONFIRMED |
| META-1 | G4_vs_G3_ordered | L2 | 18 | -0.0039 | 0.3101 | 0.011 | INFORMATIVE_NULL |
| META-1 | G4_vs_G1_cumulative | L2 | 18 | +0.1050 | 0.0098 | 0.107 | CONFIRMED |
| META-1 | G2_vs_G1_pipeline | pooled-3-l | 54 | +0.0826 | 0.0000 | 0.049 | CONFIRMED |
| META-1 | G3_vs_G2_conditional | pooled-3-l | 54 | +0.0407 | 0.0018 | 0.035 | SIGNIFICANT_BELOW_SESOI |
| META-1 | G4_vs_G3_ordered | pooled-3-l | 54 | -0.0038 | 0.1371 | 0.007 | INFORMATIVE_NULL |
| META-1 | G4_vs_G1_cumulative | pooled-3-l | 54 | +0.1195 | 0.0000 | 0.055 | CONFIRMED |
| CMP-1 | COMPOSED_SPLIT_vs_GRAMMAR | f7f27f3b9e | 24 | +0.2917 | 0.0499 | 0.412 | CONFIRMED |
| CMP-1 | COMPOSED_SPLIT_vs_GRAMMAR | f7f27f3b9e | 24 | +0.5000 | 0.0004 | 0.352 | CONFIRMED |
| CMP-1 | COMPOSED_SPLIT_vs_GRAMMAR | 69bef86ef6 | 24 | +0.4167 | 0.0005 | 0.301 | CONFIRMED |
| XGR-1 | EXTEND_vs_FIXED | 79b21cebee | 36 | +0.1667 | 0.0121 | 0.182 | CONFIRMED |

## What this changes

1. **The first-order inheritance effect is decision-grade and replicated** (PRS-1 I1 vs I0: +0.300 and +0.313, p < 1e-8). That claim survives.
2. **The strongest 'control' comparison in PRS-1 was never decidable.** I1 vs RAND measured +0.0125 and -0.0625 with MDE 0.080 and 0.092. The published reading that a random generalisation is 'at least as good' is not supported by a decisive test; the comparison is underpowered at n=80.
3. **Two PRS-1 'moves' are identical by construction.** I3 vs I2 and I4 vs I3 have sd=0 and d=0: the arms produced the same output, so their nulls are structural, not empirical.
4. **META-1's later moves are small, not absent.** G3 vs G2 is underpowered per lineage (+0.037 to +0.046) and significant but below 5 points pooled (+0.041); G4 vs G3 is an informative null (d=-0.004). The plateau is real at this resolution.
5. **Most CMP-1 and XGR-1 contrasts cannot decide a 5-point effect** at 24–36 units; their headline gates are not the same thing as a decision-grade effect.

## Reproduce

```
python3 cain/decidability/verify_rsd_offline.py artifacts/rsd/bundle
```

The verifier imports only the standard library and `cryptography`. It recomputes
every contrast from `RSD_ROWS.json`, every aggregate, every hypothesis and the
verdict, and checks the signed manifest and Merkle root.
