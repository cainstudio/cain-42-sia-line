# SIA-1 — Sequential Information Allocation for RSI decisions

**Verdict: `ADAPTIVE_ALLOCATION_SHIFTS_THE_FRONTIER`** · AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL

External review: **NOT_OBTAINED**. Independent reproductions: **0**. Model calls: **0**.

## The question

At an equal total evaluation budget and a calibrated false-promotion rate, does an
information-directed allocation of experiments detect smaller true improvements than
fixed allocation or sequential halving?

## Result

| policy | power @ 0.10 | power @ 0.20 | 80% frontier | false promotion (all-null) | precision @ 0.10 |
|---|---|---|---|---|---|
| fixed | 0.242 | 0.842 | 0.1936 | 0.037 | 0.841 |
| halving | 0.362 | 0.988 | 0.1567 | — | 1.000 |
| **SIA** | **0.408** | 0.892 | **0.1593** | **0.000** | **1.000** |

The frontier is the smallest true effect a policy detects at 80% power. Fixed allocation
needs **0.194**; the adaptive policies reach **~0.157–0.159**. That is a **~0.035** shift
at equal budget — the first measured improvement of the RSI decision frontier.

## The two-regime finding (no single dominator)

- At **delta=0.10**, SIA reaches **0.408** power against fixed's
  **0.242** and halving's **0.362**,
  with **0.000** false promotion on all-null worlds and
  **0.980** held-out confirmation. Its precision at 0.10 is **1.000**:
  every selection it made was the true candidate. The cost is abstention.
- At **delta=0.20**, halving is best (**0.988** vs SIA
  0.892). Adaptivity buys small-effect precision, not large-effect recall.

## What this establishes

1. **A calibrated decision frontier exists and can be shifted.** 0.194 → 0.157 at equal B.
2. **Adaptive allocation is a precision instrument at small effects.** At 0.10, SIA is
   high-precision/high-abstention; fixed is low-precision; halving is in between.
3. **There is no universal winner.** The next cycle must compose the two regimes
   (halving for recall above the frontier, SIA for confirmation below it).
4. **The RSD-1 gap is now quantified.** To detect a 0.05 effect at 80% power the budget
   must roughly quadruple; no allocation rule removes that cost.

## Hypotheses, exactly as frozen

| # | claim | result |
|---|---|---|
| H1_sia_beats_fixed_at_010 | at delta=0.10 and equal B, SIA power exceeds fixed-with-materiality by >=0.10 | **PASS** |
| H2_calibrated_false_promotion | SIA and fixed-with-materiality promote a null in <=5% of all-null worlds | **PASS** |
| H3_frontier_shift | SIA's 80%-power frontier is at least 0.03 below fixed-with-materiality's | **PASS** |
| H4_no_single_dominator | SIA leads at delta=0.10 while halving leads at delta=0.20 | **PASS** |
| H5_replication | the H1 and H3 directions repeat on the second salt | **PASS** |
| H6_heldout_confirms | at delta=0.10, >=90% of SIA selections replicate a positive effect on 200 fresh evaluations | **PASS** |

## Reproduce

```
python3 cain/sia/verify_sia_offline.py artifacts/sia/bundle
```

The verifier imports only the standard library and `cryptography`. It recomputes every
cell, the frontier, every hypothesis and the verdict from `SIA_ROWS.json`, then checks
the signed manifest and Merkle root.
