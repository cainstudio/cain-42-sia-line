# SIA-7 - covariate-adjusted meta-discovery

Verdict: `COVARIATE_ADJUSTED_META_DISCOVERY_SUPPORTED` (14/14)

## The question

Every second-order RSI test in this record compared research policies by an unconditional average over worlds and returned parity or a null (PRS-1, META-1, IOP-2, ORG-1, LEV-2, RSI-B1). RSD-1 showed the binding constraint is decision quality. Can a covariate that costs nothing - observed before the campaign, or already measured by the control arm - make a 3-point meta-effect decidable?

## Part A - the instrument (planted effect, 2 salts x 400 repetitions)

At 256 worlds and a real 3-point average effect concentrated on hard worlds, the plain paired estimator decides at power **0.588**; ANCOVA on the free covariate at **0.855** (+0.267), MDE 0.0384 -> 0.0280. With equal loadings it is neutral, and on all-null worlds its type-I rate stays at or below 5%. At 128 worlds the plain estimator's MDE is 0.0543 (above the RSD-1 5-point bar) while ANCOVA's is 0.0398 - the average hides a real effect that the adjustment can see.

## Part B - the transfer (official CLADDER v1, 10,560 questions)

The ACX surface capability's per-question effect averages **+0.282**, but it is not homogeneous: on the 4386 questions the control solver gets wrong it is **+0.858**, and on the 6174 it gets right it is **-0.127**. The control outcome explains **0.671** of the effect variance (question rung explains 0.039 and query type 0.066 - reported, not gated). Post-stratifying on it cuts the SE at n=500 to 0.57x plain and the questions needed for a 3-point decision from **3053** to **1000** (67% fewer). An oracle router that keeps the control answer when it is right and takes the capability only when it is wrong would reach **0.941** accuracy (exploratory ceiling, uses the truth).

## What this means, and what it does not

The plateau in second-order RSI is partly an instrument problem: an unconditional average over heterogeneous worlds can neither see a real 3-point effect nor reveal a sign flip inside it. A free covariate fixes both at no extra evaluation cost. It does **not** show that CAIN's meta-RSI improved, and it does **not** make the real capability's average larger. It makes the next decision cheaper and more honest.

Lineage: SIA-3 (cost) -> SIA-5 (paired method) -> SIA-6 (regression under unequal loadings) -> SIA-7 (the meta-level decision uses free covariates).

AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL
