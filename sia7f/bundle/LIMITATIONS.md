# SIA-7F limitations

- simulated additive factor model with iid Gaussian factors; F is declared per regime
- candidate loadings uniform in a declared range; the reference panel is null-majority (disjoint panel-only candidates)
- rank is estimated from the panel spectrum by the Marchenko-Pastur edge at every round (pilot-calibrated margin 1.60)
- the panel is 8 disjoint null candidates and costs R=8 evaluations per block, paid only by the panel arms
- the gate is Bonferroni over the 8 finalists at a 0.10 family error budget, applied to confirmation-only data
- SIA-6 and SIA-5 engines imported unchanged as baselines; one host; no external reviewer
