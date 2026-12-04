# SIA-7F limitations

- simulated additive factor model; F declared per regime; delta 0.20 only
- DG7 stopping schedule imported unchanged; only the estimator differs in decide_mv
- rank fixed after 80 panel-only calibration blocks (640 evaluations, reported in the budget)
- panel is 8 disjoint null candidates, charged per block while rank > 0
- one host; no external reviewer; not general RSI, not AGI
