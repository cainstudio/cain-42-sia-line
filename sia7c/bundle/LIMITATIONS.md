# SIA-7C limitations

- simulated factor model with independent latent shocks; contrast loadings are +-1 (and +-0.7)
- allocation held fixed so the comparison is an estimator ablation, not an allocation change
- two-fold cross-fitting: the factor model never certifies the rows that estimated it
- leave-one-out factor scores make the regressor independent of the certified candidate's noise
- SIA-5's halving rule and SIA-6's OLS estimator are carried unchanged; one host; no external reviewer
