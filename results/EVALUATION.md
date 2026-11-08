# Evaluation (v2): selected on validation, reported on test once

Generated 2026-11-07T14:39:20+00:00 by `python -m src.train_select` (xgboost 3.4.1). Splits: train 105,867, val 22,686, test 22,686.

**Protocol.** Early stopping, level selection, alert threshold and calibration use the validation split only. The test split is scored once with those frozen choices. (The v1 table in `metrics_baseline_v1.json` picked its model by *test* macro F1.)

**Alert rule.** `attack_score = 1 - P(Normal) >= threshold`, threshold set so 1% of *validation* benign flows alert. **Selection metric:** val detection rate at 1% benign FPR, among levels the Zeek sensor can actually produce. Selected: **L6_live**.

## Operating point (test, threshold from validation)

| Level | Servable | Features | Detection rate | 95% CI | Benign FPR | Alerts / 1M benign | Macro F1 | Argmax FPR (v1-style) |
|---|:-:|--:|--:|--|--:|--:|--:|--:|
| L0_full | no | 39 | 77.9% | [77.1%, 78.7%] | 1.12% | 11,175 | 0.7347 | 12.8% |
| **L6_live** | yes | 21 | 77.6% | [76.7%, 78.4%] | 1.09% | 10,941 | 0.7075 | 14.0% |
| L4_no_worms_giveaways | no | 34 | 77.5% | [76.6%, 78.3%] | 1.19% | 11,879 | 0.6913 | 13.1% |
| L5_no_ttl_proxies | no | 33 | 77.1% | [76.2%, 77.8%] | 1.11% | 11,097 | 0.6907 | 13.1% |
| L1_no_ct | no | 29 | 69.6% | [68.7%, 70.5%] | 1.10% | 11,019 | 0.6855 | 17.4% |
| L2_no_ct_no_artifacts | no | 25 | 69.6% | [68.7%, 70.5%] | 1.11% | 11,097 | 0.6645 | 17.3% |
| L3_conn_native | yes | 11 | 68.8% | [67.8%, 69.7%] | 1.06% | 10,628 | 0.6503 | 20.8% |

## L6_live: detection rate at each validation-chosen threshold (test)

| Target FPR (val) | Threshold | Test FPR | Alerts / 1M benign | Detection rate | Precision* |
|--:|--:|--:|--:|--:|--:|
| 0.1% | 0.997244 | 0.15% | 1,485 | 59.4% | 99.7% |
| 0.5% | 0.980578 | 0.57% | 5,705 | 72.5% | 99.0% |
| 1.0% | 0.955960 | 1.09% | 10,941 | 77.6% | 98.2% |
| 5.0% | 0.804630 | 5.13% | 51,344 | 88.4% | 93.0% |

\*Precision at this dataset's attack prevalence (~44%); on real traffic, where attacks are rare, precision is far lower — that is why alerts per 1M benign flows is the number to budget.

Calibration of the attack score (test ECE): raw 0.0532, after isotonic (fitted on val) 0.0041. Alert `confidence` in the API is the calibrated value.

Attack-type accuracy among attacks scoring >= 0.5 (not the deployed cutoff): 88.2%.

Macro F1 95% CI: 0.6827 - 0.7292.

## Per-class F1 (test, argmax)

| Class | L0_full | L6_live | L4_no_worms_giveaways | L5_no_ttl_proxies | L1_no_ct | L2_no_ct_no_artifacts | L3_conn_native |
|---|--:|--:|--:|--:|--:|--:|--:|
| Analysis | 0.352 | 0.362 | 0.318 | 0.336 | 0.333 | 0.288 | 0.292 |
| Backdoor | 0.727 | 0.674 | 0.682 | 0.674 | 0.689 | 0.713 | 0.667 |
| DoS | 0.540 | 0.497 | 0.449 | 0.454 | 0.509 | 0.457 | 0.452 |
| Exploits | 0.870 | 0.850 | 0.856 | 0.856 | 0.849 | 0.847 | 0.829 |
| Fuzzers | 0.710 | 0.705 | 0.704 | 0.707 | 0.639 | 0.640 | 0.633 |
| Generic | 0.945 | 0.948 | 0.940 | 0.940 | 0.934 | 0.935 | 0.931 |
| Normal | 0.914 | 0.908 | 0.912 | 0.912 | 0.888 | 0.889 | 0.874 |
| Reconnaissance | 0.886 | 0.880 | 0.878 | 0.877 | 0.877 | 0.887 | 0.875 |
| Shellcode | 0.710 | 0.722 | 0.675 | 0.660 | 0.432 | 0.446 | 0.402 |
| Worms | 0.692 | 0.528 | 0.500 | 0.490 | 0.704 | 0.545 | 0.549 |

## Caveats

- UNSW-NB15 is one lab capture (2015). Nothing here measures performance on other networks. A real-Zeek lab benchmark (`scripts/zeek_lab.py`, `results/zeek_lab.json`) ran an nmap SYN scan, nikto, an HTTP flood and SSH brute force through the served release: 0 alerts across 4,617 attack flows. These test-split numbers do not transfer to that network; PSI against this training reference also flags any new network, benign or not, so drift is measured against the site's own baseline.
- Rare classes are tiny (Worms, Backdoor, Analysis: tens of test rows); their F1 is noisy and Worms is a confirmed simulation fingerprint (see `config.py`, L4/L5).
- Validation drives early stopping *and* selection/threshold/calibration; test is untouched.
- Servable = computable from Zeek conn.log by `FlowFeatureExtractor` with formulas verified against the raw CSVs. Non-servable levels score zero-filled inputs live.
