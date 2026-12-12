# drift-anchor

Network intrusion detection on UNSW-NB15: an XGBoost classifier trained strictly on features a live Zeek sensor can reproduce (`L6_live`), served on an AWS serverless pipeline (SQS → Lambda → DynamoDB/S3, IAM-authorised API, daily PSI drift monitoring), deployed via Terraform and GitHub Actions OIDC, and sized to stay within the AWS always-free tier.

Rather than stopping at in-sample benchmark numbers, every phase stress-tests the model against failure modes that break production NIDS deployments — data leakage, simulation fingerprints, cross-dataset domain shift, malware sandbox corpora, and real Wi-Fi packet-capture defects — and documents what held up and what broke.

**[Open the interactive pipeline replay](https://darrensuw.github.io/drift-anchor/)**: 66 held-out flows move through the served pipeline, each with its score, alert decision and TreeSHAP reasons, next to the cross-dataset results. It is a static replay scored offline by the released model, so the page makes no AWS calls (source in [`docs/`](docs/), data built by [`scripts/build_showcase.py`](scripts/build_showcase.py)). Page design credit: visual direction inspired by [Ethena](https://ethena.fi/); typefaces Funnel Display, Geist and Geist Mono (SIL Open Font License).

[![Pipeline replay: a missed Backdoor flow 0.0004 below the alert threshold](docs/assets/img/replay.png)](https://darrensuw.github.io/drift-anchor/)

**In short**

- **Built:** a Zeek-to-AWS intrusion detection pipeline (SQS, Lambda, DynamoDB, S3, an IAM-authorised API, daily drift checks), deployed with Terraform and GitHub Actions OIDC, sized for the AWS free tier, and covered by 289 tests.
- **Found:** the served model catches 77.6% of attacks at 1.09% false alarms on its own dataset, but only 1 of 2,234,214 attack flows on CSE-CIC-IDS2018, and it false-alarms on 36% of TLS flows on real shared Wi-Fi.
- **Did about it:** traced each failure to a root cause, then added site-baseline drift monitoring, a deterministic port-scan detector and per-sensor thresholds instead of trusting the classifier alone.

```mermaid
flowchart LR
  Z["Zeek sensor<br/>conn.log"] --> F["Feature extractor<br/>21 features + TRW scan test"]
  F -->|"flow-features/v1"| Q["SQS queue"]
  Q -->|"3 failed receives"| DLQ["DLQ + alarm"]
  Q --> S["Scorer Lambda<br/>XGBoost bundle"]
  S -->|"every prediction"| L[("S3 prediction log")]
  S -->|"score >= threshold, or scan"| A[("DynamoDB alerts<br/>with TreeSHAP")]
  A --> N["SNS email page"]
  API["API Gateway (IAM)<br/>API Lambda"] --> A
  API -->|"analyst verdicts"| LB[("S3 labels")]
  E["EventBridge daily"] --> D["Drift Lambda<br/>PSI vs reference"]
  L --> D
  D -->|"alarm"| O["Ops email"]
```

## Key Findings

- **The official UNSW-NB15 train/test split leaks data.** 8,541 test rows (10.4%) have exact feature matches in training; fixed via deduplication, label-conflict removal, and a fresh stratified re-split with zero post-split leakage.
- **Worms detection is a 2015 simulation fingerprint, not learned behavior.** Removing 5 TTL/service/state features drops Worms F1 by 20pp (0.86 → 0.66); 12 of 33 remaining features have `<= 3` distinct values for this class alone.
- **`ct_*` aggregation features are load-bearing, not just an artifact source.** Removing them costs Shellcode 28pp F1 and raises FPR-on-Normal by 4.6pp — they genuinely suppress false alarms, independent of the Worms finding.
- **The live model fails in both directions on independent corpora.** On CSE-CIC-IDS2018, `xgb-live-v2.1` (`L6_live`) detects **1 of 2,234,214** attack flows while false-alarming on **7.14%–7.51%** of ordinary-host traffic (`64.3%` of alerts on TLS, `24.2%` TLS FPR) — traced via TreeSHAP to a UNSW-NB15 HTTPS byte/packet envelope gap (`99.2%` of matching training flows are attacks). On CTU-13 real 2011 malware, genuine non-`dns`/`http` Botnet recall collapses to **`0.64%`** (`0.48%` `Neris`, `0.69%` `RBot`, `1.18%` `Virut`), while stripping `dns`/`http` drops clean `scen9_normal` FPR from `12.94%` (`51.43%` on `dns`/`http`) to **`2.36%`** (`9 / 382`) — showing that both apparent hits (`18.59%` `Neris`) and benign alerts reflect generic `dns`/`http` flow-shape miscalibration rather than botnet behavior.
- **Real Wi-Fi captures exposed both a parser defect and base-rate masking.** Uncorrupted shared open Wi-Fi captures (`day2`–`day5`, 500,457 flows) show **35–36%** release false alarms (`10–11%` site-calibrated) on bidirectional TLS/QUIC diluted to `0.99%` aggregate by ambient mDNS, while two WPA2 days (`day6`–`day7`) silently dropped 100% of encrypted inbound `Protected=1` frames during 802.11 → Ethernet conversion; `scripts/ingest_capture.py` now rejects asymmetric captures before publish.

---

## Contents

- [At a Glance (UNSW-NB15 Test Split)](#at-a-glance-unsw-nb15-test-split)
- [Dataset & Preprocessing](#dataset--preprocessing)
- [Model Evaluation (v2)](#model-evaluation-v2)
- [Baselines, Seed Variance, and Tuning](#baselines-seed-variance-and-tuning)
- [Unseen Attack Families: Leave-One-Attack-Out](#unseen-attack-families-leave-one-attack-out)
- [Real-Zeek Lab Benchmark & Suricata Comparison](#real-zeek-lab-benchmark--suricata-comparison)
- [Drift on Mixed Days](#drift-on-mixed-days)
- [Cross-Dataset Evaluation: CSE-CIC-IDS2018](#cross-dataset-evaluation-cse-cic-ids2018)
- [Why the False Alarms? Fixes on UNSW-NB15 Alone](#why-the-false-alarms-fixes-on-unsw-nb15-alone)
- [Does Site Data Fix It? Training on the Watched Network](#does-site-data-fix-it-training-on-the-watched-network)
- [Cross-Dataset Evaluation: CTU-13 Real Malware (2011–2013)](#cross-dataset-evaluation-ctu-13-real-malware-20112013)
- [Real-Network Evaluation: Ambient Shared Wi-Fi Captures](#real-network-evaluation-ambient-shared-wi-fi-captures)
- [v1 Ablation Findings (Historical Reference)](#v1-ablation-findings-historical-reference)
- [Ingestion Layer (Sensor Side)](#ingestion-layer-sensor-side)
- [Cloud Serving & MLOps Architecture (AWS)](#cloud-serving--mlops-architecture-aws)
- [Open Problems](#open-problems)
- [Repository Layout](#repository-layout)
- [Reproducing](#reproducing)

---

## At a Glance (UNSW-NB15 Test Split)

Every model selection, threshold, and calibration choice was made on validation; the held-out UNSW-NB15 test split was scored once.

| Metric / Configuration | Value |
|---|---|
| Served model | `L6_live` — 21 Zeek-reproducible features (release `xgb-live-v2.1`) |
| Detection rate at the deployed threshold (`0.9560`) | **77.6%** (95% CI 76.7–78.4%) |
| Benign false-positive rate (target 1% on val) | **1.09%** → 10,941 alerts per 1M benign flows |
| Same model at 0.1% FPR target | 59.4% detection, 1,485 alerts per 1M benign flows |
| Full 39-feature `L0_full` model at the same FPR | 77.9% (CI overlaps) — requires 18 features the sensor cannot produce |
| Simpler baselines, same 21 features and FPR | Random forest 73.9%, logistic regression 20.7% |
| Retraining variance (5 seeds) | 77.2%–77.5% detection |
| Attack-score calibration (ECE, test) | 0.053 raw → 0.004 isotonic |

Intended use, limits, precision across realistic attack base rates, and data handling: [`MODEL_CARD.md`](MODEL_CARD.md). Full UNSW-NB15 evaluation report: [`results/EVALUATION.md`](results/EVALUATION.md).

**Design implication:** Once alerts are thresholded on `1 - P(Normal)` at a fixed benign FPR, the 18 unreproducible Argus features (TTL, TCP window, jitter, RTT, loss, ISNs, HTTP/FTP joins) add no measurable detection gain, avoiding train/serve skew. However, independent real-Zeek testing (CSE-CIC-IDS2018, CTU-13, Docker lab attacks, and live shared Wi-Fi) shows that a boundary learned from 2015 IXIA simulation data does not transfer across networks. The deployment therefore pairs the classifier with three operational guardrails:
1. **Site-baseline drift monitoring** (`benign ~0.20` PSI vs. pure-attack `8.0–18.4`, subject to [daily dilution](#drift-on-mixed-days)).
2. **A deterministic per-source TRW scan detector** (`src/ingestion/scan_detector.py`), which catches half-open port scans the classifier misses.
3. **Per-sensor calibration & service scoping** ([runbook](#runbook)), which cut CSE-CIC-IDS2018 ordinary-host false alarms from `6.7%` to `0.9%` on matched flows, while scoping out `ssl`/`quic` alerting on live shared Wi-Fi until clean `ssl.log` handshake features are evaluated.

---

## Dataset & Preprocessing

**Source:** UNSW-NB15, generated in 2015 by the IXIA PerfectStorm simulation platform at the Australian Centre for Cyber Security (`UNSW_NB15_training-set.csv`, `UNSW_NB15_testing-set.csv`).

**Baseline caveats:**
- All attack traffic was generated by a closed simulation tool in a lab environment; in-sample scores describe IXIA 2015 simulation patterns rather than live modern threats.
- Class priors are synthetic (44% attacks in test); macro F1 and FPR-controlled detection rates are appropriate headline metrics, not raw accuracy.

### Official split audit and resolution

Matching train and test rows across all columns except `id`, `label`, and `attack_cat` (`src/data_audit.py`, recorded in [`results/audit_v2.json`](results/audit_v2.json)) revealed three structural defects:

| Issue | Count | Detail |
|---|--:|---|
| Train/test leakage | 8,541 distinct test rows | **10.4%** of the official test set (`133,392` `(train, test)` row pairs; `10,279` distinct train rows) has exact feature-level matches in training |
| Exact duplicates | 94,928 rows removed | Identical across all feature and label columns after dropping `id` |
| Label conflicts | 11,506 rows removed | `2,445` feature-identical groups carried conflicting `attack_cat` labels (mainly `Fuzzers` vs. `Exploits`); dropped entirely rather than arbitrarily relabeled |

**Re-split (`src/rebuild_split.py`, output to `data/processed/`, source CSVs untouched):** concatenate train + test → drop `id` → drop exact duplicates → drop conflicting-label groups → stratified re-split on `attack_cat` (70% train / 15% val / 15% test). Post-split verification confirms **zero** matched `(train, test)` feature pairs:

| Split | Rows |
|---|--:|
| Train | 105,867 |
| Val | 22,686 |
| Test | 22,686 |

---

## Model Evaluation (v2)

`python -m src.train_select` trains every ablation level under identical settings (XGBoost `multi:softprob`, lr `0.05`, max depth `6`, early stopping on validation `mlogloss`, class weights capped at `10x`), then:

1. **Selects strictly on validation** — choosing the best validation detection rate at `1%` benign FPR among levels the sensor can reproduce (`config.SERVABLE_LEVELS`). (v1 `src/train_baseline.py` chose by *test* macro F1.)
2. **Alerts on a binary attack margin** — `attack_score = 1 - P(Normal)` thresholded at the 99th percentile of validation benign flows (`0.9560`), using attack-class argmax solely to label the alert type. (v1 argmax alerting suffered `12.75%` `FPR(Normal)`.)
3. **Calibrates** `attack_score` via validation-fitted isotonic regression (`confidence`).
4. **Evaluates the test split once**, reporting bootstrap CIs and alerts per 1M benign flows ([`results/eval_v2.json`](results/eval_v2.json)).

| Level | Servable | Features | Detection @ val-chosen 1% FPR | Test FPR | Macro F1 |
|---|:-:|--:|--:|--:|--:|
| `L0_full` | no | 39 | 77.9% | 1.12% | 0.7347 |
| **`L6_live`** | **yes** | **21** | **77.6%** | **1.09%** | **0.7075** |
| `L4_no_worms_giveaways` | no | 34 | 77.5% | 1.19% | 0.6913 |
| `L5_no_ttl_proxies` | no | 33 | 77.1% | 1.11% | 0.6907 |
| `L1_no_ct` | no | 29 | 69.6% | 1.10% | 0.6855 |
| `L2_no_ct_no_artifacts` | no | 25 | 69.6% | 1.11% | 0.6645 |
| `L3_conn_native` | yes | 11 | 68.8% | 1.06% | 0.6503 |

`L6_live` combines Zeek `conn.log`-native counts/bytes/rates, `sinpkt`/`dinpkt`, `proto`, `service`, `state`, and the seven `ct_*` sliding-window features. Adding `ct_*` accounts for ~8 points of detection (`L3` → `L6`); the remaining 18 Argus-only features in `L0` add nothing outside sampling noise at the `1%` FPR operating point.

**Scope note:** All numbers above measure UNSW-NB15 alone; external cross-network generalization is measured directly in the [lab benchmark](#real-zeek-lab-benchmark--suricata-comparison), [CSE-CIC-IDS2018](#cross-dataset-evaluation-cse-cic-ids2018), [CTU-13](#cross-dataset-evaluation-ctu-13-real-malware-20112013), and [real Wi-Fi](#real-network-evaluation-ambient-shared-wi-fi-captures) sections below.

---

## Baselines, Seed Variance, and Tuning

`python -m src.baselines` tests three controls on the same 21 `L6_live` features and capped class weights under the exact validation-only protocol ([`results/baselines.json`](results/baselines.json)).

**Model complexity comparison:**

| Model | Val detection | Test detection (95% CI) | Test FPR | Test AUROC | Test avg. precision |
|---|--:|--:|--:|--:|--:|
| Logistic regression (one-hot, signed-log numerics) | 21.4% | 20.7% (19.9–21.5%) | 1.0% | 0.900 | 0.857 |
| Random forest (300 trees) | 73.8% | 73.9% (73.1–74.7%) | 1.1% | 0.980 | 0.975 |
| **XGBoost, deployed configuration** | **77.2%** | **77.5% (76.7–78.3%)** | **1.1%** | **0.982** | **0.978** |

A linear boundary ranks flows reasonably overall (AUROC `0.900`) but collapses in the `1%` benign tail (`20.7%`). Random forest trails XGBoost by `3.6` detection points with non-overlapping CIs. Each baseline received one sensible configuration rather than an exhaustive search.

**Seed variance & depth/lr grid:**
- **5 training seeds:** `77.2%–77.5%` test detection (`sd = 0.14` points) at `1.06%–1.12%` FPR — small compared to the `±0.8`-point test sampling CI.
- **Hyperparameter grid (validation detection only):**

| Max Depth | `lr 0.05` | `lr 0.10` |
|---|--:|--:|
| 4 | 75.7% \* | 76.5% |
| 6 | 77.2% (deployed) | 77.1% |
| 8 | 77.6% | 77.1% |

*\* Depth 4 at lr 0.05 hit the 3,000-round cap before early stopping.* Validation picks depth `8`, lr `0.05`, which scores `77.7%` vs. `77.5%` on test — inside sampling noise, so no re-release was warranted.

---

## Unseen Attack Families: Leave-One-Attack-Out

`python -m src.leave_one_out` holds each of the nine UNSW-NB15 attack families completely out of train and validation in turn, sets the `1%` FPR threshold on validation benign flows, and evaluates the held-out test split once ([`results/leave_one_out.json`](results/leave_one_out.json)). A reference fold with zero held-out classes reproduces the deployed release (`77.5%` detection at `1.1%` FPR).

| Held-out family | Test rows | Detection when trained on | Detection when never seen (95% CI) | AUROC vs. benign (never seen) | Alerts typed as |
|---|--:|--:|--:|--:|---|
| Generic | 1,092 | 98.4% | **15.9%** (13.9–18.2%) | 0.861 | Exploits |
| Shellcode | 217 | 83.4% | **44.2%** (37.8–50.9%) | 0.972 | DoS |
| Fuzzers | 2,813 | 37.2% | **6.6%** (5.8–7.6%) | 0.849 | Exploits |
| Reconnaissance | 1,263 | 99.4% | **73.1%** (70.6–75.5%) | 0.985 | Shellcode |
| Exploits | 3,818 | 92.9% | **79.0%** (77.7–80.3%) | 0.981 | DoS |
| Analysis | 67 | 11.9% | **0.0%** (0.0–5.4%) | 0.789 | — |
| DoS | 544 | 89.2% | **84.7%** (81.5–87.5%) | 0.987 | Exploits |
| Backdoor | 52 | 90.4% | **88.5%** (77.0–94.6%) | 0.995 | Exploits |
| Worms | 24 | 100.0% | **100.0%** (86.2–100.0%) | 0.999 | Exploits |

**Takeaways:**
- Holding each family out drops overall attack detection from **77.5% to 49.8%** (`4,927 / 9,890` rows).
- Families resembling an included UNSW-NB15 family survive (`Worms` `100.0%`, `Backdoor` `88.5%`, `DoS` `84.7%`, `Exploits` `79.0%`, `Reconnaissance` `73.1%`), while families with distinct patterns collapse (`Generic` `98.4% → 15.9%`, `Fuzzers` `37.2% → 6.6%`, `Shellcode` `83.4% → 44.2%`, `Analysis` `11.9% → 0.0%`).
- Because cross-split duplicates were removed, this is cross-family generalization within one 2015 simulator — an optimistic upper bound compared to an independent network. Notice AUROC stays `0.79–0.999` even when thresholded recall collapses (`Generic` reaches `0.861` AUROC yet only `15.9%` clears the `1%` benign tail).
- Without `Fuzzers` in training, detection on all remaining families rises from `93.6%` to `96.6%`, confirming `Fuzzers` crowds the benign decision boundary.

---

## Real-Zeek Lab Benchmark & Suricata Comparison

`python scripts/zeek_lab.py` launches throwaway containers on an isolated Docker network, captures raw packets at the victim host via `tcpdump`, parses captures through **real Zeek (`zeek/zeek:9.0.1`)**, and runs `conn.log` through the sensor's `zeek_parser.py`, `FlowFeatureExtractor`, `scan_detector.py`, and release bundle `xgb-live-v2.1` ([`results/zeek_lab.json`](results/zeek_lab.json)). OpenSSH `PerSourcePenalties` is disabled on the lab target so `hydra` runs to completion; each phase is only accepted if the attack tool exits confirming completion.

| Phase | Flows | Model alerts (`>= 0.9560`) | Top model score | Max PSI vs. site baseline | TRW scan alerts |
|---|--:|--:|--:|--:|--:|
| `benign` (2nd window) | 146 | 0 | 0.14 | 0.20 (0/21) | 0 |
| `nmap` SYN scan (ports 1–1024) | 1,032 | **0** | 0.15 | 14.88 (19/21) | **1** |
| `nikto` web vulnerability scan | 2,278 | **0** | 0.61 | 8.02 (18/21) | 0 |
| HTTP flood (`ab`, 2,000 req, `c=50`) | 1,280 | **0** | 0.40 | 9.00 (18/21) | 0 |
| SSH brute force (`hydra`, 120 guesses) | 27 | **0** | 0.26 | 18.38 (19/21) | 0 |

**What this exposed:**
- **0 alerts across 4,617 real-Zeek attack flows.** On UNSW-NB15, `Reconnaissance` rows are completed exchanges (median 10 packets, 564 bytes, `FIN`), while only `84 / ~257k` rows have state `RST` — `72` of which are labeled `Normal`. Half-open SYN probes therefore look benign to the classifier even though `ct_*` windows saturate at `100`.
- **Training-reference PSI fails on real traffic; site-baseline PSI works:** the benign lab window reads `PSI = 8.4` (`20 / 21` features `> 0.25`) against UNSW-NB15, whereas against the site's own prior benign baseline (`inference.drift.site_reference`), benign reads `0.20` vs. pure-attack `8.0–18.4`.
- **Per-source Threshold Random Walk (`src/ingestion/scan_detector.py`):** Implements Jung, Paxson, Berger & Balakrishnan (IEEE S&P 2004) (`P(success|benign) = 0.8`, `P(success|scanner) = 0.2`, `alpha = 0.01`, `beta = 0.99` → ratio `>= 99`, triggering after 4 consecutive failed first contacts from a fresh walk). It caught the `nmap` scan immediately as its own alert (`detector: trw_scan`, independent of the ML classifier). By design it does not trigger on completed-handshake attacks (`nikto`, `ab`, `hydra`), slow scans mixing successes, or distributed multi-source scans.

### Suricata (ET Open) comparison on preserved lab pcaps

Running Suricata `7.0.17` (53,627 ET Open rules) on the 6 preserved `zeek_lab.py --keep` pcaps (`data/lab/20261201T160556Z`, `4,441` attack flows, [`results/suricata_lab_comparison.json`](results/suricata_lab_comparison.json)):

| Phase | Flows | ML alerts | TRW scan detector | Suricata (default `EXTERNAL_NET=!$HOME_NET`) | Suricata (`EXTERNAL_NET=any`) |
|---|--:|--:|--:|---|---|
| `baseline` / `benign` | 146 each | 0 | 0 | 0 threat sigs (offload csum + `SimpleHTTP` info) | +1 `ET INFO POSSIBLE Web Crawl using Curl` |
| `scan` (`nmap -sS` + `-sV`) | 1,032 | **0** | **1** | **Caught (`-sV` UA):** `Possible Nmap User-Agent` (4) | **Caught (`-sV` UA):** `Nmap Scripting Engine` + `Nmap User-Agent` (8) |
| `web_scan` (`nikto`) | 2,094 | **0** | 0 | 0 threat sigs (both hosts RFC1918) | **Caught (40+ sigs, 299 alerts):** XSS, `/etc/passwd`, PHP cmd, `GPL EXPLOIT` |
| `http_flood` (`ab -n 2000`) | 1,288 | **0** | 0 | 0 threat sigs (both hosts RFC1918) | **Tool UA only (1):** `ET INFO ApacheBenchmark Tool User-Agent` |
| `ssh_bruteforce` (`hydra`) | 27 | **0** | 0 | 0 threat sigs (both hosts RFC1918) | **Caught (7 alerts):** `ET SCAN Potential SSH Scan` + `LibSSH BruteForce Attack` |

With `EXTERNAL_NET=any` (necessary on internal RFC1918 `172.18.0.0/16` traffic, where default `!$HOME_NET` detects only 1/4), Suricata catches **3/4** phases via attack/scan signatures (`nmap -sV` UA, `nikto` exploits, `hydra` SSH brute force) and **0/4** volumetric floods (flagging `ab` only via its User-Agent string). TRW uniquely catches the raw SYN sweep independent of application-layer User-Agents, whereas `xgb-live-v2.1` catches **0/4**.

---

## Drift on Mixed Days

Pure-attack PSI (`8.0–18.4`) is an upper bound. `python scripts/drift_dilution.py` mixes the captured 1,032-flow `nmap` SYN scan into synthetic days built from the lab benign captures and applies the production drift rule (`MaxFeaturePSI > 0.25`, [`results/drift_dilution.json`](results/drift_dilution.json)).

| Scan share of day | Alarm rate (1k-flow day) | 10k-flow day | 100k-flow day |
|---|--:|--:|--:|
| 0% | 0–2% | 0% | 0% |
| 1% | 0–1% | 0% | 0% |
| 3% | 27–32% | 0–1% | 0% |
| 10% | 100% | 100% | 100% |

- **Dilution limit:** The PSI alarm crosses `0.25` at **3.5% scan share** (first on `dmean`), meaning one 1,024-port scan trips daily drift only on days under **~30k flows**. `attack_score` PSI stays at `0.05` even on pure scan traffic because the model classifies scans as `Normal`.
- **Benign header-length sensitivity:** Comparing two separate lab runs (`benign` vs. `benign`) tripped the drift alarm in `12 / 12` comparisons (`PSI 0.27–5.96`), isolated to container hostnames changing the HTTP `Host` header length by 9 bytes (`da-lab-server` vs. `da-lab-server-479de642`), shifting `sbytes` PSI to `0.16–1.98` (reverting to `0.03` when normalized).
- **Operational takeaway:** Daily PSI is a **model-health / workload-shift signal**, not an intrusion detector; rebuild `site.json` after deliberate infrastructure or application updates.

---

## Cross-Dataset Evaluation: CSE-CIC-IDS2018

`python scripts/cic_ids2018.py fetch` and `evaluate` run the exact sensor pipeline (`zeek/zeek:9.0.1` → `FlowFeatureExtractor` → `scan_detector` → `xgb-live-v2.1` at threshold `0.9560`) over CSE-CIC-IDS2018 raw pcaps fetched via ~1.3 GB of ranged S3 reads ([`results/cic_ids2018.json`](results/cic_ids2018.json)).

**Ground-truth methodology:** Following literature re-analyses of CIC-IDS2018 (Engelen et al., 2021; Liu et al., 2022), flows are labeled from raw-pcap attacker → victim IP/port dominance inside published windows rather than unjoinable flow CSVs, with two verified dataset quirks corrected: CSV timestamps use UTC-4 with missing AM/PM on some 12-hour windows (`14:01` written as `02:01`), and `604` flows from three undocumented AWS addresses dominating a web-attack window are excluded (before exclusion, those undocumented flows produced 100% of "web attack" alerts). Individual payload bytes were not manually inspected; however, uniform near-zero `attack_score` quantiles across every active attack family rule out a localized labeling quirk.

| Attack (day) | Nearest UNSW family | Attack flows | Release alerts (`>= 0.9560`) | `attack_score` (`p90 / p99 / p100`) | Connection states |
|---|---|--:|--:|---|---|
| DoS attacks-Hulk (16/02) | DoS | 1,803,685 | **0** | `0.203 / 0.274 / 0.873` | FIN 100% |
| DoS attacks-GoldenEye (15/02) | DoS | 29,696 | **0** | `0.051 / 0.217 / 0.742` | RST 82%, FIN 9% |
| DoS attacks-Slowloris (15/02) | DoS | 7,248 | **0** | `0.005 / 0.019 / 0.752` | RST 64%, REQ 31% |
| DoS attacks-SlowHTTPTest (16/02) | DoS | 105,550 | **0** | `0.005 / 0.006 / 0.312` | RST 100% |
| FTP-BruteForce (14/02) | none | 193,360 | **0** | `0.005 / 0.006 / 0.312` | RST 100% |
| SSH-Bruteforce (14/02) | none | 94,237 | **0** | `0.0001 / 0.0004 / 0.918` | FIN 100% |
| Brute Force -Web (22/02 + 23/02) | Exploits | 268 | **0** | `0.253 / 0.807 / 0.937` | FIN 100% |
| Brute Force -XSS (22/02 + 23/02) | Exploits | 117 | **0** | `0.210 / 0.791 / 0.811` | FIN 98%, RST 2% |
| SQL Injection (22/02 + 23/02) | Exploits | 53 | **1** | `0.723 / 0.953 / 0.970` | FIN 100% |

- **1 of 2,234,214 attack flows alerts** — and not due to threshold strictness: `p99` `attack_score` sits at `0.2742` on `Hulk`, `0.2171` on `GoldenEye`, `0.0185` on `Slowloris`, and `0.0004` on `SSH-Bruteforce`, predicting `Normal` on `>99%` of attacks even at `0.50` or `0.70`. (Note: `SlowHTTPTest` and `FTP-BruteForce` are 100% `RST` refused connections with zero service interaction.)
- **7.14%–7.51% FPR on ordinary hosts:** `7.51%` (`5,275 / 70,209`) on Thu 15-02 diagnosis captures, **`7.14%`** (`5,567 / 77,938`) on held-out confirmation days, and `7.13%` (`678 / 9,509`) on victims' background traffic (~1,355 false alerts per host-day).
- **TLS accounts for 64.3% of host false alarms (`24.17%` TLS FPR on Thu 15-02, `3,370 / 13,945`):** TreeSHAP traces this not mainly to the `service=ssl` label (`0.172`), but to `ct_dst_src_ltm` (`0.644`) and byte/packet shape (`sbytes` `0.413`, `smean` `0.410`, `dbytes` `0.399`).
- **TRW scan detector catches unlabeled background scanners:** `376 / 382` TRW hits on ordinary hosts are real external internet port scanners labeled benign in the dataset; the remaining `6` (`0.75 / host-day`) came from outbound client TLS retries to an unreachable server.

---

## Why the False Alarms? Fixes on UNSW-NB15 Alone

`python scripts/cic_false_alarms.py` diagnoses the ordinary-host false alarms on Thu 15-02 (`70,209` flows) and evaluates pre-registered UNSW-NB15 retraining fixes on held-out days (`326,071` flows, [`results/cic_false_alarms.json`](results/cic_false_alarms.json)).

**Root cause in UNSW-NB15 training data:** Taking the 10th–90th percentile envelope of CSE-CIC-IDS2018 TLS false alerts (`724–1,717` bytes / `8–11` pkts up, `1,873–6,018` bytes / `7–12` pkts down; medians `965 B` up, `3.9 KB` down), the `1,571` UNSW-NB15 training flows falling inside that box are **99.2% attacks** (`85%` Exploits) vs. `44%` across the dataset. Ordinary HTTPS traffic barely exists in UNSW-NB15's benign class.

| UNSW-NB15-only model | UNSW test detection | Host FPR (dev) | Host FPR (confirm) | Confirm TLS FPR |
|---|--:|--:|--:|--:|
| Release (`xgb-live-v2.1`) | 77.5% | 7.5% | 6.8% | 18.6% |
| Retrained control | 77.5% | 6.4% | 5.7% | 18.4% |
| Support floor (`src/support_floor.py`, `<100`-row categories masked) | 77.7% | 6.5% | 5.7% | 13.9% |
| No `ct_*` counts | 68.8% | 26.4% | 27.2% | 52.3% |
| No `ct_*` + support floor | 69.0% | 28.8% | 29.1% | 50.0% |

- **Masking rare categories (`ssl`, `dhcp`, rare states) shifts alerts rather than removing them:** TLS FPR drops from `18.4%` to `13.9%`, while non-TLS FPR rises from `1.8%` to `3.2%`, leaving overall host FPR identical (`5.7%`).
- **Removing `ct_*` worsens false alarms 4.8x (`5.7% → 27.2%`)** while dropping UNSW-NB15 detection by 9pp.
- **No UNSW-only threshold rescues transfer:** Every `ct_*` model ranks CSE-CIC-IDS2018 attacks *below* ordinary benign hosts (AUROC `0.27–0.35`), and calibrating each model at 1% development-day benign FPR produces `0.86%–0.98%` confirmation FPR with **`0 / 1,935,304`** active attack detections.

---

## Does Site Data Fix It? Training on the Watched Network

`python scripts/cic_site_adaptation.py` tests whether adding two days of labeled target-network traffic (Wed 14-02, Thu 15-02: 4 ordinary hosts + server `172.31.69.25` with SSH-Bruteforce, GoldenEye, Slowloris) enables generalization to held-out days, unseen attacks (`DoS Hulk` `1.80M` flows on `172.31.69.25`), and an **unseen second server** (`172.31.69.28` web/XSS/SQLi), with per-sensor 1% FPR thresholds ([`results/cic_site_adaptation.json`](results/cic_site_adaptation.json); refused-connection classes excluded).

| Model | AUROC (trained server, later day) | AUROC (new server 22/23 Feb) | Hulk detected | Web attacks detected | Host FPR | Trained server FPR | New server FPR (22/23 Feb) | UNSW test detection |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| Release (`xgb-live-v2.1`, 10-class) | 0.64 | 0.39 / 0.46 | 0.0% | 0.0% | 0.9% | 0.9% | 0.1% / 0.2% | 77.6% |
| Binary, UNSW-NB15 only | 0.05 | 0.43 / 0.57 | 0.0% | 0.0% | 1.1% | 1.7% | 11.0% / 0.4% | 78.1% |
| **Site-adapted (UNSW + 2 site days)** | **1.00** | 0.61 / 0.76 | **100.0%** | 73.7% | 2.3% | 3.6% | 44.5% / 32.4% | 78.2% |
| Site-adapted, no `ct_*` | 0.97 | **0.76 / 0.97** | 52.3% | **91.1%** | 0.7% | 2.5% | 23.1% / 2.2% | 71.1% |

- **Two site days transfer in time on the same sensor:** AUROC `1.00` on unseen `DoS Hulk` (`100.0%` detection at `3.6%` server FPR, `2.3%` host FPR), with zero UNSW-NB15 regression (`78.2%`).
- **`ct_*` encodes sensor topology:** All 98,441 site training attacks occurred at `172.31.69.25` vs. `2,374` benign flows (`0` at ordinary hosts), so `ct_*` windows overfit to "this is the attacked server" and collapse on unseen server `172.31.69.28` (`32.4%–44.5%` FPR). Dropping `ct_*` transfers far better to `172.31.69.28` (`0.76/0.97` AUROC, `91.1%` web attack detection) at the cost of half the flood recall (`52.3%` vs. `100.0%`).

---

## Cross-Dataset Evaluation: CTU-13 Real Malware (2011–2013)

`python scripts/ctu13.py fetch` and `evaluate` score real sandbox botnet malware from [Stratosphere CTU-13](https://www.stratosphereips.org/datasets-ctu13) through the exact same `zeek/zeek:9.0.1` + `FlowFeatureExtractor` + `xgb-live-v2.1` (`threshold = 0.9560`) pipeline ([`results/ctu13.json`](results/ctu13.json)).

> **Containment policy:** Live malware detonation against any network is intentionally avoided due to physical containment risk and negligible marginal scientific gain once three independent generalization failures are established. CTU-13 supplies real sandbox botnet captures safely offline — while remaining a 2011–2013 corpus rather than a 2026 malware test.

**Data-integrity & label rules:**
- **Labels:** CTU-13 `.binetflow` maps `From-Botnet` → `Botnet` and `From-Normal`/`flow=Normal` → `Normal`, joined on bidirectional 5-tuple (`(proto, src_ip, dst_ip)` for `icmp`) within `[StartTime - 5s, StartTime + Dur + 5s]`. `Background`, `To-Botnet`, `To-Normal`, and unmatched flows are excluded and documented per scenario; `72` external RDP scan flows (`82.162.140.147`) documented in Scenario 9's README are excluded from `scen9_normal`.
- **Untruncated vs. truncated router pcaps:** CTU-13's full router captures (`*.truncated.pcap.bz2`) truncate packets to 54B TCP / 42B UDP / 66B ICMP, causing Zeek to turn **34.0%** (Scen 5) and **63.4%** (Scen 11, incl. `126,022 / 126,038` ICMP flood flows) into **`0`-packet `OTH` stubs** with `100%` `service='-'`. Primary scoring therefore uses **only untruncated full-packet captures** (`0` zero-packet stubs, full Zeek DPI): Scenarios 1 (`Neris`), 3 (`RBot`), 5 (`Virut`), and Scenario 9 (`Normal`). Truncated router captures are reported solely as diagnostics.

| Scenario / Capture | Malware / Class | Flows | Alerts (`>= 0.9560`) | Rate (95% CI) | `attack_score` (`p50 / p90 / p99 / p100`) | Notes / Partition |
|---|---|--:|--:|--:|---|---|
| **Scen 1 (`Neris`, full)** | Botnet | 31,277 | **5,814** | **18.59%** (18.16–19.02%) | `0.111 / 0.984 / 0.999 / 1.000` | `98.25%` of hits (`5,712`) are `dns`/`http`; non-`dns`/`http` = **`0.48%`** (`102 / 21,183`) |
| **Scen 3 (`RBot`, full)** | Botnet | 54,838 | **378** | **0.69%** (0.62–0.76%) | `0.112 / 0.272 / 0.686 / 0.998` | `54,450` missed `service='-'`; non-`dns`/`http` = **`0.69%`** (`377 / 54,827`) |
| **Scen 5 (`Virut`, full)** | Botnet | 1,525 | **58** | **3.80%** (2.95–4.89%) | `0.005 / 0.675 / 0.996 / 1.000` | `42 / 58` hits (`72.4%`) on `dns`/`http`; non-`dns`/`http` = **`1.18%`** (`16 / 1,357`) |
| **Combined Primary (Scen 1+3+5)** | **Botnet** | **87,640** | **6,250** | **7.13%** (6.96–7.30%) | `0.105 / 0.831 / 0.997 / 1.000` | `56.02%` on `dns`/`http` (`5,755 / 10,273`); **`0.64%`** (`495 / 77,367`) elsewhere |
| **Scen 9 (`Normal`, full)** | **Benign** | **487** | **63** | **12.94%** (10.24–16.21%) | `0.505 / 0.973 / 0.997 / 0.998` | `51.43%` FPR on `dns`/`http` (`54 / 105`, `53 / 95` on `dns`); **`2.36%`** (`9 / 382`) elsewhere |
| *Diag: Scen 5 (`Virut`, trunc)* | Botnet / Normal | 1,318 / 3,305 \* | 323 / 654 | *24.51% / 19.79%* | `p50 0.101 / 0.153` (raw) | \* Excl. `771` bot + `6,043` norm `0`-pkt stubs (`7.00%` norm raw); `service='-'` |
| *Diag: Scen 11 (`RBot`, trunc)* | Botnet / Normal | 16 / 395 \* | 3 / 98 | *18.75% / 24.81%* | `p99 0.020` (bot raw) | \* Excl. `75,558` ICMP bot + `673` norm `0`-pkt stubs (`0.004%` bot raw / `75,574`) |

**Symmetric `dns`/`http` confound across Botnet and Normal:**

| Slice | Partition | Flows | Alerts (`>= 0.9560`) | Rate (95% CI) | Share of Slice Alerts |
|---|---|--:|--:|--:|--:|
| Scen 1 (`Neris`) | `dns` only | 8,858 | 5,106 | **57.64%** (56.61–58.67%) | 87.82% |
| Scen 1 (`Neris`) | `http` only | 1,236 | 606 | **49.03%** (46.25–51.81%) | 10.42% |
| **Scen 1 (`Neris`)** | **Non-`dns`/`http`** | **21,183** | **102** | **0.48%** (0.40–0.58%) | 1.75% |
| **Combined Primary (1+3+5)** | **Non-`dns`/`http`** | **77,367** | **495** | **0.64%** (0.59–0.70%) | 7.92% |
| Scen 9 (`Normal`) | `dns` or `http` | 105 | 54 | **51.43%** (41.99–60.77%) | 85.71% |
| **Scen 9 (`Normal`)** | **Non-`dns`/`http`** | **382** | **9** | **2.36%** (1.24–4.42%) | 14.29% |

**Excluded-flow accounting (untruncated primary scenarios):**

| Scenario | Zeek Total Flows | Scored (`Botnet` / `Normal`) | `Background` | `To-Botnet` / `To-Normal` | `Time_mismatch` | `Unmatched` | Ext. RDP Attack |
|---|--:|--:|--:|--:|--:|--:|--:|
| Scen 1 (`Neris`) | 31,735 | 31,277 (98.56%) | 363 (1.14%) | 0 | 0 | 95 (0.30%) | — |
| Scen 3 (`RBot`) | 62,936 | 54,838 (87.13%) | 4,382 (6.96%) | 0 | 14 (0.02%) | 3,702 (5.88%) | — |
| Scen 5 (`Virut`, full) | 1,549 | 1,525 (98.45%) | 10 (0.65%) | 0 | 0 | 14 (0.90%) | — |
| Scen 9 (`Normal`, full) | 559 | 487 (87.12%) | — | — | — | — | 72 (`82.162.140.147`) |

**Key CTU-13 finding (verified via TreeSHAP on `2,000` sampled misses from `81,390` primary misses, `mean attack_score = 0.1621`):**
- Once `dns`/`http` flows are stripped, genuine detection settles to **`0.64%`** across all three botnet families (`0.48%` `Neris`, `0.69%` `RBot`, `1.18%` `Virut`), while benign `Normal` FPR drops from `51.43%` (`dns`/`http`) to **`2.36%`** — proving Scenario 1's `18.59%` headline was driven by generic `dns`/`http` shape miscalibration rather than botnet detection.
- Meanwhile, **genuine botnet signals actively push `xgb-live-v2.1` toward `Normal`**: `state` (`mean |SHAP| = 0.8520`, signed **`-0.8498`** across `1,687` `REQ` + `167` `RST` flows), `ct_src_ltm` (`0.6499`, signed **`-0.6499`** at `p50 = 99.0`, `p90 = 100.0`), `spkts` (`0.5122`, signed **`-0.5073`**, `p50 = 2.0`), `proto` (`0.4682`, signed `-0.4440`), and `dinpkt` (`0.3747`, signed `-0.3691`) overwhelm `ct_dst_src_ltm` (`+0.8798`).

### Cross-regime coverage summary

| Evaluation Regime | Era | Status | Measured Result (`xgb-live-v2.1`) |
|---|---|---|---|
| **In-distribution benchmark** (`UNSW-NB15` deduped test) | 2015 | Covered | `77.6%` detection @ `1.09%` FPR (`0.708` macro F1) |
| **Independent network corpus** (`CSE-CIC-IDS2018`) | 2018 | Covered | `1 / 2,234,214` attack alerts; `7.14%–7.51%` ordinary-host FPR (`24.2%` TLS) |
| **Offline real malware + benign** (`CTU-13` Scen 1, 3, 5, 9) | 2011–2013 | Covered | **`0.64%`** non-`dns`/`http` Botnet recall; `7.13%` aggregate confounded by `dns`/`http`; `12.94%` (`2.36%` non-`dns`/`http`) `Normal` FPR |
| **Live local attack lab** (`nmap`, `nikto`, `ab`, `hydra`) | 2026 | Covered | `0 / 4,617` ML alerts (TRW caught `nmap`; Suricata `EXTERNAL_NET=any` `3/4` behavior) |
| **Live ambient benign** (`home-01` shared Wi-Fi) | 2026 | Covered (`ssl`/`quic` scoped out) | `0.99%` aggregate masked `35–36%` TLS/QUIC FPR (`10–11%` @ site threshold); `day6`–`day7` retired |
| **Live 2026 malware** | 2026 | Intentionally untested | Avoided due to containment risk; real-malware transfer tested offline on CTU-13 |

---

## Real-Network Evaluation: Ambient Shared Wi-Fi Captures

> **Pre-registered:** Hypotheses, predictions, and the `N = 50` alerts/day decision rule were committed in [`results/PRE_REGISTRATION.md`](results/PRE_REGISTRATION.md) prior to scoring held-out days. Capture metadata later established that `day2`–`day5` were ambient traffic on an **open shared Wi-Fi** segment rather than a personal home network, and `day6`–`day7` ran on a **WPA2-encrypted Wi-Fi** segment where a capture defect invalidated response features. Network SSIDs and internal subnets are redacted throughout.

**Setup & independent vouching:** Seven 802.11 monitor-mode `pktmon` captures (`day1`–`day7`, 7.1M IP packets unwrapped via `scripts/ingest_capture.py`) ran through `zeek/zeek:9.0.1`; `day2`–`day7` (`520,639` unique `home-01` flows) were scored through the live SQS → Lambda scorer (`xgb-live-v2.1`). Independent verification found zero attack evidence:
- **Zeek `weird.log` (`results/weird_log_vouch.json`):** High-count anomalies (`possible_split_routing`, `data_before_established`, `QUIC_spurious_short_header...`, mDNS `DNS_Conn_count_too_large`) are standard 802.11 monitor-mode artifacts; low-level framing flags occur at `< 1 in 10,000` flows.
- **Suricata 7.0.17 ET Open (`results/suricata_home_vouch.json`):** **0 severity-1 alerts** across all 7 captures.

*(Deduplication verification on `dt=2026-11-12`: a duplicate batch replay wrote `237,268` raw S3 rows for `118,714` unique `flow_id`s, while DynamoDB persisted exactly `1,786` unique alerts vs. `3,570` raw `alert=True` S3 rows.)*

### Clean `day2`–`day5` captures: base-rate masking hides 35–36% TLS/QUIC FPR

`day2`–`day5` (`500,457` flows; `488,652` after excluding `weird.log`/Suricata-flagged flows) captured open shared Wi-Fi (`Authentication: Open`, `0%` `Protected=1` frames, `94.7%–98.3%` bidirectional QUIC, `1,926–4,010` source IPs, `57–83%` mDNS multicast). At the vouched site threshold (`0.9938`), aggregate FPR reads **`0.99%`** (`0.82%–1.10%`/day) — purely because `410,667` ambient mDNS flows (`0.88%` FPR) dilute the `11,030` bidirectional TLS/QUIC flows (`results/real_wifi_tls_quic_fpr.json`):

| Service (`day2`–`day5`, `dpkts > 0`) | Bidirectional flows | FPR @ release (`0.9560`) | Alerts @ `0.9560` | FPR @ site (`0.9938`) | Alerts @ `0.9938` |
|---|---:|---:|---:|---:|---:|
| **`quic,ssl`** | 5,683 | **35.51%** | 2,018 | **10.14%** | 576 |
| **`ssl`** | 5,347 | **36.23%** | 1,937 | **11.17%** | 597 |
| `dns` (bidirectional subset) | 17,097 | 21.35% | 3,651 | 2.13% | 364 |
| `http` | 151 | 11.92% | 18 | 3.31% | 5 |
| `-` (unlabeled) | 7,203 | 4.83% | 348 | 0.69% | 50 |
| *All `day2`–`day5` flows (incl. 410k mDNS)* | *500,457* | *4.82%* | *24,112* | *0.99%* | *4,974* |

Even after per-sensor calibration on `488,652` vouched flows, **>1 in 10 bidirectional TLS/QUIC connections triggers a false alarm** (`10.14%–11.17%`; `35.5%–36.2%` at release).

### Retired `day6`–`day7` captures: WPA2 `Protected=1` postmortem & ingestion guard

Held-out days `day6`–`day7` (`20,182` flows; [`results/held_out_eval.json`](results/held_out_eval.json), [`results/alert_breakdown.json`](results/alert_breakdown.json)) recorded `6.53%` release FPR and `0.77%` (`78.0/day > N=50`) site FPR, **but are invalid and retired from capability claims**:
1. **802.11 decryption drop:** Minutes before `day6` and `day7`, the sensor switched to a WPA2-encrypted Wi-Fi network. `pktmon --comp nics` captured outbound frames unencrypted (`Protected=0`) and inbound AP → client frames pre-decryption (`Protected=1`). `dot11_to_ethernet()` dropped 100% of sampled inbound `fromds=1` `Protected=1` frames (`1.22M` / `1.43M` dropped frames), leaving **`100.0%` of `:443` flows with `dpkts == 0` / `dbytes == 0`** (`10/11` campaign `trw_scan` false alarms also came from `resp_pkts == 0` monitor-mode asymmetry).
2. **Subnet shift:** mDNS dropped from `57–83%` to `1.5–2.7%`, contributing alongside response collapse to the `5.51–6.26` `MaxFeaturePSI` jump (`src/inference/drift.py` `EPS = 1e-4` verified free of quantile collapse via `sbytes` deciles).
3. **Permanent fix (`scripts/ingest_capture.py`):** `check_capture_quality()` now aborts ingestion before SQS publishing (exit `1` unless `--allow-asymmetric`) when `protected_data_share > 25%`, `fromds_protected_share > 50%`, or `>80%` of `:443` flows have `resp_pkts == 0`. Offline WPA2 PSK decryption was rejected on privacy grounds (shared passphrase across multiple users).

### Decision on TLS/QUIC traffic

- **Default deployment posture (scoped out):** Suppress `L6_live` model alerting on `ssl` and `quic,ssl` rather than claiming per-sensor thresholding solves them.
- **Future research path:** On clean, authorized single-user captures, evaluate 2–3 `ssl.log` handshake signals (SNI rarity, cert validity/self-signed flag, JA3/JA4 rarity) strictly for encrypted services.

Full campaign artifacts: [`results/PRE_REGISTRATION.md`](results/PRE_REGISTRATION.md), [`results/real_wifi_tls_quic_fpr.json`](results/real_wifi_tls_quic_fpr.json), [`results/weird_log_vouch.json`](results/weird_log_vouch.json), [`results/suricata_home_vouch.json`](results/suricata_home_vouch.json), [`results/held_out_eval.json`](results/held_out_eval.json), [`results/alert_breakdown.json`](results/alert_breakdown.json).

---

## v1 Ablation Findings (Historical Reference)

From `src/train_baseline.py` (argmax decision; `ct_*` and `Worms` findings carry forward directly into v2):

| Level | Features | Macro F1 | FPR (Normal) | Worms F1 \* | Converged |
|---|--:|--:|--:|--:|---|
| `L0_full` | 39 | 0.7347 | 12.75% | 0.8575 | Yes (iter 2060) |
| `L1_no_ct` | 29 | 0.6855 | 17.40% | 0.8829 | Yes (iter 1969) |
| `L2_no_ct_no_artifacts` | 25 | 0.6645 | 17.32% | 0.7669 | Yes (iter 2274) |
| `L3_conn_native` | 11 | 0.6503 | 20.80% | 0.7361 | Yes (iter 1868) |
| `L4_no_worms_giveaways` | 34 | 0.6913 | 13.09% | 0.6642 | Yes (iter 2060) |
| `L5_no_ttl_proxies` | 33 | 0.6907 | 13.06% | 0.6629 | Yes (iter 2060) |

*\* Worms F1 listed for traceability only — excluded from capability claims.*

- **`ct_*` windows are load-bearing (`L0 → L1`):** Removing the 10 sliding-window features costs `4.9pp` macro F1, increases `FPR(Normal)` by `+4.6pp`, and drops `Shellcode` F1 by **`27.8pp`** (`0.7099 → 0.4321`), `Fuzzers` `-7.1pp`, `Backdoor` `-3.8pp`, `DoS` `-3.1pp`, `Normal` `-2.6pp`, `Exploits` `-2.1pp`.
- **Worms is a simulation fingerprint (`L0 → L4 → L5`):** All 24 `Worms` test rows share a single `sttl` value and constant `ct_dst_sport_ltm = 0.0`; removing 5 explicit fingerprint columns drops Worms F1 by `~20pp` (`0.8575 → 0.6642`), and `12 / 33` remaining features in `L5` have `<= 3` distinct values for `Worms`.

---

## Ingestion Layer (Sensor Side)

```text
Zeek conn.log  ->  zeek_parser.py  ->  feature_extractor.py  ->  sqs_publisher.py
    (TSV)           (generator)       (stateful, windowed)       (local | SQS)
                         └──────────>  scan_detector.py  (per-source sequential TRW;
                                       triggers attach to message `detections`)
```

`feature_extractor.py` verifies every formula directly against UNSW-NB15 CSV values (`median ratio = 1.000`):

| Feature | Verified definition |
|---|---|
| `sbytes`, `dbytes` | IP-level bytes (`orig_ip_bytes` / `resp_ip_bytes`, TCP SYN-only `>= 40 B`) |
| `smean`, `dmean` | `bytes / pkts` |
| `sload`, `dload` | `(bytes - mean) * 8 / dur` |
| `sinpkt`, `dinpkt` | `dur * 1000 / (pkts - 1)` (milliseconds) |
| `ct_*` | Matching flows across the **last 100 flows globally**, including the current flow (`[1, 100]`) |
| `state` | Non-TCP: `CON` (reply) / `INT` (none); TCP mapped from Zeek `conn_state` (`FIN` / `CON` / `REQ` / `RST`) |

18 Argus-only columns without `conn.log` equivalents (`feature_extractor.ZEEK_GAP_FEATURES`) are zero-filled and excluded from `L6_live`. Each published payload conforms to versioned contract `drift-anchor/flow-features/v1` ([`src/contracts.py`](src/contracts.py)).

| Env var | Default | Effect |
|---|---|---|
| `DRIFT_ANCHOR_ENV` | `local` | `local` writes JSONL; `aws` publishes to SQS |
| `DRIFT_ANCHOR_LOCAL_OUT` | `data/processed/local_queue.jsonl` | Output path in local mode |
| `DRIFT_ANCHOR_SQS_URL` | *(empty)* | Required in `aws` mode |
| `DRIFT_ANCHOR_BATCH_SIZE` | `10` | SQS batch size (max 10) |
| `DRIFT_ANCHOR_SENSOR_ID` | `local` | Prefix of emitted `flow_id`s |

---

## Cloud Serving & MLOps Architecture (AWS)

```text
sensor (Zeek + FlowFeatureExtractor + TRW)       stateful ct_* windows live here
   |  flow-features/v1 messages
   v
SQS flow queue ──(3 failed receives)──> DLQ ──> alarm ─┐
   |  batches <= 100, partial-batch failure handling    │
   v                                                    │
scorer Lambda ── bundle (S3 models/<version>/: model.ubj + bundle.json
   |              = features, transforms, threshold, calibration, drift reference)
   |── all predictions ─> S3  predictions/dt=YYYY-MM-DD/*.jsonl.gz
   |── EMF metrics ─────> CloudWatch: FlowsScored, AlertsWritten, AlertRate ─> alarm ─┤
   └── score >= thr / TRW ─> DynamoDB alerts (idempotent, TreeSHAP) ─> SNS           │
                                     ^           │                                    │
API Gateway HTTP API (IAM) ─> API Lambda: GET /alerts, GET /alerts/{id}, POST /feedback
                                                 │ verdicts ─> S3 labels/ (retained)  │
EventBridge Scheduler (daily) ─> drift Lambda: PSI vs site/train ref + 7d precision ─> alarm
                                                                                      v
                                                       ops SNS topic -> owner email
```

- **Immutable model bundles:** `src.export_bundle` packages `model.ubj` + `bundle.json` (feature list, transforms, threshold, isotonic calibration, training drift reference, SHA-256 booster hash check); `scripts/release_model.py` validates parity before S3 upload. Terraform references `model_version` and validates existence on plan.
- **Serving parity & deploy smoke gate:** `tests/test_bundle_parity.py` verifies exact offline vs. bundle test metrics. Every CI deploy runs `scripts/e2e_check.py` over `66` multi-class fixture flows (`tests/fixtures/smoke_flows.json`) end-to-end through SQS → Lambda → DynamoDB + S3, verifying alert class, score, calibrated confidence, top-5 TreeSHAP values, and benign logging (`e2e-*` sensors are isolated from `AlertRate` metrics, SNS paging, and daily drift PSI).
- **Idempotency & ordered feedback:** `alert_id = sha256(flow_id | model_version)[:32]` prevents duplicate alerts/notifications on SQS retries; DynamoDB conditional writes order analyst verdicts (`409` on stale concurrent writes) and keep S3 `labels/` permanently (`predictions/` expire at 90 days, alerts at 30 days).
- **XGBoost version guard:** Lambda layers enforce `xgboost >= export_version` (older 3.0.x builds silently dropped per-class `base_score`, caught by e2e).

### Infrastructure, CI/CD, and $0 Cost Design

Two Terraform stacks use S3 native locking (`use_lockfile`):

| Stack | Applied by | Owns |
|---|---|---|
| `infra/bootstrap` | Admin (once) | S3 state bucket, AWS Budget, ops SNS topic, GitHub OIDC provider, least-privilege plan/deploy roles, workload permissions boundary |
| `infra` | GitHub Actions | SQS + DLQ, Scorer/API/Drift Lambdas, DynamoDB, S3 data lake, API Gateway, CloudWatch alarms/dashboard, EventBridge schedule |

- **OIDC least-privilege CI (`.github/workflows/ci.yml`):** No long-lived AWS keys in GitHub. Actions are commit-SHA pinned and Dependabot-maintained; `python` (`compileall` + `pytest`) and `terraform` (`fmt` + `validate`) run on every push/PR, while OIDC `terraform plan` (PRs) and `terraform apply` + `e2e_check.py` behind the `production` environment (`main`) activate when repository variables `PLAN_ROLE` and `DEPLOY_ROLE` are set. Bootstrap state is explicitly denied to the CI deploy role, and all Lambda zips build deterministically with LF line endings and fixed modes across Windows and Linux.
- **Always-free tier budget:** Designed for **$0/month** (`pipeline_enabled = false` stops SQS long-polling when idle; AWS Budget alerts at 1% / `$0.10` of a `$10` threshold).

### Runbook

```bash
# 1. One-time account bootstrap (admin credentials)
aws s3api create-bucket --bucket drift-anchor-tfstate-<account> \
  --region ap-southeast-1 --create-bucket-configuration LocationConstraint=ap-southeast-1
cd infra/bootstrap && terraform init && terraform apply   # owner_email in terraform.tfvars
# Confirm the SNS subscription email for the ops topic

# 2. Build layer (when requirements-lambda.txt changes) & release model
python scripts/build_layer.py --publish --s3-bucket <model-bucket>
python -m src.train_select && python -m src.report_eval
python -m src.export_bundle --version xgb-live-v2.1
python scripts/release_model.py --version xgb-live-v2.1

# 3. Deploy & verify app stack (normally CI on merge to main)
cd infra && terraform init && terraform apply
python scripts/e2e_check.py --n 200
terraform output dashboard_url

# 4. Daily operations, calibration, & local pcap ingestion (authorized networks only)
aws lambda invoke --function-name drift-anchor-drift --payload '{"day":"YYYY-MM-DD"}' \
  --cli-binary-format raw-in-base64-out out.json
awscurl --service execute-api --region ap-southeast-1 "$(terraform output -raw api_url)alerts"
python scripts/export_feedback.py
python scripts/site_baseline.py --end YYYY-MM-DD --days 7 --upload
python scripts/sensor_thresholds.py --end YYYY-MM-DD --days 7 --sensors <ids> --upload

python scripts/ingest_capture.py --sensor <sensor-id> capture.pcapng          # dry run: Zeek + quality check
python scripts/ingest_capture.py --sensor <sensor-id> --send capture.pcapng   # publish to SQS (fails on WPA2 asymmetry)
python scripts/ingest_capture.py --smoke --send capture.pcapng                # e2e- sensor: stored, never pages
```

**Sensor thresholding guards (`scripts/sensor_thresholds.py`):** Per-sensor thresholds are refreshed every 5 minutes by the scorer, never lowered below the release bundle threshold unless `--allow-lower` is passed, rounded safely above prediction-log precision, and bypassed by `e2e-*` smoke traffic.

---

## Open Problems

1. **Per-sensor feedback retraining & `ct_*` transfer trade-off:** Two labeled days on a server fix unseen-attack detection on that server (`1.00` AUROC) but fail to transfer across servers when `ct_*` encodes sensor volume (`0.61/0.76` AUROC vs. `0.76/0.97` without `ct_*`, at the cost of `52.3%` vs. `100.0%` Hulk recall). Analyst verdicts already accumulate in `labels/`, but automated per-sensor retraining and cross-sensor evaluation remain unbuilt.
2. **Clean single-user capture & TLS/QUIC scoping:** Real open shared Wi-Fi established that `L6_live` false-alarms on `35–36%` (`10–11%` calibrated) of bidirectional TLS/QUIC flows (`day2`–`day5`), while `day6`–`day7` revealed WPA2 `Protected=1` frame drops. Evaluating whether 2–3 `ssl.log` handshake features rescue encrypted traffic requires clean, authorized single-user captures (e.g., wired tap or decrypted single-user interface) where `check_capture_quality()` passes cleanly.
3. **Site-calibrated drift alarm threshold:** `MaxFeaturePSI > 0.25` is not yet calibrated against multi-thousand-flow benign day-to-day variance on a stable target network (a 9-byte `Host` header change tripped `0.27–5.96`, whereas a 1,024-port scan needed `~3.5%` daily flow share to alert).

---

## Repository Layout

```text
drift-anchor/
+-- MODEL_CARD.md                    # intended use, family/base-rate metrics, operational limits
+-- data/                            # original CSVs (gitignored, unmodified) + processed/
+-- models/                          # encoders, scaler, levels/<level>.ubj, bundles/<version>/
+-- results/                         # EVALUATION.md, PRE_REGISTRATION.md, eval_v2.json, leave_one_out.json,
|                                    # zeek_lab.json, suricata_*.json, cic_*.json, ctu13.json,
|                                    # real_wifi_tls_quic_fpr.json, held_out_eval.json, alert_breakdown.json
+-- src/
|   +-- config.py                    # paths, feature tiers, ablation ladder, LIVE_FEATURES
|   +-- data_audit.py / rebuild_split.py / preprocess.py
|   +-- train_select.py              # v2: train all levels, select + threshold + calibrate on val
|   +-- leave_one_out.py             # unseen-family study: hold each attack family out in turn
|   +-- baselines.py                 # simpler models, seed variance, tuning grid (val only)
|   +-- support_floor.py             # candidate categorical frequency masking experiment
|   +-- report_eval.py               # eval_v2.json -> results/EVALUATION.md
|   +-- train_baseline.py            # v1 ablation (historical Worms & ct_* analysis)
|   +-- export_bundle.py             # level -> serving bundle (+ decision, calibration, drift ref)
|   +-- contracts.py                 # versioned sensor -> cloud message contract
|   +-- inference/                   # bundle loading, transform, decision, TreeSHAP, PSI drift
|   +-- aws_lambda/                  # scorer.py, api.py, drift.py handlers
|   +-- ingestion/                   # Zeek parser, FlowFeatureExtractor, TRW scan detector, SQS publisher
+-- docs/                            # static pipeline replay page (GitHub Pages), data from scripts/build_showcase.py
+-- infra/
|   +-- bootstrap/                   # admin stack: state bucket, budget, OIDC roles, boundary
|   +-- modules/{ingestion,scoring,serving,monitoring}
+-- scripts/                         # build_layer, release_model, e2e_check, export_feedback,
|                                    # site_baseline, sensor_thresholds, ingest_capture,
|                                    # zeek_lab, drift_dilution, cic_ids2018, cic_site_adaptation,
|                                    # cic_false_alarms, ctu13, make_smoke_fixture, build_showcase
+-- tests/                           # 289 unit, handler, contract, drift, ingestion, and parity tests
```

---

## Reproducing

```bash
pip install -r requirements.txt          # Python 3.12, exact pins
python -m src.rebuild_split              # clean + stratified re-split
python -m src.preprocess                 # encode + scale (fit on train only)
python -m src.train_select               # ~10 min on CPU: all levels, val selection
python -m src.report_eval                # results/EVALUATION.md
python -m src.leave_one_out              # ~15 min: results/leave_one_out.json
python -m src.baselines                  # ~30 min: results/baselines.json
python -m src.support_floor              # ~5 min: results/support_floor.json
python scripts/zeek_lab.py               # Docker real-Zeek lab -> results/zeek_lab.json
python scripts/drift_dilution.py         # needs lab captures in data/lab (zeek_lab.py --keep)
python scripts/cic_ids2018.py fetch      # ~1.3 GB ranged S3 reads + Zeek in Docker
python scripts/cic_ids2018.py evaluate   # results/cic_ids2018.json
python scripts/cic_ids2018.py fetch --all-hosts  # + ordinary hosts (~0.8 GB)
python scripts/cic_site_adaptation.py    # results/cic_site_adaptation.json
python scripts/cic_false_alarms.py       # ~15 min: results/cic_false_alarms.json
python scripts/ctu13.py fetch            # Stratosphere CTU-13 pcaps + binetflow + Zeek in Docker
python scripts/ctu13.py evaluate         # results/ctu13.json
python -m pytest -q                      # 289 tests (parity checks run when artifacts exist)
```

`requirements-lambda.txt` pins the Lambda layer (`numpy` + `xgboost-cpu`); `boto3` is only required on the sensor when running `DRIFT_ANCHOR_ENV=aws`.
