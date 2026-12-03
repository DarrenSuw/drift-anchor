# Model card: `xgb-live-v2.1`

The served flow classifier of Drift-Anchor, in the format of Mitchell et al.,
"Model Cards for Model Reporting" (FAT* 2019). Every number here is
reproduced by a script in this repository; the source is named next to it.

## Model details

| | |
|---|---|
| Release | `xgb-live-v2.1`, exported 2026-11-07 (`models/bundles/xgb-live-v2.1/bundle.json`) |
| Algorithm | XGBoost 3.4.1, `multi:softprob` over 10 classes (Normal + 9 UNSW-NB15 attack families), 2,291 boosting rounds of 10 trees each (best iteration 2,290) |
| Training | lr 0.05, depth 6, subsample 0.8, colsample 0.8, early stopping on validation log-loss, class weights capped at 10x (`src/train_select.py`) |
| Inputs | 21 features of one network flow that a Zeek sensor reproduces exactly (`config.LIVE_FEATURES`): byte, packet, duration and rate counts, inter-packet times, protocol, service, connection state, and seven `ct_*` counts over the last 100 connections |
| Output | `attack_score = 1 - P(Normal)`; an alert when it is >= 0.9560; the attack type is the most likely attack class; `confidence` is the isotonic-calibrated P(attack); five TreeSHAP contributions explain each alert |
| Decision | Threshold chosen so 1% of *validation* benign flows alert; test data was never used for a choice |
| Code and licence | This repository |

## Intended use

- **For:** triage on a network monitored with consent. Alerts are leads
  for an analyst, who records a verdict (`POST /feedback`). Those verdicts
  become labels for the next model.
- **Run alongside its two companions,** never alone: the per-source scan
  test on the sensor (`src/ingestion/scan_detector.py`) and daily drift
  against the site's own baseline. Each covers a failure the classifier has
  (below).
- **Not for:**
  - automated blocking or any action without a person in the loop;
  - evidence about an individual;
  - networks where nobody reviews alerts;
  - a claim of protection against attacks outside UNSW-NB15's nine
    families.

## Training and evaluation data

UNSW-NB15 (Moustafa & Slay, 2015): synthetic traffic from one traffic
generator on one testbed in 2015.

- **The official split was not used.** It leaks: 133k train/test pairs of
  identical rows. `src/rebuild_split.py` deduplicates and drops rows whose
  identical features carry conflicting labels, then re-splits 70/15/15,
  stratified.
- **Split sizes:** 105,867 train, 22,686 validation, 22,686 test.
- **Composition:** test is 56.4% Normal (12,796 flows); the rest are
  attacks (9,890).

## Metrics: test split, scored once

Source: `results/eval_v2.json`; intervals are 1,000-sample bootstraps over
test rows.

| Target FPR (set on val) | Detection | Test FPR | Alerts per 1M benign flows |
|---|--:|--:|--:|
| 0.1% | 59.4% | 0.15% | 1,485 |
| 0.5% | 72.5% | 0.57% | 5,705 |
| **1% (deployed)** | **77.6%** (76.7-78.4) | **1.09%** (0.92-1.28) | 10,941 |
| 5% | 88.4% | 5.13% | 51,344 |

- **Calibration:** attack-score ECE is 0.053 raw and 0.004 after isotonic
  calibration on validation.
- **Macro F1 over 10 classes:** 0.708 (0.683-0.729).

### Per attack family at the deployed threshold

From the reference fold of `results/leave_one_out.json`, a retrain that
reproduces the release (77.5% detection, 1.11% FPR):

| Family | Test rows | Detected (95% Wilson CI) |
|---|--:|--:|
| Reconnaissance | 1,263 | 99.4% (98.9-99.7) |
| Generic | 1,092 | 98.4% (97.5-99.0) |
| Exploits | 3,818 | 92.9% (92.0-93.7) |
| Backdoor | 52 | 90.4% (79.4-95.8) |
| DoS | 544 | 89.2% (86.3-91.5) |
| Shellcode | 217 | 83.4% (77.9-87.8) |
| Fuzzers | 2,813 | **37.2%** (35.4-39.0) |
| Analysis | 67 | **11.9%** (6.2-21.8) |
| Worms | 24 | 100% (86.2-100), a simulator fingerprint (README, v1 findings) |

### Precision depends on how rare attacks are

The test split is 44% attacks, so its 98.2% alert precision does not carry
over to a real network. At the same operating point:

| Share of flows that are attacks | Alert precision at 1% FPR | at 0.1% FPR |
|---|--:|--:|
| 43.6% (test split) | 98.2% | 99.7% |
| 10% | 88.7% | 97.8% |
| 1% | 41.7% | 80.0% |
| 0.1% | 6.6% | 28.4% |

On a network where 1 flow in 1,000 is hostile, most alerts at the deployed
threshold are false. The 0.1% target trades detection (59.4%) for alerts an
analyst can trust. For the same reason, the calibrated `confidence` is
P(attack) at UNSW-NB15's base rate. On another network it must be
re-weighted to that network's prior before anyone reads it as a
probability.

## Quantitative analyses

| Question | Answer | Source |
|---|---|---|
| Does a simpler model do as well? | No. Same features and protocol: random forest 73.9% (CI 73.1-74.7), logistic regression 20.7% | `results/baselines.json` |
| How much is seed luck? | Little. 5 seeds: 77.2-77.5% (sd 0.14 points) | `results/baselines.json` |
| Was it tuned? | No. A validation grid picks depth 8: +0.1 points on test, inside the interval | `results/baselines.json` |
| Do unreproducible features help? | No measurable gain. The 39-feature model reaches 77.9%, CIs overlap | `results/eval_v2.json` |
| Attack families never trained on? | 49.8% detected, against 77.5% when trained on. Generic 98.4% → 15.9%, Fuzzers 37.2% → 6.6% | `results/leave_one_out.json` |
| Real Zeek, another network? | **0 alerts on 4,441–4,617 attack flows** (nmap, nikto, HTTP flood, SSH brute force); Suricata ET Open (`EXTERNAL_NET=any`) catches **3/4** by behavior + 1 coincidental `ab` UA match (0 flood-behavior detections) | `results/zeek_lab.json`, `results/suricata_lab_comparison.json` |
| Shared open Wi-Fi traffic (`day2`–`day5`, plus retired `day6`–`day7`)? | 7 captures vouched clean of attacks (`weird.log` + Suricata ET Open: 0 severity-1). **Headline finding (`day2`–`day5`, uncorrupted open shared Wi-Fi, 500,457 flows):** `~1.0%` site-calibrated FPR (`0.99%`) is **base-rate masking** by `410,667` ambient neighbor mDNS flows — on **bidirectional `dpkts > 0` flows**, `quic,ssl` false-alarms at **`35.51%`** (`0.9560`) and **`10.14%`** (`0.9938`), and `ssl` at **`36.23%`** / **`11.17%`**. (`day6`–`day7`, `20,182` flows, are retired as corrupted: captured on WPA2-encrypted Wi-Fi, `dot11_to_ethernet()` dropped 100% of inbound `Protected=1` frames.) | `results/real_wifi_tls_quic_fpr.json`, `results/held_out_eval.json`, `results/PRE_REGISTRATION.md` |
| An independent labelled dataset? | CSE-CIC-IDS2018 through real Zeek: **1 alert on 2,234,214 attack flows**; **7.1%** false alarms on ordinary hosts (CI 7.0-7.3) | `results/cic_ids2018.json` |
| Offline real malware (`CTU-13`, 2011–2013)? | `xgb-live-v2.1` through real Zeek (`Neris` + `RBot` + `Virut`, untruncated): **genuine non-`dns`/`http` Botnet recall is `0.64%`** (`495 / 77,367`: **`0.48%`** `Neris`, **`0.69%`** `RBot`, **`1.18%`** `Virut`), and stripping `dns`/`http` drops `scen9_normal` FPR from `12.94%` (`51.43%` on `dns`/`http`) to **`2.36%`** (`9 / 382`); apparent `18.59%` `Neris` hits (`98.25%` `dns`/`http`) and benign alerts reflect the same `dns`/`http` flow-shape miscalibration. TreeSHAP shows botnet signatures (`state=REQ` `-0.85`, `ct_src_ltm=99–100` `-0.65`, `spkts=2` `-0.51`) actively push *toward* `Normal`. | `results/ctu13.json` |
| Does a little site data fix it? | On the server it came from, yes: two labelled days detect a never-seen DoS a day later (AUROC 1.00, 3.6% server false alarms), UNSW-NB15 unchanged (78.2%). On a server never labelled, no (AUROC 0.61-0.76) | `results/cic_site_adaptation.json` |
| Does masking rare categories fix that? | No. Retraining without the mask lowers false alarms as far (5.7% either way); not shipped | `results/support_floor.json`, `results/cic_false_alarms.json` |
| Why the false alarms? | A data gap: 99.2% of UNSW-NB15's training flows shaped like an ordinary HTTPS exchange are attacks. No UNSW-only retraining fixes it; dropping `ct_*` makes it 27% | `results/cic_false_alarms.json` |

## Limitations

- **It does not transfer to a new network.** Every number above describes
  UNSW-NB15. On a lab network it detected nothing, so treat it as a
  research artefact until it has been evaluated on, and likely retrained
  with, labelled traffic from the network it watches. That labelling has
  to be per sensor: labels from one server carried over to later days on
  it, but not to another server.
- **It treats ordinary HTTPS exchanges as hostile.** 99% of UNSW-NB15's
  training flows of that shape (about 1 KB up, 4 KB down) are attacks. On
  CSE-CIC-IDS2018's ordinary hosts, 64% of its false alerts are TLS
  flows. Retraining on UNSW-NB15 alone does not fix this, whether rare
  labels are masked or the `ct_*` counts dropped. Per-sensor thresholds do.
- **Half-open scans are invisible to it.** UNSW-NB15's few `RST` flows are
  mostly labelled Normal. The sensor's scan test exists for this.
- **Weak families:** Fuzzers and Analysis are mostly missed even on the
  test split.
- **Real-network false-positive rate (shared open Wi-Fi, `day2`–`day5`):**
  `day2`–`day5` (`500,457` flows on an open shared Wi-Fi segment,
  `1,926–4,010` source IPs, `57–83%` mDNS) reached `0.99%` aggregate FPR at
  the site threshold (`0.9938`), **but only via base-rate masking**: on clean
  bidirectional flows (`dpkts > 0`), `quic,ssl` still false-alarms at `35.51%`
  (`0.9560`) and `10.14%` (`0.9938`), and `ssl` at `36.23%` / `11.17%`. The
  detector is therefore **scoped out** for `ssl`/`quic` traffic in deployment
  (suppress alerting on those services) unless reopened later with `ssl.log`
  handshake signals on clean, authorized single-user captures.
- **Known limitation — `day6`–`day7` captures are not valid for evaluating detection performance:**
  Held-out captures `day6`–`day7` (`20,182` flows) ran on a WPA2-encrypted
  Wi-Fi segment where `pktmon` recorded inbound `fromds=1` frames with
  `Protected=1` pre-decryption and `dot11_to_ethernet()` dropped 100% of them
  (`100.0%` of `tcp/443` and `udp/443` flows have `resp_pkts == 0`), alongside
  a subnet switch. Every response-side feature (`dbytes`, `dpkts`, `dload`,
  `dmean`, `dinpkt`) collapsed to zero, so any score, alert, or PSI produced on
  `day6`–`day7` ran on half a feature vector and is retired from detection
  claims. `scripts/ingest_capture.py` now enforces `check_capture_quality()`
  before message building or SQS upload (exiting `1` to reject captures with
  `>25%` `Protected` data frames, `>50%` `fromds` `Protected`, or `>80%`
  one-way `:443` flows), and WPA2 PSK decryption of `day6`–`day7` is not pursued
  to avoid decrypting shared-passphrase multi-user traffic.
- **Adversarial robustness was not evaluated.** Flow features are easy to
  shape (padding, timing), and nothing here tests evasion.
- **Ageing:** the training data is from 2015, and protocols, encryption and
  attack tooling have moved since. Furthermore, CTU-13 (`results/ctu13.json`)
  is 2011–2013 traffic — a third distinct "bad data" era, not a true 2026
  malware sample — so the "Modern Real Bad Data (2026)" gap remains intentionally
  unfilled by design choice (avoiding live malware detonation containment risk),
  not by omission.

## Monitoring

- **Daily drift:** PSI of every feature against the site's own baseline;
  an alarm fires above 0.25.
  - It is a model-health signal, not an attack detector. A full port scan
    needs about 3.5% of a day's flows to move it, while a 9-byte change to
    every benign request can trip it on its own (`results/drift_dilution.json`).
  - Rebuild the baseline after deliberate workload changes.
- **Scan test false alarms (sensor-placement limitation):** on CSE-CIC-IDS2018's ordinary hosts, 0.75 per
  host per day (its other 376 detections there were real internet scanners,
  which the dataset labels benign). On the shared Wi-Fi captures (`home-01`),
  0 true positives and 11 benign false alarms occurred across 6 sessions (4
  during `day2`–`day5` calibration, 7 across retired `day6`–`day7`): **10 of 11**
  (**7 of 7** on `day6`–`day7`: 5 on port `443`, 1 on port `53`, 1 on port
  `7680`) have `resp_pkts == 0` and `dbytes == 0` (`S0`/`SH`, `5`–`38` client
  packets) — on `day6`–`day7`, all 7 resulted from `dot11_to_ethernet()`
  dropping encrypted WPA2 inbound replies (`Protected=1`). More broadly, a wired
  span port or router-level tap sees both directions of every flow, whereas a
  laptop NIC in 802.11 monitor mode cannot substitute reliably for a
  bidirectional tap (the 11th alert is a reset `RSTRH` TLS flow).
- **Per-sensor thresholds:** a sensor can get its own threshold, set at 1%
  on days of its traffic the operator vouches for (`scripts/sensor_thresholds.py`).
  It is never below this release's unless explicitly allowed, and each alert
  records which threshold decided it.
- **Alerting health:** alert rate against the rate the threshold was
  chosen for, and observed precision from analyst verdicts, both in the
  daily report.

## Ethical considerations and data handling

- **Personal data:** flow records carry IP addresses and ports, and can be
  linked to people. Monitor only networks you are authorised to monitor,
  with the users' knowledge.
- **Retention, all in the deployer's AWS account:**
  - prediction logs expire after 90 days (`prediction_retention_days`);
  - alerts after 30 days (`ALERT_TTL_DAYS`);
  - analyst labels are kept, because they are training data.
- **False positives cost people time and can cost trust.** At realistic
  attack rates most alerts are false (above), so an alert must never be
  treated as a finding against a host's user.
- **Test traffic:** the deploy smoke test's traffic (`e2e-` sensors) is
  stored but never notified or counted in metrics, so tests cannot page
  anyone or skew the numbers.
