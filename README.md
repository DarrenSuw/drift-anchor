# drift-anchor

Network intrusion detection on UNSW-NB15: an XGBoost model trained only on
features a Zeek sensor can actually reproduce, served on an AWS serverless
pipeline (SQS → Lambda → DynamoDB/S3, IAM-authorised API, daily drift
monitoring), deployed by Terraform through GitHub Actions OIDC, and sized to
stay inside the AWS always-free tier.

## Key Findings

- **The official UNSW-NB15 train/test split leaks data.** 8,541 test rows (10.4%) have exact feature matches in training; fixed via dedup, conflict-drop, and a fresh stratified split with zero post-split leakage.
- **Worms detection is a 2015 simulation fingerprint, not learned behavior.** Removing 5 TTL/service/state features drops Worms F1 by 20pp (0.86 → 0.66); 12 of 33 remaining features have `<=3` distinct values for this class alone.
- **`ct_*` aggregation features are load-bearing, not just an artifact source.** Removing them costs Shellcode 28pp F1 and raises FPR-on-Normal by 4.6pp — they genuinely suppress false alarms, independent of the Worms finding.
- **The live model fails in both directions on independent benchmarks.** On CSE-CIC-IDS2018, `xgb-live-v2.1` (`L6_live`) detects 1 of 2,234,214 attack flows while false-alarming on 7.1–7.5% of ordinary-host traffic (64.3% of alerts on TLS, 24.2% TLS FPR) — a SHAP-traced spurious correlation with UNSW-NB15's HTTPS byte/packet envelope; on CTU-13 real 2011 malware, genuine non-`dns`/`http` Botnet recall collapses to **`0.64%`** (`0.48%` `Neris`, `0.69%` `RBot`, `1.18%` `Virut`), while stripping `dns`/`http` drops clean `scen9_normal` FPR from `12.94%` (`51.43%` on `dns`/`http`) to **`2.36%`** (`9 / 382`) — showing both apparent hits (`18.59%` `Neris`) and benign false alarms stem from generic `dns`/`http` flow-shape miscalibration rather than botnet behavior.
- **Real Wi-Fi captures exposed both a parser defect and base-rate masking.** Uncorrupted captures (`day2`–`day5`) show 35–36% false alarms on TLS/QUIC diluted to 0.99% by ambient mDNS, while two WPA2 days (`day6`–`day7`) silently dropped encrypted inbound frames during 802.11→Ethernet conversion; an upstream quality guard now rejects asymmetric captures before publish.

---

**Headline (test split, untouched until the end; every choice made on validation):**

| | Value |
|---|---|
| Served model | `L6_live` — 21 Zeek-reproducible features (release `xgb-live-v2.1`) |
| Detection rate at the deployed threshold | **77.6%** (95% CI 76.7–78.4%) |
| Benign false-positive rate (target 1% on val) | **1.09%** → 10,941 alerts per 1M benign flows |
| Same model at 0.1% FPR target | 59.4% detection, 1,485 alerts per 1M benign flows |
| Full 39-feature L0 model at the same FPR | 77.9% (CI overlaps) — needs 18 features the sensor cannot produce |
| Simpler models, same features and FPR | random forest 73.9%, logistic regression 20.7% |
| Retraining variance (5 seeds) | 77.2%-77.5% detection |
| Attack-score calibration (ECE, test) | 0.053 raw → 0.004 isotonic |

Intended use, limits, precision at realistic attack rates and data
handling: [`MODEL_CARD.md`](MODEL_CARD.md).

The finding that shaped the deployment: once alerts are thresholded on
`1 - P(Normal)` at a fixed benign FPR, the unreproducible Argus features (TTL,
TCP window, jitter, RTT, loss, ISNs, HTTP/FTP joins) add nothing measurable.
The paper-style L0 number is not worth the train/serve skew. Full report:
[`results/EVALUATION.md`](results/EVALUATION.md).

**Most importantly, the learned boundary breaks in both directions on independent data.**
Scored through the exact same Zeek pipeline on CSE-CIC-IDS2018
([below](#a-second-dataset-cse-cic-ids2018-through-real-zeek)), **`xgb-live-v2.1`
(`L6_live` — the 21-feature Zeek-reproducible production scorer)** tracks neither
real attacks nor ordinary benign traffic:
- **Near-total attack miss (`1 / 2,234,214` at the `0.9560` deployed threshold):**
  not a threshold artifact — raw `attack_score` (`1 - P(Normal)`) stays at `p99 <= 0.274`
  on `DoS attacks-Hulk` (`1.80M` flows), `0.217` on `GoldenEye`, `0.019` on `Slowloris`,
  and `0.0004` on `SSH-Bruteforce`, predicting `Normal` on `>99%` of attack flows even
  at `0.5` or `0.7`. A real-Zeek lab benchmark on this machine
  ([below](#real-zeek-real-packets-lab-benchmark)) reproduces the same collapse:
  **0 alerts across 4,617 attack flows** (`nmap`, `nikto`, HTTP flood, SSH brute force).
- **Elevated false alarms on ordinary HTTPS (`7.14%`–`7.51%` FPR, `64.3%` on TLS):**
  root-caused via TreeSHAP ([below](#why-the-false-alarms-fixes-on-unsw-nb15-alone))
  to a UNSW-NB15 training-data gap (`99.2%` of UNSW-NB15 training flows matching an
  ordinary HTTPS byte/packet envelope — ~1 KB up, ~4 KB down, ~10 packets each way —
  are attacks). No UNSW-NB15-only retraining fixes it.

Taken together, the boundary learned from 2015 IXIA simulated traffic keys on
synthetic generation artifacts rather than transferable attack/benign signal.
Two labelled days from the target network fix detection on the server they come
from (AUROC 1.00 on a never-seen DoS), though not on an unlabelled server
([below](#does-a-little-site-data-fix-it-training-on-the-watched-network)).
So the deployment keeps the classifier strictly paired with site-baseline drift
monitoring (`benign ~0.20 PSI`, pure attack `8.0–18.4`, though diluted in a mixed
day — [measured](#drift-on-mixed-days)), a deterministic per-source TRW scan
detector (which catches the lab `nmap` sweep the ML model missed), and per-sensor
thresholds calibrated on vouched-for traffic ([runbook](#runbook)), which lower
CSE-CIC-IDS2018 ordinary-host false alarms from `6.7%` to `0.9%` on matched flows.

**Nor does it reliably catch attack families it never trained on.**
Holding each of the nine families out of training in turn
([below](#unseen-attack-families-leave-one-attack-out)), detection of the
held-out family falls from 77.5% to 49.8% of attack rows: Worms, Backdoor
and DoS survive because they resemble families the model has seen, while
Generic (98.4% → 15.9%) and Fuzzers (37.2% → 6.6%) do not.

---

## Dataset & Preprocessing

**Source:** UNSW-NB15, generated in 2015 by the IXIA PerfectStorm simulation
platform at the Australian Centre for Cyber Security. The official pre-split
files (`UNSW_NB15_training-set.csv`, `UNSW_NB15_testing-set.csv`) are used as
the starting point.

**Important caveats before reading any numbers:**
- All attack traffic was generated by a closed simulation tool in a lab
  environment. The model describes performance against IXIA 2015 simulation
  patterns, not 2026 real-world threats.
- The dataset is not a random sample of internet traffic. Class priors are
  artificial. Weighted macro F1 is the appropriate headline metric, not accuracy.

### Known issues with the official split

Three categories of data quality problems were identified and corrected before
training. All findings are recorded in `results/audit_v2.json`.

**Train/test leakage**

The official split is not clean. Matching train and test rows on all columns
except `id`, `label`, and `attack_cat` found:

| Metric | Count |
|---|---|
| Matched (train, test) row pairs | 133,392 |
| Distinct test rows with >=1 train match | 8,541 |
| Distinct train rows with >=1 test match | 10,279 |

8,541 test rows (10.4% of the official test set) have exact feature-level
matches in training data. Any model evaluated on the official split without
correction is partly being scored on memorisation.

**Exact duplicates**

After dropping the `id` column, 94,928 duplicate rows were removed from the
combined train+test pool (all columns including label identical).

**Label conflicts**

11,506 rows across 2,445 feature-identical groups had conflicting `attack_cat`
labels. These groups were dropped entirely rather than arbitrarily resolved.
Conflicts were concentrated in Fuzzers and Exploits, where the simulation
produced behaviourally indistinguishable traffic under different attack categories.

### Resolution

1. Concatenate train + test into one pool.
2. Drop the `id` column.
3. Drop exact duplicate rows (all feature + label columns identical).
4. Identify feature-identical groups with conflicting `attack_cat`; drop all rows in those groups.
5. Stratified re-split on `attack_cat`: 70% train / 15% val / 15% test.

Post-split leakage check: zero matched (train, test) pairs after re-split.

**Final split sizes:**

| Split | Rows |
|---|---|
| Train | 105,867 |
| Val | 22,686 |
| Test | 22,686 |

Source: `src/rebuild_split.py`. Outputs written to `data/processed/`. Original CSVs are never modified.

---

## Model Evaluation (v2)

`python -m src.train_select` trains every ablation level with the same
hyperparameters (XGBoost `multi:softprob`, lr 0.05, depth 6, early stopping
on val `mlogloss`, class weights capped at 10x), then:

1. **Selects on validation only** — the deployable level is the one with the
   best validation detection rate at 1% benign FPR, among levels the sensor
   can produce (`config.SERVABLE_LEVELS`). v1 (`train_baseline.py`) picked its
   "best" model by *test* macro F1; that is fixed.
2. **Alerts on a binary score** — `attack_score = 1 - P(Normal)`; the
   threshold is the one at which 1% of validation benign flows alert. The
   attack type is the argmax over attack classes. v1 alerted on argmax
   (FPR(Normal) 12.75% = 127,500 false alerts per 1M benign flows).
3. **Calibrates** the score with isotonic regression fitted on validation;
   alerts report the calibrated `P(attack)` as `confidence`.
4. **Reports test once**, with bootstrap CIs and alerts per 1M benign flows.

| Level | Servable | Features | Detection @ val-chosen 1% FPR | Test FPR | Macro F1 |
|---|:-:|--:|--:|--:|--:|
| L0_full | no | 39 | 77.9% | 1.12% | 0.7347 |
| **L6_live** | **yes** | 21 | **77.6%** | 1.09% | 0.7075 |
| L4_no_worms_giveaways | no | 34 | 77.5% | 1.19% | 0.6913 |
| L5_no_ttl_proxies | no | 33 | 77.1% | 1.11% | 0.6907 |
| L1_no_ct | no | 29 | 69.6% | 1.10% | 0.6855 |
| L2_no_ct_no_artifacts | no | 25 | 69.6% | 1.11% | 0.6645 |
| L3_conn_native | yes | 11 | 68.8% | 1.06% | 0.6503 |

`L6_live` = conn-native counts/bytes/rates, `sinpkt`/`dinpkt`, `proto`,
`service`, `state`, and the seven address/port/service `ct_*` windows. The
`ct_*` windows are worth ~8 points of detection (L3 → L6); everything else
L0 adds is within noise at the operating point.

Caveats: one 2015 lab capture; rare classes have tens of test rows; Worms is a
simulator fingerprint (below). Cross-network generalisation is unmeasured on
labelled data; the Zeek lab benchmark below measures it on real packets,
and the answer is that it does not transfer.

## Baselines, seed variance and tuning

`python -m src.baselines` asks three questions the headline leaves open,
each under the deployed protocol (threshold at 1% validation-benign FPR,
test scored once, every choice made on validation). Same 21 `L6_live`
features and the same capped class weights throughout. Results:
[`results/baselines.json`](results/baselines.json).

**Does XGBoost earn its complexity?**

| Model | Val detection | Test detection (95% CI) | Test FPR | Test AUROC | Test avg. precision |
|---|--:|--:|--:|--:|--:|
| Logistic regression (one-hot, signed-log numerics) | 21.4% | 20.7% (19.9-21.5) | 1.0% | 0.900 | 0.857 |
| Random forest (300 trees) | 73.8% | 73.9% (73.1-74.7) | 1.1% | 0.980 | 0.975 |
| **XGBoost, deployed configuration** | 77.2% | 77.5% (76.7-78.3) | 1.1% | 0.982 | 0.978 |

Yes. A linear model ranks attacks reasonably (AUROC
0.90) but collapses at the operating point: at 1% FPR the threshold sits
in the tail, where a linear boundary over these features has little to
offer. A random forest gets close in AUROC and average precision, but
detects 3.6 points fewer attacks at the deployed threshold, with
non-overlapping intervals. The baselines got one sensible configuration
each, not a search, so the gap is an upper bound on what tuning them would
leave.

**How much of 77.6% is the seed?** Almost none. Retrained with
5 seeds, the deployed configuration detects
77.2%-77.5% of test attacks (sd 0.14 points) at 1.06-1.12% FPR, against a
test-sampling interval of ±0.8 points. Test sampling, not training
randomness, dominates the uncertainty in the headline.

**Was the configuration tuned?** It was not, so here it is, on validation
detection only:

| Depth | lr 0.05 | lr 0.1 |
|---|--:|--:|
| 4 | 75.7% * | 76.5% |
| 6 | 77.2% (deployed) | 77.1% |
| 8 | 77.6% | 77.1% |

Validation picks lr 0.05, depth 8 (77.6% against 77.2% for the
deployed one; seeds alone move validation over
76.8%-77.2%). On test it detects 77.7% against 77.5%, inside the
interval. Not worth a new release: the served configuration is within
noise of the best one in the grid. * Hit the 3,000-round cap before early stopping; more rounds might add a little.

## Unseen attack families: leave-one-attack-out

The test split scores every family the model was trained on. A deployed
detector also meets families it never saw. `python -m src.leave_one_out`
measures that: for each of the nine attack families, it removes the family
from train and validation, retrains `L6_live` with the same features,
hyperparameters, capped class weights and seed, sets the alert threshold
on validation benign traffic at 1% FPR exactly as deployed, and scores the
untouched test split once. A reference fold with nothing held out
reproduces the served model (77.5% detection at 1.1% FPR).
Results: [`results/leave_one_out.json`](results/leave_one_out.json).

| Held-out family | Test rows | Detection when trained on | Detection when never seen (95% CI) | AUROC vs benign, never seen | Alerts on it typed as |
|---|--:|--:|--:|--:|---|
| Generic | 1,092 | 98.4% | **15.9%** (13.9-18.2) | 0.861 | Exploits |
| Shellcode | 217 | 83.4% | **44.2%** (37.8-50.9) | 0.972 | DoS |
| Fuzzers | 2,813 | 37.2% | **6.6%** (5.8-7.6) | 0.849 | Exploits |
| Reconnaissance | 1,263 | 99.4% | **73.1%** (70.6-75.5) | 0.985 | Shellcode |
| Exploits | 3,818 | 92.9% | **79.0%** (77.7-80.3) | 0.981 | DoS |
| Analysis | 67 | 11.9% | **0.0%** (0.0-5.4) | 0.789 | - |
| DoS | 544 | 89.2% | **84.7%** (81.5-87.5) | 0.987 | Exploits |
| Backdoor | 52 | 90.4% | **88.5%** (77.0-94.6) | 0.995 | Exploits |
| Worms | 24 | 100.0% | **100.0%** (86.2-100.0) | 0.999 | Exploits |

**What it shows:**

- **Not having seen a family costs a third of detection.** With each
  family held out of its own fold, 4,927 of 9,890 attack test rows are
  detected (49.8%), against 77.5% when every family is in training.
- **Families that resemble another family survive; families with their
  own signature do not.** Worms 100.0% → 100.0%, Backdoor 90.4% → 88.5%, DoS 89.2% → 84.7% and
  Exploits 92.9% → 79.0% stay detected, Reconnaissance 99.4% → 73.1% partly, and the alerts are typed as the
  neighbouring family (DoS and Exploits as each other, Reconnaissance
  mostly as Shellcode). Generic 98.4% → 15.9%, Fuzzers 37.2% → 6.6%,
  Shellcode 83.4% → 44.2% and Analysis 11.9% → 0.0% are largely missed.
- **It is resemblance, not memorisation.** No held-out test row has an
  exact feature-vector match anywhere in its fold's training data (the
  split rebuild above removed cross-split duplicates).
- **The ranking survives where the threshold does not.** Never-seen
  families still rank above benign traffic (AUROC 0.79-0.999): Generic
  reaches 0.86 yet only 15.9% clears the 1%-FPR threshold. An unseen
  family scores above most benign flows but not above the benign tail
  where the operating point sits.
- **The folds are otherwise intact.** Test benign FPR is
  1.1%-1.2% in every fold, and detection of the families a fold *did*
  see is within 0.3 points of the reference on the same rows. The
  exception is informative: without Fuzzers, detection of the rest rises
  from 93.6% to 96.6%. Fuzzers is the family that crowds the benign
  boundary.

**Limits.** "Never seen" is generous here. All nine families come from one
traffic generator on one 2015 testbed, sharing its hosts, network and
timing, so this is an upper bound on how well the model meets a genuinely
new attack. The real-Zeek lab below shows what happens on a new network:
nothing is detected. One seed; the intervals cover test sampling only, not
retraining variance, and they are wide for the rare families (Worms 24
rows, Backdoor 52, Analysis 67).

## Real Zeek, real packets: lab benchmark

The test split says how well the model separates UNSW-NB15's own traffic.
It cannot say whether that transfers to a sensor on another network.
`python scripts/zeek_lab.py` measures that directly: it attacks a server on
a private Docker network from fresh client containers, captures the
server's traffic with tcpdump, runs **real Zeek** (`zeek/zeek:9.0.1`) on
the pcaps, and feeds `conn.log` through the sensor's own parser, extractor
and scan test into the served release. Every phase is its own capture, so
labels are known by construction, and a phase only counts if its tool
reports that the attack completed (that line is kept as evidence). The
report (`results/zeek_lab.json`) records the image digests and tool versions
that produced it.

| Phase | Flows | Model alerts | Top model score (threshold 0.956) | Max PSI vs site baseline | Scan-test detections |
|---|--:|--:|--:|--:|--:|
| benign (2nd window) | 146 | 0 | 0.14 | 0.20 (0/21) | 0 |
| nmap SYN scan (ports 1-1024) | 1,032 | **0** | 0.15 | 14.88 (19/21) | 1 |
| nikto web vulnerability scan | 2,278 | **0** | 0.61 | 8.02 (18/21) | 0 |
| HTTP flood (ab, 2,000 req, c=50) | 1,280 | **0** | 0.40 | 9.00 (18/21) | 0 |
| SSH brute force (hydra, 120 guesses) | 27 | **0** | 0.26 | 18.38 (19/21) | 0 |

**What it shows, unvarnished:**

- **The classifier alerted on none of the four attack styles**
  (0 of 4,617 attack flows). Its 77.6% test-split detection
  does not carry over to real Zeek traffic from another network. The
  clearest case is the SYN scan, and the cause there is the training data,
  not extraction: UNSW-NB15's Reconnaissance flows are completed exchanges
  (median 10 packets, 564 bytes, state `FIN`), and of its ~257k rows only
  84 have state `RST`, 72 of them labelled Normal, so a half-open probe is
  a pattern the model has only ever seen as benign. The `ct_*` windows
  saturate at 100 exactly as a scan should drive them. More broadly, the
  model learned what attacks looked like on one 2015 testbed; on a
  low-latency LAN, the same attack tools produce flows it puts squarely
  with Normal.
- **Drift against the training reference cannot tell benign from hostile**
  on a new network: the benign window alone reaches PSI
  8.4 with 20 of 21 features over 0.25. Against a
  baseline of the site's own earlier benign traffic
  (`inference.drift.site_reference`, what the drift job now uses), benign
  reads 0.20 while every attack window reads
  8.0-18.4. These windows are pure attack traffic, an upper bound:
  mixed into a benign day, one full scan trips the alarm only on days
  under ~30k flows ([measured below](#drift-on-mixed-days)). The benign
  residual is mostly small-sample noise at ~146 flows (PSI's sampling
  bias scales with (bins-1)(1/n+1/m); across runs it read 0.17-1.09).
- **The SSH phase is a full brute force on purpose.** OpenSSH >= 9.8
  refuses a source after repeated failed logins (`PerSourcePenalties`); it
  cut hydra off a third of the way through on the first run. The lab turns
  it off so the capture is the attack the report names, and each phase
  only counts if its tool reports the attack completed.
- **The scan test catches what the model cannot** — see below — and only
  the scan: web scanning, flooding and password guessing complete their
  TCP handshakes, so a handshake-failure test rightly says nothing.

The deployment is built around that result rather than in spite of it:
the model is one of three layers, each covering a different failure. What
the lab does not show: false-positive rates (one benign host pair), or how
these layers behave on mixed production traffic.

**Closing the scan gap without pretending the data has it.** Retraining
cannot fix the scan miss: the dataset does not contain the pattern, and
training on lab-made scans then scoring the same lab would be circular. A
scan is a property of a *source* across flows, so the sensor runs a
**Threshold Random Walk** (Jung, Paxson, Berger & Balakrishnan, IEEE S&P
2004; `src/ingestion/scan_detector.py`): every first contact from a source
to a new (host, port) either completes the TCP handshake or fails, and
Wald's sequential test moves a likelihood ratio between "benign"
(P(success) = 0.8) and "scanner" (0.2) until it crosses beta/alpha = 99
(alpha 0.01, beta 0.99, the paper's defaults: from a fresh walk, four
failed first contacts in a row). In this run it flagged the nmap source
exactly once, after its first 4 contacts, all failed. (Zeek writes
conn.log rows as connections end, so in other runs the one successful
contact, to the open port, landed early and it took 6 contacts, 5 failed.) The detection rides on the triggering flow's message
(`detections`, an optional contract field) and becomes its own alert
(`detector: trw_scan`, the walk as evidence, no borrowed model
explanation); drift reports keep the model's precision apart from the
detector's. Limits, stated: alpha bounds the false-alarm chance of one
walk under the test's assumptions; the walk restarts after every "benign"
decision so a source that turns hostile later is still caught, which means
a benign source watched for days gets many walks and is *not* held to 1%
overall. A busy client with a 20% failure rate never triggers it in the
tests (`tests/test_scan_detector.py`). A slow scan that mixes in
successful contacts, or one spread across many sources, is outside what it
catches.

## Drift on mixed days

The lab's attack windows are pure attack traffic, so their PSI is an upper
bound. A real day mixes an attack into benign traffic. `python
scripts/drift_dilution.py` measures how much that dilutes the shift, from
the conn.logs the lab already captured (no new traffic). Each comparison
builds a site baseline exactly as `scripts/site_baseline.py` does, mixes the
nmap SYN scan (1,032 flows) into a benign day at a known share, and applies
the drift job's own rule: alarm when the day's largest per-feature PSI
exceeds 0.25. Binned proportions are linear in the mix, so the curve is
exact for a large day; simulated days of 1k-100k flows add sampling noise.
Results: [`results/drift_dilution.json`](results/drift_dilution.json).

**Same workload, later window** (one run's two benign windows, each as the
other's baseline), where the benign day alone stays under the alarm
(benign PSI 0.16-0.18):

| Scan share of the day | Alarm, 1k-flow days | 10k-flow days | 100k-flow days |
|---|--:|--:|--:|
| 0% | 0-2% | 0% | 0% |
| 1% | 0-1% | 0% | 0% |
| 3% | 27-32% | 0-1% | 0% |
| 10% | 100% | 100% | 100% |

The alarm comes on at **3.5% scan traffic** (first on
`dmean`), so one full 1,024-port scan trips it only on a day of
fewer than **~30k flows**. A pure scan window reads PSI
14.6-16.6; diluted to 1% of a day it barely moves the reading. The
attack-score PSI stays at 0.05 even for pure scan traffic, because the
model scores the scan as Normal (above).

**A benign change to the workload alone fires the alarm.** With one run's
benign traffic as the baseline for another's, all
12 comparisons alarm with no attack at all
(PSI 0.27-5.96). Part of that is the benign script's random request
mix, which reaches 0.64 even between two windows of one run. One cause is
isolated, though: two runs share the script, but per-run container names
made the server's HTTP Host header 9 bytes longer (`da-lab-server` became
`da-lab-server-479de642`). Between them `sbytes` reads 0.16 and
1.98, depending on which run's quantile edges are used, against
0.01-0.06 between windows of one run. Giving the requests the other run's header
length brings it back to 0.03. So a 9-byte change to every request
can cross the alarm on its own (on `sbytes`, and on `smean`, which derives
from it). In a uniform workload, byte counts take a few exact values;
quantile bins put each value's whole mass in one bin, so a few bytes move
it across an edge at once.

**What it means for the deployment:**

- Drift is a model-health signal, not an attack detector. It would not
  notice a port scan inside an ordinary day, which is why scans have their
  own detector on the sensor.
- Rebuild the site baseline after any deliberate workload change: new
  services, hostnames, clients, software updates.
- Calibrate the 0.25 alarm on the site's own benign day-to-day PSI before
  the alarm pages anyone (open problem 2).

**Limits.** These baselines are small: 141-147 flows, far under the 1,000
rows `scripts/site_baseline.py` requires. At that size the benign reading
is mostly sampling noise (0.16-0.64 for the same workload; two of four
same-workload days alarm with no attack). One host pair, one attack type
and a toy benign mix. Each flow keeps the features it was captured with;
interleaving the scan into benign traffic would also shift the `ct_*`
windows of benign flows next to it.

## Real network evaluation: ambient traffic on a shared open Wi-Fi segment

> **Pre-registered.** Predictions and decision rule written to
> [`results/PRE_REGISTRATION.md`](results/PRE_REGISTRATION.md) and committed
> before any held-out numbers were examined. (Note: the pre-registration
> initially referred to the testbed as "home Wi-Fi", whereas capture metadata
> and source-IP counts show `day2`–`day5` were ambient traffic on an open
> shared Wi-Fi segment and `day6`–`day7` were invalidated on a
> WPA2-encrypted Wi-Fi segment — see postmortem below. Network SSIDs and
> internal subnet addresses are redacted throughout.)

**Setup.** Seven 802.11 monitor-mode `pktmon` captures (`day1`–`day7`, 7.1M IP
packets after 802.11→Ethernet unwrapping via `scripts/ingest_capture.py`) were
processed by Zeek `9.0.1`. `day1.pcapng` (68,274 flows) ran on `2026-11-09` as
an `e2e-ingest-*` smoke run; `day2`–`day7` (520,639 unique `home-01` flows
across six UTC scoring days) went through the production SQS → Lambda scorer
(`xgb-live-v2.1`).

**Independent vouch (Step 3 — `weird.log` + Suricata ET Open, zero model dependency).**
All 7 captures pass without excluding any whole capture:
1. **Zeek `weird.log`:** Potentially concerning flags (`truncated_IP_len`,
   `DNS_label_len_gt_pkt`, `DNS_truncated_len_lt_hdr_len`, `bad_SYN_ack`,
   `unknown_ip_version_in_tunnel`) each occur at < 1-in-10,000 flows (`weird_log_vouch.json`).
   High-count entries (`possible_split_routing`, `data_before_established`,
   `inappropriate_FIN`, `QUIC_spurious_short_header...`, mDNS
   `DNS_Conn_count_too_large`) are 802.11 monitor-mode artefacts.
2. **Suricata 7.0.17 (ET Open, 53,627 rules):** Across all 7 unwrapped pcaps
   (`results/suricata_home_vouch.json`), Suricata raised **0 severity-1 alerts**.
   Alerts were `ET INFO` (Spotify P2P, Windows Update P2P, STUN, Microsoft
   Connection Test, Supabase), `SURICATA STREAM`/`checksum` events, and
   severity-2/3 informational/TLD heuristics (`developer.api.autodesk.com`,
   personal `.vercel.app` hosts, `html-load.cc`, and one UDP query to
   `api-web.pl2w.top`).

### Headline finding (`day2`–`day5`, clean open-network captures): base-rate masking hides 35–36% / 10–11% TLS & QUIC false alarms

**What `day2`–`day5` actually captured.** Connected to an **open shared
Wi-Fi segment (`Authentication: Open`, `Encryption: None`)**, `day2`–`day5`
(`500,457` unique flows; `488,652` after excluding `11,805` flows flagged by
`weird.log` or Suricata) captured **ambient traffic on a crowded shared
segment**, not a personal home network: `1,926–4,010` distinct source IPs per
session, `57–83%` mDNS multicast (`:5353`), `5–83` distinct ARP senders, and
the sensor laptop accounting for only `5–16%` of flows. Because Wi-Fi encryption
was off, `0%` of sampled 802.11 frames had `Protected=1` and TLS/QUIC flows
captured both directions (`94.7%–98.3%` of `quic` flows had `resp_pkts > 0`).

On these uncorrupted captures (`results/real_wifi_tls_quic_fpr.json`), the
aggregate per-day false-alarm rate at the site-calibrated threshold (`0.9938`,
built non-circularly keeping model-alerting flows in the baseline) appears to
meet its 1% target (**`0.82%–1.10%`**, `1,113–1,359` alerts/day across
`105k–147k` flows). **Breaking down by service reveals that aggregate number
is a base-rate-masking artefact** — `410,667` mDNS/DNS broadcast flows dilute
the `11,030` bidirectional TLS/QUIC flows that actually matter:

| Service (`day2`–`day5`, `dpkts > 0` bidirectional) | Bidirectional flows | FPR @ release (`0.9560`) | Alerts @ `0.9560` | FPR @ site (`0.9938`) | Alerts @ `0.9938` |
|---|---:|---:|---:|---:|---:|
| **`quic,ssl`** | 5,683 | **35.51%** | 2,018 | **10.14%** | 576 |
| **`ssl`** | 5,347 | **36.23%** | 1,937 | **11.17%** | 597 |
| `dns` (bidirectional subset) | 17,097 | **21.35%** | 3,651 | **2.13%** | 364 |
| `http` | 151 | 11.92% | 18 | 3.31% | 5 |
| `-` (unlabeled) | 7,203 | 4.83% | 348 | 0.69% | 50 |
| *All `day2`–`day5` flows (incl. 410k mDNS)* | *500,457* | *4.82%* | *24,112* | *0.99%* | *4,974* |

Even after per-sensor calibration on `488,652` vouched flows, **1 in 10
bidirectional TLS and QUIC connections still triggers a false alarm**
(`10.14%` on `quic,ssl`, `11.17%` on `ssl`; `35.5%–36.2%` at the release
threshold). Per-sensor thresholding only looked like it reached `~1%` because
82% of captured flows were ambient neighbor mDNS (`0.88%` FPR overall).

> **Note on `dt=2026-11-12` deduplication.** Two upload waves at `16:55–17:08`
> and `17:09–17:32` UTC wrote `237,268` raw S3 rows for `118,714` distinct
> `flow_id`s (multiplicity `{1: 170, 2: 118,534, 3: 10}`) because
> `ingest_capture.py` withholds the ledger entry until a run succeeds with zero
> batch failures. DynamoDB holds exactly `1,786` alerts for `1,786` distinct
> alerting `flow_id`s vs `3,570` raw `alert=True` S3 rows, confirming zero
> duplicate alerts.

### Known limitation: `day6`–`day7` captures are not valid for evaluating detection performance

**Every response-side feature in `L6_live` (`dbytes`, `dpkts`, `dload`, `dmean`,
`dinpkt`, plus Zeek `conn_state`-derived `state` and downstream `ct_*` counts)
was structurally corrupted or zeroed on `day6`–`day7`, so any model score,
alert, or PSI produced on those captures ran on half a feature vector.** Those
days (`2026-11-25`, `7,994` flows; `2026-11-26`, `12,188` flows;
`results/held_out_eval.json`, `results/alert_breakdown.json`) yielded `6.53%`
release FPR (`623` + `695` alerts), `0.77%` (`67` + `89` = `78.0/day`) at
`0.9938` (`85.0/day` at the Nov 19 `0.9934` threshold), `max_feature_psi` of
`6.263`/`5.508` (`sbytes` `1.043`), and `7` `trw_scan` false alarms (`> N=50`),
**but are retired and cannot support any claim about live detection performance:**

1. **Capture-pipeline defect (dominant cause):** Windows `WLAN-AutoConfig` logs
   show the laptop switched from the open shared Wi-Fi (`day2`–`day5`) to a
   **WPA2-encrypted Wi-Fi segment (`AES-CCMP`)** minutes before `day6`
   (`16:26` local) and `day7` (`12:53` local). On WPA2 Wi-Fi, `pktmon --comp nics`
   records outbound `tods=1` frames pre-encryption (`Protected=0`) and inbound
   `fromds=1` frames pre-decryption (`Protected=1`). `dot11_to_ethernet()` in
   `scripts/ingest_capture.py` dropped **100% of sampled inbound AP→client
   frames** (`140,406/140,406` on `day6`, `147,496/147,511` on `day7`; `1.22M`
   and `1.43M` total dropped frames), leaving **`100.0%` of `day6`–`day7`
   `tcp/443` (`2,733/2,733` and `4,248/4,248`) and `udp/443` (`1,567/1,567`
   and `1,844/1,844`) flows with `resp_pkts == 0`**. Every response-direction
   quantity collapsed to zero (`dbytes == 0`, `dpkts == 0`), producing half a
   feature vector and causing the `6.26` PSI spike, `84%` UDP alert mix, and
   all `7/7` held-out `trw_scan` false alarms. (`10/11` total `trw_scan` alerts
   across the campaign had `resp_pkts == 0`, confirming single-client 802.11
   monitor mode cannot substitute for a wired span port or router tap.)
2. **Subnet shift (secondary):** `day6`–`day7` also landed on a
   different `/19` subnet with `10–100×` fewer neighbor broadcasts (`2` ARP
   senders vs `5–83`, `1.5–2.7%` mDNS vs `57–83%`, `0` Spotify P2P). In
   `src/inference/drift.py`, `EPS = 1e-4` prevents unsmoothed `0/0` PSI
   blow-ups, and `sbytes` shows zero quantile-bin collapse (`10` clean deciles
   of `9.5%–10.7%` in `site.json`, yet `PSI = 1.043` on `2026-11-25`) —
   confirming the `5.51–6.26` PSI reflects both cause (1)'s `Protected=1`
   response collapse and cause (2)'s subnet/mDNS shift, not an `EPS` bug.
3. **Hard ingestion enforcement & non-recovery decision:** `scripts/ingest_capture.py`
   now enforces `check_capture_quality()` in `main()` before `build_messages()`
   or SQS publishing — rejecting captures outright (exit code `1`, no messages
   built or sent unless `--allow-asymmetric` is explicitly passed) when
   `protected_data_share > 25%`, `fromds_protected_share > 50%`, or `>80%` of
   `:443` flows have `resp_pkts == 0`. Offline WPA2-Personal PSK decryption of
   `day6`–`day7` is intentionally **not** pursued because a shared passphrase
   covers other users' traffic as well; future captures will only be taken on
   explicitly authorized single-user networks after verifying acceptable-use
   policy.

### Decision on TLS/QUIC traffic (explicit scoping choice)

Clean `day2`–`day5` evidence (`10.14%–11.17%` subgroup FPR on bidirectional
`ssl`/`quic,ssl` even after site thresholding) shows the current 21-feature
flow classifier cannot reliably separate benign TLS/QUIC from attacks:
- **Current disposition (default — scoped out):** Treat the `L6_live` flow
  model as unfit for purpose on `ssl` and `quic,ssl` service classes, and
  suppress model alerting on those classes in deployment rather than claiming
  per-sensor calibration solves them.
- **Bounded follow-on option (not started; requires clean authorized capture):**
  If reopened later on clean, authorized single-user captures, evaluate adding
  2–3 `ssl.log` handshake signals (SNI rarity against a site allowlist,
  certificate validity/self-signed flag, JA3/JA4 rarity) strictly for `ssl`/`quic`
  — rather than redesigning the full feature set or returning to uncorrupted
  suppression tweaks before new data exists.

Across the project, three independent checks reached the same conclusion from
different angles: Worms simulation fingerprinting in UNSW-NB15, `ct_*` / HTTPS
attack skew on CSE-CIC-IDS2018, and here base-rate-masked `35–36%` TLS/QUIC
false alarms alongside catching a silent WPA2 capture-pipeline defect. Each time,
digging past the flattering aggregate metric exposed why a 2015 synthetic testbed
does not transfer directly to modern encrypted networks.

**Suricata (ET Open) comparison on lab attack pcaps (Step 7).** Running
Suricata `7.0.17` (53,627 ET Open rules) across the 6 preserved `zeek_lab.py --keep`
pcaps (`data/lab/20261201T160556Z`, `results/suricata_lab_comparison.json`):

| Phase | Flows | ML model alerts | TRW scan detector | Suricata (default `EXTERNAL_NET=!$HOME_NET`) | Suricata (`EXTERNAL_NET=any`) |
|---|---:|---:|---:|---|---|
| `baseline` / `benign` | 146 each | 0 | 0 | 0 threat sigs (offload csum + `SimpleHTTP` info) | +1 `ET INFO POSSIBLE Web Crawl using Curl` |
| `scan` (`nmap -sS` + `-sV`) | 1,032 | **0** | **1** | **Caught (`-sV` UA):** `Possible Nmap User-Agent` (4) | **Caught (`-sV` UA):** `Nmap Scripting Engine` + `Nmap User-Agent` (8) |
| `web_scan` (`nikto`) | 2,094 | **0** | 0 | 0 threat sigs (missed: both hosts RFC1918) | **Caught (40+ sigs, 299 alerts):** XSS, `/etc/passwd`, PHP cmd, `GPL EXPLOIT` |
| `http_flood` (`ab -n 2000`) | 1,288 | **0** | 0 | 0 threat sigs (missed: both hosts RFC1918) | **Tool UA only (1):** `ET INFO ApacheBenchmark Tool User-Agent` |
| `ssh_bruteforce` (`hydra`) | 27 | **0** | 0 | 0 threat sigs (missed: both hosts RFC1918) | **Caught (7 alerts):** `ET SCAN Potential SSH Scan` + `LibSSH BruteForce Attack` |

With `EXTERNAL_NET=any` (required when attacker and victim share RFC1918
`172.18.0.0/16` — default `!$HOME_NET` catches only **1 of 4**), Suricata with
ET Open catches **3 of 4** attack phases by attack/scan behavior (`scan` `-sV`
User-Agent, `web_scan` 40+ exploit/XSS rules, `ssh_bruteforce` SSH brute-force
rules), **0 of 4** flood-behavior detections (flagging `http_flood` only via a
coincidental `ET INFO ApacheBenchmark Tool User-Agent Detected` string match,
not flood volume — a custom script or browser UA would pass unnoticed). The ML
model catches **0**. The sensor's TRW scan detector catches **1** (the `nmap` SYN
sweep itself, which ET Open's ruleset did not flag via SYN count — Suricata only
flagged the `-sV` HTTP probe's User-Agent). Suricata is the right tool for known
attack signatures; the ML model's role is detecting behavioral anomalies from the
distribution it was trained on, which neither these lab attacks nor modern home
QUIC traffic match.

Full evaluation artefacts: [`results/PRE_REGISTRATION.md`](results/PRE_REGISTRATION.md),
[`results/real_wifi_tls_quic_fpr.json`](results/real_wifi_tls_quic_fpr.json),
[`results/weird_log_vouch.json`](results/weird_log_vouch.json),
[`results/suricata_home_vouch.json`](results/suricata_home_vouch.json),
[`results/held_out_eval.json`](results/held_out_eval.json),
[`results/alert_breakdown.json`](results/alert_breakdown.json),
[`results/suricata_lab_comparison.json`](results/suricata_lab_comparison.json).

---

## A second dataset: CSE-CIC-IDS2018 through real Zeek

Everything above is UNSW-NB15 or a lab on one machine. `python
scripts/cic_ids2018.py fetch` then `evaluate` puts **`xgb-live-v2.1`
(`L6_live` — the 21-feature Zeek-reproducible production scorer)** in front of
an independent corpus: CSE-CIC-IDS2018 (Sharafaldin, Habibi Lashkari &
Ghorbani, 2018), built by other people with other tools on an AWS network
three years later. (`L6_live` omits the 18 Argus-only features Zeek `conn.log`
cannot emit, while matching the 39-feature `L0_full` model in-distribution on
UNSW-NB15 at 77.6% vs 77.9% detection at 1% val FPR.)
- **Same pipeline as the sensor:** its raw pcaps go through real Zeek
  (`zeek/zeek:9.0.1`), the sensor's own parser, feature extractor and scan
  test, and the release's bundle (`threshold = 0.9560` on `1 - P(Normal)`).
  Nothing is mapped by hand.
- **About 1.3 GB downloaded, not 230 GB:** the data is a public S3 bucket,
  and HTTP range requests fetch only the attack victims' captures and four
  ordinary hosts per day from the day archives (36-50 GB each).
- **Results:** [`results/cic_ids2018.json`](results/cic_ids2018.json).

**Ground truth.** The dataset's labelled flows carry no IP addresses, so
they cannot be joined to Zeek's flows. In the spirit of the re-analyses
of CIC data (Engelen et al. 2021; Liu et al. 2022), a flow is an attack if it runs
from an attack's documented attacker to that day's victim, and its label
is the published window it falls in.
- **Checked against the capture:** every documented attacker is the
  dominant source on its target port inside its window.
- **Two clock quirks were found and corrected:** the labelled CSVs run on
  UTC-4, and some write a 12-hour clock without AM/PM (the 14:01 SSH brute
  force reads 02:01).
- **Undocumented sources are left out:** three AWS addresses that dominate
  a web-attack window but are documented for no attack (604 flows) are
  excluded from both counts. Before this rule they produced every "web
  attack" alert.
- **Scope of label verification:** individual flow payloads inside the active
  attack windows (`Hulk` `FIN 100%`, `SSH-Bruteforce` `FIN 100%`, etc.) were not
  manually inspected, and CIC-IDS2018 has documented window/background-leakage
  caveats in the literature (beyond the 100%-RST `SlowHTTPTest`/`FTP-BruteForce`
  captures already flagged below); however, the uniformity of near-zero
  `attack_score` quantiles across all remaining active attack categories makes
  a localized labeling artifact an unlikely sole explanation.

| Attack (day) | Nearest UNSW family | Attack flows | Release alerts (`>= 0.9560`) | `attack_score` (`p90` / `p99` / `p100`) | Connection states |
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

**What it shows:**

The boundary fails in both directions simultaneously — `xgb-live-v2.1` (`L6_live`)
neither recognizes real 2018 attacks nor separates them from ordinary benign TLS
traffic, showing it is keyed on 2015 IXIA simulation artifacts rather than
transferable intrusion signal:

- **Near-total attack miss (`1 / 2,234,214`), even before threshold filtering:**
  only one SQL injection flow crosses the `0.9560` deployed threshold, with `0`
  alerts across `1,946,617` DoS and web-attack flows from families UNSW-NB15
  trains on. Crucially, this is not just predictions falling slightly short of
  `0.9560`: `p99` raw `attack_score` (`1 - P(Normal)`) sits at `0.2742` on `Hulk`
  (`1.80M` flows), `0.2171` on `GoldenEye`, `0.0185` on `Slowloris`, and `0.0004`
  on `SSH-Bruteforce`, meaning the model predicts `Normal` on `>99%` of those
  flows even at `0.50` or `0.70`.
- **Simultaneously, `7.14%`–`7.51%` false alarms on ordinary hosts' benign traffic:**
  `7.14%` (`5,567 / 77,938`) on confirmation days not looked at during diagnosis
  (`7.51%`, `5,275 / 70,209` on the Thu 15-02 diagnosis day) and `7.13%` (`678 / 9,509`)
  on the victims' other traffic, versus `1.09%` on UNSW-NB15 test. That is about
  1,355 false alerts per host-day of capture, and effectively zero precision.
  - **Most are TLS (`ssl`):** ordinary hosts' traffic is `40.5%` DNS and `19.6%` TLS,
    but `64.3%` of ordinary-host false alerts are `ssl` (`24.17%` FPR on `ssl`
    on Thu 15-02, `3,370 / 13,945`) and `22.5%` are DNS. Every one of UNSW-NB15's
    63 training TLS (`ssl`) flows is an attack, which looked like the cause —
    it is not: TreeSHAP shows the `service` label contributes little (`0.172`),
    while `ct_dst_src_ltm` (`0.644`) and byte/packet shape (`sbytes` `0.413`, `smean`
    `0.410`, `dbytes` `0.399`) drive the alerts ([below](#why-the-false-alarms-fixes-on-unsw-nb15-alone)).
- **Two "attacks" are failed connections, not attacks.** All
  105,550 SlowHTTPTest flows and all 193,360 FTP brute-force flows are
  refused connections (reset, no service; the dataset's own labels put
  them on port 21, FTP). The victim never saw an attack, so no detector
  should alert on them.
- **The scan test catches what the labels miss.**
  - 376 of its 382 detections on ordinary
    hosts are external sources probing many ports: real internet scanning
    in the captures, which the dataset labels benign.
  - 6 came from the hosts themselves (about 0.75 per host per
    day). Those are its false alarms; the two examined were outbound TLS
    to an unreachable server, 6 of 8 first contacts failing.

**A candidate fix, measured and not shipped.** `python -m src.support_floor`
treats any categorical value with fewer than 100 training rows as unknown,
the way unseen values already are. That masks `ssl`, `dhcp`, rare protocols
and states. The rule was fixed before its effect on held-out data was seen.
- **No cost in-distribution:** on UNSW-NB15 test it detects
  77.7% against 77.5% at 1.14% against 1.11% FPR.
- **The gain here is not the mask's.** False alarms on the confirmation
  hosts fall from 7.1% to 6.0%. But retraining the deployed recipe with no
  mask at all lowers them just as far: 5.7% either way, on the same flows
  ([below](#why-the-false-alarms-fixes-on-unsw-nb15-alone)). The difference from the release is retraining
  variation.
- **Not shipped:** a model that alerts on 6% of a network's traffic and
  detects none of its attacks is not fixed by a better 6%.

---

## CTU-13 (real malware, 2011–2013)

CSE-CIC-IDS2018 (2018) tests synthetic/tool attacks against modern AWS hosts;
`python scripts/ctu13.py fetch` then `evaluate` puts **`xgb-live-v2.1`
(`L6_live` — the 21-feature Zeek-reproducible production scorer)** in front of a
third era: real botnet malware captured in an academic containment sandbox at
CTU Prague ([Stratosphere CTU-13](https://www.stratosphereips.org/datasets-ctu13),
2011 captures, 2011–2013 release era) through the exact same `zeek/zeek:9.0.1` +
`FlowFeatureExtractor` pipeline (`threshold = 0.9560`). Results:
[`results/ctu13.json`](results/ctu13.json).

**Decision not to detonate live malware:** Live malware detonation against any
test or capture network (including home or external Wi-Fi) is intentionally
avoided due to containment risk and minimal marginal evidentiary value when
three prior failure mechanisms (UNSW-NB15 leakage/Worms, CSE-CIC-IDS2018
transfer collapse, and real-Wi-Fi TLS/QUIC FPR) are already established.
CTU-13 supplies pre-captured sandbox botnet pcaps cleanly offline — **while
remaining a 2011–2013 capture era, not a 2026 malware sample**.

**Label mapping & payload-truncation guard:**
- **Ground truth:** CTU-13 `.binetflow` labels map `From-Botnet` → attack
  (`Botnet`), `From-Normal` / `flow=Normal` → benign (`Normal`), joined to Zeek
  `conn.log` on bidirectional 5-tuple (`(proto, src_ip, dst_ip)` for `icmp`)
  within `[StartTime - 5s, StartTime + Dur + 5s]` (CEST UTC+2). **`Background`**,
  `To-Botnet`, `To-Normal`, and unmatched flows are excluded from scoring and
  logged per scenario (`2.75M` Background rows in Scen 1, `4.57M` in Scen 3,
  `124k` in Scen 5, `96k` in Scen 11).
- **Untruncated vs payload-truncated pcaps (data-integrity catch):** CTU-13
  publishes full-packet botnet-only pcaps (`botnet-capture-*.pcap`) alongside
  complete router captures (`*.truncated.pcap.bz2`) whose packets are truncated
  to 54B TCP / 42B UDP / 66B ICMP. Running Zeek on those truncated pcaps turns
  **`34.0%`** (`69,273 / 203,903` in Scenario 5) and **`63.4%`**
  (`170,411 / 268,676` in Scenario 11) of flows into **`0`-packet `OTH` stubs**
  (for RBot Scenario 11's ICMP flood, `126,022 / 126,038` Botnet flows collapse
  to `0`-packet stubs!) and forces `service = '-'` on `100%` of flows. Primary
  evaluation therefore uses **only untruncated full-packet captures (`0` zero-packet
  stubs, full Zeek DPI)**: Scenario 1 (`Neris`), Scenario 3 (`RBot`), Scenario 5
  (`Virut`), and Scenario 9's pre-infection `normal-capture-20110817.pcap`
  (excluding the `72` documented external RDP scan flows from `82.162.140.147`).
  Truncated router captures are reported separately below as diagnostics.

| Scenario / Capture | Malware / Class | Flows | Alerts (`>= 0.9560`) | Rate (95% CI) | `attack_score` (`p50 / p90 / p99 / p100`) | Notes / Excluded |
|---|---|--:|--:|--:|---|---|
| **Scen 1 (`Neris`, full)** | Botnet | 31,277 | **5,814** | **18.59%** (18.16–19.02%) | `0.111 / 0.984 / 0.999 / 1.000` | `98.25%` of hits (`5,712`) are `dns`/`http`; non-`dns`/`http` = **`0.48%`** (`102 / 21,183`) |
| **Scen 3 (`RBot`, full)** | Botnet | 54,838 | **378** | **0.69%** (0.62–0.76%) | `0.112 / 0.272 / 0.686 / 0.998` | `54,450` missed `service='-'`; non-`dns`/`http` = `0.69%` (`377 / 54,827`) |
| **Scen 5 (`Virut`, full)** | Botnet | 1,525 | **58** | **3.80%** (2.95–4.89%) | `0.005 / 0.675 / 0.996 / 1.000` | `42 / 58` hits (`72.4%`) on `dns`/`http`; non-`dns`/`http` = `1.18%` (`16 / 1,357`) |
| **Combined Primary (Scen 1+3+5)** | **Botnet** | **87,640** | **6,250** | **7.13%** (6.96–7.30%) | `0.105 / 0.831 / 0.997 / 1.000` | **`56.02%`** on `dns`/`http` (`5,755 / 10,273`); **`0.64%`** (`495 / 77,367`) on everything else |
| **Scen 9 (`Normal`, full pre-infection)** | **Benign** | **487** | **63** | **12.94%** (10.24–16.21%) | `0.505 / 0.973 / 0.997 / 0.998` | **`51.43%`** FPR on `dns`/`http` (`54 / 105`, `53 / 95` on `dns`); `2.36%` (`9 / 382`) elsewhere |
| *Diag: Scen 5 (`Virut`, trunc router)* | Botnet / Normal | 1,318 / 3,305 * | 323 / 654 | *24.51% / 19.79%* | `p50 0.101 / 0.153` (raw) | \* Excl. `771` bot + `6,043` norm `0`-pkt stubs (`7.00%` norm raw); `service='-'` |
| *Diag: Scen 11 (`RBot`, trunc router)* | Botnet / Normal | 16 / 395 * | 3 / 98 | *18.75% / 24.81%* | `p99 0.020` (bot raw) | \* Excl. `75,558` ICMP bot + `673` norm `0`-pkt stubs (`0.004%` bot raw across `75,574`, `9.18%` norm raw) |

**Scenario 1 (`Neris`), aggregate Botnet, & Scenario 9 (`Normal`) partition: `dns`/`http` vs everything else**

| Slice | Partition | Flows | Alerts (`>= 0.9560`) | Rate (95% CI) | Share of Slice Alerts |
|---|---|--:|--:|--:|--:|
| Scen 1 (`Neris`) | `dns` only | 8,858 | 5,106 | **57.64%** (56.61–58.67%) | 87.82% |
| Scen 1 (`Neris`) | `http` only | 1,236 | 606 | **49.03%** (46.25–51.81%) | 10.42% |
| Scen 1 (`Neris`) | `dns` or `http` | 10,094 | 5,712 | **56.59%** (55.62–57.55%) | **98.25%** |
| **Scen 1 (`Neris`)** | **Non-`dns`/`http` (everything else)** | **21,183** | **102** | **0.48%** (0.40–0.58%) | 1.75% |
| Combined Primary (1+3+5) | `dns` or `http` | 10,273 | 5,755 | **56.02%** (55.06–56.98%) | **92.08%** |
| **Combined Primary (1+3+5)** | **Non-`dns`/`http` (everything else)** | **77,367** | **495** | **0.64%** (0.59–0.70%) | 7.92% |
| Scen 9 (`Normal`, benign) | `dns` or `http` | 105 | 54 | **51.43%** (41.99–60.77%) | **85.71%** |
| **Scen 9 (`Normal`, benign)** | **Non-`dns`/`http` (everything else)** | **382** | **9** | **2.36%** (1.24–4.42%) | 14.29% |

**Excluded flows per primary scenario** (matching Zeek `conn.log` directly against full `.binetflow` buckets):

| Scenario | Zeek Total Flows | Scored (`Botnet` / `Normal`) | `Background` | `To-Botnet` / `To-Normal` | `Time_mismatch` | `Unmatched` (no join) | Ext. RDP Attack |
|---|--:|--:|--:|--:|--:|--:|--:|
| Scen 1 (`Neris`) | 31,735 | 31,277 (98.56%) | 363 (1.14%) | 0 | 0 | 95 (0.30%) | — |
| Scen 3 (`RBot`) | 62,936 | 54,838 (87.13%) | 4,382 (6.96%) | 0 | 14 (0.02%) | 3,702 (5.88%) | — |
| Scen 5 (`Virut`, full) | 1,549 | 1,525 (98.45%) | 10 (0.65%) | 0 | 0 | 14 (0.90%) | — |
| Scen 9 (`Normal`, full) | 559 | 487 (87.12%) | — | — | — | — | 72 (`82.162.140.147`) |

**What it shows:**

**Across all three malware families, genuine detection of malware behavior is near zero (`0.64%` on non-`dns`/`http` flows: `0.48%` on `Neris`, `0.69%` on `RBot`, `1.18%` on `Virut`), while Scenario 1's `18.59%` headline recall is an artifact of the exact same spurious `dns`/`http` correlation that drives `12.94%` false alarms on clean Scenario 9 VMs:**
- **The apparent `Neris` recall (`18.59%`) vanishes outside `dns`/`http`:** `98.25%` of `Neris`'s alerts (`5,712 / 5,814`) come from plain UDP/53 `dns` (`57.64%`) and `http` (`49.03%`) flows — the exact same rate at which `xgb-live-v2.1` false-alarms on clean `scen9_normal` (`51.43%` on `dns`/`http`, `55.79%` on `dns` alone = `53 / 63` benign alerts). On the `21,183` non-`dns`/`http` `Neris` flows, detection drops to **`0.48%`** (`102 / 21,183`), lower than `RBot` (`0.69%`).
- **Exclusions do not skew the denominator:** `Scen 1` (`98.56%`) and `Scen 5` (`98.45%`) match `.binetflow` almost completely (`0` `To-Botnet`/`To-Normal` exclusions); `Scen 3` excludes `6.96%` `Background` + `5.88%` `Unmatched` flows cleanly without filtering out an attack subtype.
- **Both sides tighten to one unified explanation once `dns`/`http` is stripped:** outside `dns`/`http`, recall settles to a near-zero floor (`0.48%–1.18%` across all three botnet families: `0.64%` combined) **and** Scenario 9 `Normal` FPR drops from `51.43%` (`54 / 105` on `dns`/`http`) down to **`2.36%`** (`9 / 382`, near the `1%` UNSW-NB15 calibration target). The model's apparent behavior on CTU-13 — both its "detections" and its false alarms — is explained almost entirely by one generic miscalibration on `dns`/`http` flow shape rather than any botnet-specific signal.
- **On `Normal` traffic, raw untruncated FPR mirrors CSE-CIC-IDS2018:** `12.94%` (`63 / 487`) on untruncated `scen9_normal`, and `19.79%` (`654 / 3,305`) / `24.81%` (`98 / 395`) on non-zero-packet `Normal` flows in truncated router captures (Scenarios 5 & 11, where `service='-'` across `100%` of flows).

### Inverted behavioral signal: botnet churn and half-open states push toward `Normal`

Like the UNSW-NB15 Worms fingerprint (where simulation artifacts fabricated `0.86` F1), TreeSHAP across **`2,000` sampled missed Botnet flows** (`81,390` primary misses, `mean attack_score = 0.1621`) reveals the mirror-image pathology — **actual botnet-like behavioral signatures actively push `xgb-live-v2.1` *toward* `Normal`**:

- **`state` (`mean |SHAP| = 0.8520`, signed `-0.8498`):** `1,687` of `2,000` sampled missed flows are `REQ` (unanswered outbound connection attempts) and `167` are `RST`; both strongly suppress `attack_score` (replicating the `0`-alert blind spot on lab `nmap` scans and UNSW-NB15's Normal-heavy `RST` slice).
- **`ct_src_ltm` (`mean |SHAP| = 0.6499`, signed `-0.6499`):** median raw value is **`99.0`** (`p90 = 100.0` — an infected host accounting for 99–100 of the last 100 flows). Rather than flagging host-level burst/scan fan-out as suspicious, `xgb-live-v2.1` treats `ct_src_ltm = 99–100` as reassuring (`Normal`).
- **`spkts` (`0.5122`, signed `-0.5073`, `p50 = 2.0`), `proto` (`0.4682`, signed `-0.4440`), and `dinpkt` (`0.3747`, signed `-0.3691`):** short probe flows with zero reply timing push further toward `Normal`, overwhelming the positive contribution of `ct_dst_src_ltm` (`0.9824`, signed `+0.8798`, `p50 = 2.0`).

### Capability & dataset coverage

| Evaluation Regime | Era | Status | Measured Result (`xgb-live-v2.1`) |
|---|---|---|---|
| **In-distribution benchmark** (`UNSW-NB15` deduped test) | 2015 | Covered | `77.6%` detection @ `1.09%` FPR (`0.708` macro F1) |
| **Independent real-network corpus** (`CSE-CIC-IDS2018`) | 2018 | Covered | `1 / 2,234,214` attack alerts; `7.14%`–`7.51%` ordinary-host FPR (`24.2%` TLS) |
| **Offline real malware + benign** (`CTU-13` Scen 1, 3, 5, 9) | 2011–2013 | Covered | **`0.64%`** genuine non-`dns`/`http` Botnet recall (`0.48%` `Neris`, `0.69%` `RBot`, `1.18%` `Virut`); `7.13%` aggregate confounded by `dns`/`http`; **`12.94%`** untruncated `Normal` FPR |
| **Live local attack lab** (`nmap`, `nikto`, `ab`, `hydra`) | 2026 | Covered | `0 / 4,441–4,617` ML alerts (TRW caught `nmap` scan; Suricata `3/4` behavior) |
| **Live ambient benign** (`home-01` shared Wi-Fi) | 2026 | Covered (`ssl`/`quic` scoped out) | `0.99%` aggregate masked `35–36%` TLS/QUIC FPR (`10–11%` @ site threshold); `day6`–`day7` retired |
| **Modern Real Bad Data** | **2026** | **Yes (offline, public corpus — CTU-13, 2011–2013 era), not live-detonated** | See [above](#ctu-13-real-malware-20112013) for the decision not to run live malware against any network (including the home/shared Wi-Fi captures) due to containment risk and low marginal evidentiary value given three existing generalization-failure results. Modern 2026 real-world malware remains intentionally unfilled by design choice. |

## Why the false alarms? Fixes on UNSW-NB15 alone

`python scripts/cic_false_alarms.py` asks why the release false-alarms on
CSE-CIC-IDS2018's ordinary hosts, and whether any change to its UNSW-NB15
training fixes that. Results: [`results/cic_false_alarms.json`](results/cic_false_alarms.json).
- **Diagnosed on one day only:** the four hosts on Thu 15-02, where the TLS
  finding came from (70,209 flows).
- **Confirmed on the others:** the same hosts on the other four days
  (326,071 flows), never used to choose.
- **Fixed in advance:** the fixes, the rule that picks one and the bar for
  shipping it are in the script, written before any fix was scored on
  this data.

**It is the flows' shape, not their label.**
- **What pushes TLS flows to alert:** on the release's TLS false alerts,
  the service label contributes 0.17 of the push toward "attack" (mean
  TreeSHAP), against 0.64 for `ct_dst_src_ltm` (recent connections
  between the same two hosts) and about 0.4 for each byte count.
- **What UNSW-NB15 says about that shape:** take the 10th-90th percentile
  of those alerts' bytes and packets each way: 724-1,717 bytes and 8-11
  packets up, 1,873-6,018 bytes and 7-12 packets down (medians: 965 bytes
  up, 3.9 KB down). The 1,571 UNSW-NB15 training flows inside that box are
  99.2% attacks, 85% of them Exploits; the training split as a whole is
  44% attacks.
- **So:** an ordinary HTTPS exchange barely exists in UNSW-NB15's benign
  traffic. No mask can teach the model what that looks like.

**Three fixes, none of which works.** All are trained on UNSW-NB15 with
the deployed protocol, each with its own threshold at 1% validation-benign
false alarms:

| Model | UNSW test detection | Host false alarms, development | Host false alarms, confirmation | Confirmation TLS flows |
|---|---|---|---|---|
| Release (served) | 77.5% | 7.5% | 6.8% | 18.6% |
| Deployed recipe, retrained (control) | 77.5% | 6.4% | 5.7% | 18.4% |
| Rare values masked (support floor) | 77.7% | 6.5% | 5.7% | 13.9% |
| No `ct_*` counts | 68.8% | 26.4% | 27.2% | 52.3% |
| No `ct_*`, rare values masked | 69.0% | 28.8% | 29.1% | 50.0% |

- **Masking moves the false alarms; it does not remove them.** It cuts
  false alarms on TLS flows by a quarter (18.4% to 13.9%), but non-TLS
  ones rise from 1.8% to 3.2%, so the total is unchanged.
- **The `ct_*` counts hold false alarms down here; they do not cause
  them.** Without them, 27% of the hosts' flows alert. That model also
  catches 15% of Hulk, but it loses 9 points of detection on UNSW-NB15.
  That is outside the selection bar.
- **The rule picks the control, which does not ship.** Its false alarms
  are 0.83 times the release's, short of the 0.5 needed.
- **A better threshold does not rescue any of them.**
  - **Ranking:** with the `ct_*` counts, every model ranks this network's
    attacks *below* its ordinary hosts' traffic (AUROC 0.27-0.35).
    Without them it is barely better than chance (0.53-0.58).
  - **At a site threshold:** set each model's threshold at 1% of the
    development day's host traffic, as a per-sensor threshold would be.
    Every model then keeps false alarms on the confirmation hosts under
    1% (0.86-0.98%), and every one detects 0 of 1,935,304 attack flows. (The refused-connection
    "attacks" are left out here.)

**What does fix it is benign traffic from the network itself.**
Per-sensor thresholds (6.7% to 0.9%, [runbook](#runbook)) and site
training ([next](#does-a-little-site-data-fix-it-training-on-the-watched-network))
both supply what UNSW-NB15 lacks.

## Does a little site data fix it? Training on the watched network

The deployment's answer to "it does not transfer" is to label the watched
network's own traffic: analyst verdicts become labels (`POST /feedback`,
`labels/`). `python scripts/cic_site_adaptation.py` puts that to the test on
CSE-CIC-IDS2018, through the same Zeek pipeline and ground truth as above.
Results: [`results/cic_site_adaptation.json`](results/cic_site_adaptation.json).

**The setup: two labelled days, then the future.**
- **Train** on UNSW-NB15 plus the site's first two captured days (Wed
  14-02, Thu 15-02): the four ordinary hosts, server 172.31.69.25's own
  traffic, and three attacks (SSH brute force, GoldenEye, Slowloris).
- **Test** on three later days with **attacks never seen in training**:
  - DoS Hulk (1,803,685 flows) on the same server;
  - web brute force, XSS and SQL injection on **another server,
    172.31.69.28**, which never appears in training;
  - the same ordinary hosts, on days they were not trained on.
- **Thresholds:** each sensor (ordinary hosts, server) gets its own,
  at 1% on its own validation traffic, which is the last quarter of each
  training day.
- **Left out:** the refused-connection "attacks" (SlowHTTPTest, FTP brute
  force), excluded from training and testing alike.

| Model | AUROC at the trained server, later day | AUROC at the new server (22/23 Feb) | Hulk detected | Web attacks detected | False alarms, ordinary hosts | False alarms, trained server | False alarms, new server (22/23 Feb) | UNSW-NB15 test detection |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| Release (UNSW-NB15, 10-class) | 0.64 | 0.39/0.46 | 0.0% | 0.0% | 0.9% | 0.9% | 0.1%/0.2% | 77.6% |
| Binary, UNSW-NB15 only | 0.05 | 0.43/0.57 | 0.0% | 0.0% | 1.1% | 1.7% | 11.0%/0.4% | 78.1% |
| **Site-adapted** (UNSW-NB15 + 2 site days) | 1.00 | 0.61/0.76 | 100.0% | 73.7% | 2.3% | 3.6% | 44.5%/32.4% | 78.2% |
| Site-adapted, no `ct_*` features | 0.97 | 0.76/0.97 | 52.3% | 91.1% | 0.7% | 2.5% | 23.1%/2.2% | 71.1% |

AUROC is threshold-free, measured at the attacked server only (attacks
against that server's own benign traffic), so where a flow was captured
cannot help. Detection and false alarms are at per-sensor thresholds set
on the site's validation traffic, for every model, release included;
UNSW-NB15 detection is at each model's own UNSW validation threshold.

**What it shows:**

- **You cannot threshold your way out.** The table's thresholds are already
  set on the site's own traffic: that brings the UNSW-only model's false
  alarms to 1.1% on the hosts and 1.7% on the trained server, and it still
  detects nothing. Its AUROC at the server is
  0.05 for Hulk, worse than chance: it ranks the flood as *more* benign
  than the server's normal traffic.
- **Two days of site labels transfer in time on the same server.** The
  site-adapted model detects 100.0% of Hulk, an attack it never saw, a day
  later (AUROC 1.00), at 3.6% false alarms on that server and
  2.3% on the ordinary hosts. It still detects 78.2% on
  UNSW-NB15's test split at that split's own threshold, against the
  release's 77.6%, so nothing was given up.
- **They do not transfer to another server.** On 172.31.69.28, the
  site-adapted model's AUROC is 0.61/0.76, and its threshold false-alarms on
  a third or more of that server's traffic.
- **The `ct_*` features learn the capture point.** Every site training
  attack was captured at the server (98,441 flows, none at the
  ordinary hosts), against 2,374 benign server flows. The connection
  windows (`ct_*`) count recent traffic *at the sensor*, so they encode
  "this is the attacked server" as much as "this is an attack". Without
  them, the same training gives AUROC 0.97 on the trained server
  but 0.76/0.97 on the new one, against 0.61/0.76 with them, and its
  false alarms there fall to 23.1%/2.2%. Per-flow features carry over to an
  unseen server; context features do not. The price: without them it
  catches only 52.3% of Hulk on the trained server, against
  100.0%, because a flood is exactly what the connection counts see.

**What it means for the deployment:**
- **Labels must come from each sensor's own traffic.** The feedback loop
  is the right mechanism, but it has to be applied per sensor; a server
  added later needs its own labels.
- **Thresholds are per sensor too.** An ordinary host's benign traffic and
  a busy server's sit in different places on the score.
- **Keep both feature sets in view.** A model meant for sensors it was
  not trained at should drop or down-weight the `ct_*` context features;
  one for a sensor with its own labels can keep them.

**Limits.** One synthetic network, four ordinary hosts and two servers;
the attacks come from the dataset's own tooling, and "same server, later
day" is one day later. The validation traffic that sets the thresholds is
small for the server (792 flows), so its 1% is coarse. Hulk dominates
the trained-server numbers by volume. This is evidence about how to adapt
the model, not a replacement release: shipping one would need labels from
the network it watches, which only the deployment can produce.

## v1 Ablation Findings (argmax decision, kept for history)

Numbers below are from `src/train_baseline.py` (argmax decision; its
model choice used the test split, which v2 corrects). The ct_* and Worms
findings still hold.

### Ablation ladder (v1)

| Level | Features | Macro F1 | FPR(Normal) | Worms F1* | Converged |
|---|---|---|---|---|---|
| L0_full | 39 | 0.7347 | 12.75% | 0.8575 | Yes (iter 2060) |
| L1_no_ct | 29 | 0.6855 | 17.40% | 0.8829 | Yes (iter 1969) |
| L2_no_ct_no_artifacts | 25 | 0.6645 | 17.32% | 0.7669 | Yes (iter 2274) |
| L3_conn_native | 11 | 0.6503 | 20.80% | 0.7361 | Yes (iter 1868) |
| L4_no_worms_giveaways | 34 | 0.6913 | 13.09% | 0.6642 | Yes (iter 2060) |
| L5_no_ttl_proxies | 33 | 0.6907 | 13.06% | 0.6629 | Yes (iter 2060) |

*Worms F1 listed for traceability only — not a production capability claim. See finding 2.

### Key finding 1 — ct_* features are load-bearing, not just Worms giveaways

Removing the 10 Argus sliding-window ct_* features (L0 -> L1) costs 4.9pp
macro F1 and raises FPR(Normal) by 4.6pp. Per-class breakdown:

| Class | L0 F1 | L1 F1 | Delta |
|---|---|---|---|
| Shellcode | 0.7099 | 0.4321 | -0.2778 |
| Fuzzers | 0.7103 | 0.6393 | -0.0711 |
| Backdoor | 0.7273 | 0.6889 | -0.0384 |
| DoS | 0.5398 | 0.5092 | -0.0306 |
| Normal | 0.9138 | 0.8883 | -0.0255 |
| Exploits | 0.8702 | 0.8490 | -0.0212 |
| Worms | 0.6923 | 0.7037 | +0.0114 |

Shellcode loses 28pp. The ct_* windowed aggregations carry nearly all of its
discriminating signal. Without them, Shellcode is nearly undetectable in an
11-feature conn.log-only pipeline (L3). This is the primary cost of not
reimplementing Argus windowing in the Zeek pipeline.

The FPR(Normal) rise at L1 (+4.6pp) confirms that ct_* features are suppressing
false alarms on benign traffic, not just improving rare-class recall.

### Key finding 2 — Worms detectability is a simulation artifact

Worms F1 at L0 (0.8575) is an artifact of the IXIA simulator generating all
Worms traffic from a single tool with fixed parameters. Evidence:

- `sttl` is **constant** across all 24 Worms test rows (1 distinct value).
- `ct_dst_sport_ltm` is **constant at 0.0** across all 24 Worms test rows.
- Removing 5 explicit fingerprint features (`sttl`, `dttl`, `service`, `state`, `ct_dst_sport_ltm`) drops Worms F1 by 20pp (L0->L4: 0.8575->0.6642).
- Adding removal of the ct_* TTL proxy (`ct_state_ttl`) on top moves Worms F1 by 0.001 (L4->L5: 0.6642->0.6629). The fingerprint is distributed redundantly.
- A full low-cardinality scan of the 33 remaining L5 features finds **12** with <=3 distinct values in the 24 Worms test rows. 36% of features are effectively binary for this class.

**Conclusion:** The Worms F1 number reflects the simulator's reproducibility,
not the model's ability to generalise to real worm traffic. It is excluded from
headline metrics and should not appear in capability claims.


---

## Ingestion Layer (sensor side)

```
Zeek conn.log  ->  zeek_parser.py  ->  feature_extractor.py  ->  sqs_publisher.py
    (TSV)           (generator)       (stateful, windowed)    (local | SQS)
                         └────────>  scan_detector.py  (per-source sequential test;
                                     a detection rides on the triggering flow)
```

**`zeek_parser.py`** reads the Zeek TSV header block to discover the field list,
separator, and unset/empty tokens dynamically. Single-row parse errors are
logged and skipped. `service='-'` is preserved (a valid UNSW-NB15 category).

**`feature_extractor.py`** maps Zeek fields to the UNSW-NB15 schema. Every
formula was checked against the raw CSVs rather than taken from docs:

| Feature | Verified definition (median ratio vs data = 1.000) |
|---|---|
| `sbytes`, `dbytes` | IP-level bytes (TCP SYN-only flows are ≥ 40 B) → Zeek `orig_ip_bytes` / `resp_ip_bytes` |
| `smean`, `dmean` | bytes / packets (exact) |
| `sload`, `dload` | `(bytes − mean) · 8 / dur` |
| `sinpkt`, `dinpkt` | `dur · 1000 / (pkts − 1)` milliseconds |
| `ct_*` | flows matching the key among the **last 100 flows globally**, current flow included (data: min 1, max < 100) |
| `state` | non-TCP: `CON` with a reply, `INT` without; TCP: `FIN` / `CON` / `REQ` (no reply) / `RST` from Zeek `conn_state` |

The previous extractor used per-key windows with no time bound, excluded
the current flow, used payload bytes, `bytes·8/dur`, and `dur/pkts` in
seconds — every one of those skewed the served inputs.

Zero-filled (no conn.log equivalent; never used by `L6_live`): `sttl`, `dttl`,
`sloss`, `dloss`, `swin`, `dwin`, `sjit`, `djit`, `tcprtt`, `synack`, `ackdat`,
`stcpb`, `dtcpb`, `trans_depth`, `response_body_len`, `ct_state_ttl`,
`ct_ftp_cmd`, `ct_flw_http_mthd` (`feature_extractor.ZEEK_GAP_FEATURES`).

### Environment-switched publisher

| Env var | Default | Effect |
|---|---|---|
| `DRIFT_ANCHOR_ENV` | `local` | `local`: write to JSONL; `aws`: publish to SQS |
| `DRIFT_ANCHOR_LOCAL_OUT` | `data/processed/local_queue.jsonl` | Output path in local mode |
| `DRIFT_ANCHOR_SQS_URL` | *(empty)* | Required in aws mode; `ConfigurationError` if missing |
| `DRIFT_ANCHOR_BATCH_SIZE` | `10` | SQS batch size (max 10, the SQS hard limit) |
| `DRIFT_ANCHOR_SENSOR_ID` | `local` | Prefix of every `flow_id` this sensor emits |

Each published message follows the versioned `drift-anchor/flow-features/v1`
contract in [`src/contracts.py`](src/contracts.py): connection identity
(`flow_id` from the Zeek `uid`, 5-tuple, `ts`) plus the 39 **raw** features.


---

## Cloud Serving (AWS)

```
sensor (Zeek + FlowFeatureExtractor)            stateful ct_* windows live HERE,
   |  flow-features/v1 messages                 not in Lambda
   v
SQS flow queue ──(3 failed receives)──> DLQ ──> alarm ─┐
   |  batches of up to 100, partial-batch failures      │
   v                                                    │
scorer Lambda ── bundle (S3 models/<version>/: model.ubj + bundle.json
   |              = features, transforms, threshold, calibration, drift reference)
   |── every prediction ─> S3  predictions/dt=YYYY-MM-DD/*.jsonl.gz
   |── EMF metrics ──────> CloudWatch: FlowsScored, AlertsWritten, AlertRate ─> alarm ─┤
   └── attack_score ≥ threshold ─> DynamoDB alerts (idempotent, TreeSHAP) ─> SNS       │
                                     ^           │                                     │
API Gateway HTTP API (IAM) ─> API Lambda: GET /alerts, GET /alerts/{id}, POST /feedback │
                                                 │ verdicts ─> S3 labels/ (kept)       │
EventBridge Scheduler (daily) ─> drift Lambda: PSI per feature + score vs training,   │
                                 feedback precision ─> S3 reports/drift/ ─> alarm ────┤
                                                                                       v
                                                       ops SNS topic -> owner email
```

- **Model release is data, not infra** — `src.export_bundle` writes
  `models/bundles/<version>/`; `scripts/release_model.py` validates it with the
  serving code and uploads it (immutable versions, sha256 in metadata).
  Terraform only points `model_version` at a release and fails the plan if
  it does not exist.
- **Parity** — `tests/test_bundle_parity.py` reproduces the recorded test
  detection rate, FPR and macro F1 exactly through the serving code path;
  `scripts/e2e_check.py` asserts the deployed alerts equal offline predictions.
  It runs after **every deploy**: 66 committed flows covering every class
  (`tests/fixtures/smoke_flows.json`) go through the real queue and scorer,
  and each alert must match what the release the stack serves predicts
  offline: class, calibrated confidence, score, and the top TreeSHAP features
  with their values (compared by value, so features tied for a place may
  swap). No other flow may alert, and every flow must appear in the S3
  prediction log with the offline score — the proof that benign flows were
  scored, not dropped. Expected results are computed at run time, so the
  fixture never goes stale.
- **Decision travels with the model** — threshold and calibration are in
  `bundle.json`, so a model and its operating point can never be mismatched.
  The spec also names its booster's sha256, and the loader refuses any other
  pairing, so a half-finished or forced re-release cannot serve a new
  threshold against an old model.
- **Idempotency** — `alert_id = sha256(flow_id | model_version)[:32]` with a
  conditional put; redelivery never duplicates alerts or notifications. If the
  prediction log fails to write, the whole batch is retried rather than
  acknowledged (benign flows exist nowhere else), and the drift reader keeps
  one row per `flow_id` so a replay cannot skew PSI or the alert rate.
- **Explanations** — per-flow TreeSHAP on the benign-class margin (features
  pushing the flow *away from benign*), from native XGBoost.
- **Feedback becomes training data** — every accepted verdict is also written
  to `s3://<data bucket>/labels/<model_version>/<alert_id>/<feedback_at_ms>.json`:
  the alert with its raw features, plus the verdict. Verdicts on an alert are
  strictly ordered (DynamoDB accepts one only if it is newer than the stored
  one; a stale concurrent one gets a 409), each has its own key, and the
  export keeps the newest, so an older verdict can never end up as the label. Alerts expire from DynamoDB after 30
  days and the prediction log after 90; labels are never expired, because
  analyst verdicts are the only ground truth production yields.
  `scripts/export_feedback.py` turns them into a training table (raw
  features, `is_attack`, observed precision per release). These are reviewed
  alerts only — hard examples at and above the threshold — so they serve
  fine-tuning and regression checks, not detection-rate or FPR estimates.
  The smoke test posts a signed verdict on one of its alerts each deploy and
  checks the label lands with the features that were sent.
- **Drift** — daily PSI of every served feature and of the attack score,
  against the **site baseline** once one is built and against the training
  reference stored in the bundle either way, plus observed precision
  from analyst feedback over a trailing 7-day window, so a verdict recorded
  days after the alert still lands in a report. `MaxFeaturePSI > 0.25` alarms,
  and a separate alarm fires if the job itself errors — a failed run emits no
  PSI, which would otherwise look exactly like "no drift". Test traffic
  (`e2e-*` sensors) is left out and counted separately: it comes from the
  training distribution and is half attacks, so it would pull PSI toward
  zero and precision toward the test sample. Why a site baseline: the Zeek
  lab measured plain benign web traffic at PSI 8.4 against the training
  reference (20 of 21 features "drifted"), so on a real network that
  reference alarms on day one and says nothing after. `scripts/site_baseline.py`
  builds `references/<version>/site.json` from days the operator vouches for,
  leaving out alerting flows and test traffic; it is deliberately not
  automatic, because a baseline is a claim that the traffic was normal. The
  report records which reference it used and keeps the training-reference
  PSI alongside. The scorer stores its alerts
  for the smoke check but never notifies on them, and keeps them out of the
  `AlertRate` / `FlowsScored` metrics the alarm and dashboard read.
- **Version guard** — the layer's XGBoost must be ≥ the export version (an
  older 3.0.x silently drops the per-class `base_score`; e2e caught it).
- **Dashboard** — one CloudWatch page (`terraform output dashboard_url`):
  traffic and alerts, alert rate, rejected input, scorer errors and latency,
  queue backlog and DLQ depth, API and drift-job errors, and daily PSI, under
  a status row showing every alarm's state. Thresholds are drawn on the
  alert-rate, scorer-error and PSI charts; the DLQ and drift-job alarms fire
  on any non-zero value. The page opens on the last 3 days so the daily PSI
  points are in view.

### Infrastructure and delivery

Two Terraform stacks, state in S3 with native locking (`use_lockfile`):

| Stack | Applied by | Owns |
|---|---|---|
| `infra/bootstrap` | admin, once | state bucket, budget, ops topic, GitHub OIDC provider, plan/deploy roles, permissions boundary, API-invoke policy |
| `infra` | GitHub Actions | queue, scorer, alerts table, data lake, API, alarms, drift job |

CI (`.github/workflows/ci.yml`): tests + `terraform validate` on every push;
on pull requests a **read-only** OIDC role posts `terraform plan` to the job
summary; on `main` the deploy role applies behind the `production`
environment and then smoke-tests the live pipeline, so a deploy is green only
if scoring actually works. No AWS keys are stored in GitHub. CI owns `app/` in the state
bucket only — everything under `bootstrap/` is explicitly denied to it, so a
compromised deploy job cannot rewrite the admin stack's own state (and with
it, its own permissions). The deploy role can create
IAM roles only named `drift-anchor-*` *and* carrying the workload permissions
boundary, cannot touch its own roles, the boundary, the budget or the state
bucket.

Every action is pinned to a commit SHA (a moved tag cannot run new code in
the job that holds the deploy role); Dependabot keeps the pins current. The
Lambda zip is reproducible: with LF line endings and a fixed file mode, a
build on Windows is byte-identical to CI's, so a local `terraform plan` shows
real code changes only.

### Cost: designed for $0

| Resource | Always-free allowance | This project |
|---|---|---|
| Lambda | 1M requests, 400k GB-s / month | scorer, API, daily drift job |
| SQS | 1M requests / month | idle long-polling ≈ 650k / month; `pipeline_enabled = false` stops it |
| DynamoDB on-demand | 25 GB storage; pay per request | $0 idle; alerts expire after 30 days (TTL) |
| CloudWatch | 10 custom metrics, 10 alarms, 3 dashboards, 5 GB logs | 9 metrics per served model version (metered only while published), 5 alarms, 1 dashboard (~18 metrics of 50), 14-day log retention |
| SNS | 1M publishes, 1,000 emails | alerts + ops alarms |
| EventBridge Scheduler | 14M invocations / month | 30 |
| S3 | — (12-month tier only) | ~70 MB model + small logs ≈ $0.002/month; old model versions expire after 30 days, predictions after 90; analyst labels (one small JSON per verdict) are kept |
| API Gateway HTTP API | 12-month tier only | $0 idle; IAM auth + 5 rps throttle |

The budget emails at the **first 1%** ($0.10) of $10 actual spend, then 50%,
100% and forecast 100%. To go fully idle: `terraform apply -var pipeline_enabled=false`.

### Runbook

```bash
# one-time account bootstrap (admin credentials)
aws s3api create-bucket --bucket drift-anchor-tfstate-<account> \
  --region ap-southeast-1 --create-bucket-configuration LocationConstraint=ap-southeast-1
cd infra/bootstrap && terraform init && terraform apply   # owner_email in terraform.tfvars
# confirm the SNS subscription email for the ops topic

# model release
python scripts/build_layer.py --publish --s3-bucket <model bucket>   # only when deps change
python -m src.train_select && python -m src.report_eval
python -m src.export_bundle --version xgb-live-v2.1
python scripts/release_model.py --version xgb-live-v2.1

# app stack (normally CI on merge to main)
cd infra && terraform init && terraform apply
python scripts/e2e_check.py --n 200      # CI runs the fixture version after every deploy
terraform output dashboard_url
aws lambda invoke --function-name drift-anchor-drift --payload '{"day":"YYYY-MM-DD"}' \
  --cli-binary-format raw-in-base64-out out.json
awscurl --service execute-api --region ap-southeast-1 "$(terraform output -raw api_url)alerts"
python scripts/export_feedback.py         # analyst verdicts -> data/feedback/labels.parquet
python scripts/site_baseline.py --end YYYY-MM-DD --days 7 --upload   # after a week of trusted traffic
python scripts/sensor_thresholds.py --end YYYY-MM-DD --days 7 --sensors <ids> --upload  # per-sensor thresholds

# your own network as a sensor (captures you are allowed to make; see below)
python scripts/ingest_capture.py --sensor home-01 day1.pcapng          # dry run: Zeek + summary
python scripts/ingest_capture.py --sensor home-01 --send day1.pcapng   # publish to the pipeline
python scripts/ingest_capture.py --smoke --send day1.pcapng            # e2e- sensor: alerts stored, never notify
```

**Monitoring your own network.** There is no always-on sensor host; a
capture file stands in for one. Capture only devices and a network you
own or may monitor.
1. **Capture.** On Windows, from an administrator terminal, the built-in
   `pktmon`:
   - start: `pktmon start --capture --comp nics --pkt-size 0 --file-size 2048`;
   - then a few hours of normal use;
   - then `pktmon stop` and `pktmon etl2pcap PktMon.etl --out day1.pcapng`.

   `--comp nics` logs each packet once, and `--pkt-size 0` keeps whole
   packets: the default 128 bytes is too little for Zeek to recognise TLS
   or HTTP, and `service` is a model feature.
2. **Send.** `scripts/ingest_capture.py` does what a sensor does:
   - trims a truncated last packet;
   - removes repeated packet copies when they fill the capture;
   - runs the study's Zeek in docker;
   - builds messages with one feature extractor and scan test across the
     captures, oldest first;
   - publishes to SQS.

   It caches each capture's `conn.log` by hash, so flow ids are stable,
   and a ledger refuses to send a capture twice. One run is capped at
   200,000 flows, about 20,000 SQS requests, inside the free tier.
3. **After a week:** build the site baseline and the sensor's threshold
   from those days, as in the runbook above. The prediction log is
   partitioned by the day flows are *scored*, so `--days` must cover the
   days you ran `--send`, not the days you captured.

**Per-sensor alert thresholds.** One threshold does not fit every sensor:
on CSE-CIC-IDS2018 the release's false-alarms on 6.7% of ordinary hosts'
flows and 9.7% of a server's, and a threshold set per sensor on its own
recent traffic brings both under 1%
([`results/cic_site_adaptation.json`](results/cic_site_adaptation.json)).
- **Setting them:** `scripts/sensor_thresholds.py` reads days of the
  prediction log you vouch for. For each sensor you name, it sets the
  threshold at which 1% of those flows would have alerted, and writes
  `references/<version>/thresholds.json`.
  - Uploading needs `--sensors` or an explicit `--all-sensors`.
  - Updating one sensor keeps the others' thresholds (`--replace` starts
    over).
  - The threshold clears the log's 6-decimal rounding, so repeated flows
    cannot slip past it.
- **How the scorer uses them:**
  - it re-reads the file every 5 minutes and uses a sensor's own
    threshold when there is one, the bundle's otherwise;
  - every alert and prediction records which threshold decided it;
  - smoke-test sensors always use the bundle's, so the deploy check keeps
    testing the release itself;
  - a missing file means the bundle's threshold everywhere, and an
    unreadable one keeps the last good copy.
- **Two guards:**
  - a threshold is never set below the release's unless you pass
    `--allow-lower`, so this can stop a noisy sensor flooding analysts but
    cannot quietly lower the bar;
  - the days are a claim the traffic was benign. A threshold built over an
    attack would rise above it, so as with the site baseline, choose the
    days and the sensors deliberately and rebuild after a known change.

---

## Open problems

What the evidence above says is unsolved, and the experiment each one
needs. Listed so nobody has to infer them from caveats.

1. **The classifier does not transfer to a new network, and labels fix it
   only per sensor.** It gets 0 alerts on 4,617 lab attack flows, and 1 on
   2,234,214 CSE-CIC-IDS2018 attack flows. Within UNSW-NB15 it misses
   attack families it never trained on unless they resemble one it did
   (49.8% vs 77.5%).
   - **What site labels do:** two labelled days from the watched network
     detect a never-seen attack a day later on the same server (AUROC
     1.00), but not on a server never labelled (0.61/0.76).
   - **What's missing:** the analyst feedback loop already records labels
     (`labels/`). There is no retraining that uses them per sensor yet,
     and no live evaluation of one on a later window.
   - **A design choice to settle:** whether a model meant for unlabelled
     sensors should drop the `ct_*` context features. Without them it
     transfers better to an unseen server, but catches far less of a flood
     (52% vs 100% of Hulk). That holds only with site labels: trained on
     UNSW-NB15 alone, a model without them false-alarms on 27% of ordinary
     hosts' flows, against 5.7% with them
     ([measured](#why-the-false-alarms-fixes-on-unsw-nb15-alone)).
2. **No false-positive rate on real benign traffic.** On a second,
   independently generated network (CSE-CIC-IDS2018's ordinary hosts):
   - the release false-alarms on 6.7% of flows on the test days;
   - per-sensor thresholds bring that to 0.9% on the same flows (they now
     ship; runbook);
   - the scan test raises 0.75 false alarms per host-day.

   That network is still synthetic. A few days of real, consenting traffic,
   scored through the site-baseline and sensor-threshold workflows, is the
   remaining measurement. `scripts/ingest_capture.py` sends such captures
   into the live pipeline
   ([how](#runbook)).
3. **The drift alarm is not calibrated to a site.** A full port scan needs
   ~3.5% of a day to trip the 0.25 alarm, while a 9-byte longer Host
   header on every benign request trips it on one feature
   ([measured](#drift-on-mixed-days)). A threshold set from the site's own
   benign day-to-day PSI, over baselines of thousands of flows, needs the
   real traffic of item 2.

## Repository Layout

```
drift-anchor/
+-- MODEL_CARD.md                    # intended use, metrics by family and base rate, limits
+-- data/                            # original CSVs (never modified) + processed/
+-- models/                          # encoders, scaler, levels/<level>.ubj, bundles/<version>/
+-- results/                         # EVALUATION.md, eval_v2.json, leave_one_out.json, zeek_lab.json, audits
+-- src/
|   +-- config.py                    # paths, feature tiers, ablation ladder, LIVE_FEATURES
|   +-- data_audit.py / rebuild_split.py / preprocess.py
|   +-- train_select.py              # v2: train all levels, select+threshold+calibrate on val
|   +-- leave_one_out.py             # unseen-family study: hold each attack family out in turn
|   +-- baselines.py                 # simpler models, seed variance, tuning grid (val only)
|   +-- support_floor.py             # candidate: mask categorical values too rare to be evidence
|   +-- report_eval.py               # eval_v2.json -> results/EVALUATION.md
|   +-- train_baseline.py            # v1 ablation (history; Worms fingerprint analysis)
|   +-- export_bundle.py             # level -> serving bundle (+ decision, drift reference)
|   +-- contracts.py                 # versioned sensor->cloud message contract
|   +-- inference/bundle.py          # serving transform, prediction, decision, SHAP
|   +-- inference/drift.py           # PSI references and scoring
|   +-- aws_lambda/
|   |   +-- scorer.py                # SQS -> predictions, alerts, SNS, S3 log, metrics
|   |   +-- api.py                   # alerts listing + analyst feedback
|   |   +-- drift.py                 # daily drift + feedback-precision report
|   +-- ingestion/                   # Zeek parser, feature extractor, SQS publisher
+-- infra/
|   +-- bootstrap/                   # admin stack: state, budget, OIDC roles, boundary
|   +-- modules/{ingestion,scoring,serving,monitoring}
+-- scripts/                         # build_layer, release_model, e2e_check, export_feedback,
|                                    # site_baseline, zeek_lab, drift_dilution, cic_ids2018,
|                                    # cic_site_adaptation, cic_false_alarms,
|                                    # sensor_thresholds, ingest_capture
+-- tests/                           # unit, handler, contract, drift, parity tests
```

## Reproducing

```bash
pip install -r requirements.txt          # Python 3.12, exact pins
python -m src.rebuild_split              # clean + re-split
python -m src.preprocess                 # encode + scale (fit on train only)
python -m src.train_select               # ~10 min on CPU: all levels, honest selection
python -m src.report_eval                # results/EVALUATION.md
python -m src.leave_one_out              # ~15 min: results/leave_one_out.json
python -m src.baselines                  # ~30 min: results/baselines.json
python -m src.support_floor              # ~5 min: candidate model + results/support_floor.json
python scripts/cic_ids2018.py fetch      # ~1.3 GB of ranged S3 reads, Zeek in docker
python scripts/cic_ids2018.py evaluate   # results/cic_ids2018.json
python scripts/cic_ids2018.py fetch --all-hosts  # + ordinary hosts on the test days (~0.8 GB)
python scripts/cic_site_adaptation.py    # results/cic_site_adaptation.json
python scripts/cic_false_alarms.py       # ~15 min: results/cic_false_alarms.json
python scripts/drift_dilution.py         # needs lab captures in data/lab (zeek_lab.py --keep)
python -m pytest -q                      # parity tests run when artifacts exist
```

`requirements-lambda.txt` pins the Lambda layer (numpy + xgboost-cpu). `boto3`
is only needed for AWS mode on the sensor.
