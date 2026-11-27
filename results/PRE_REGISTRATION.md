# Capture Campaign: Pre-Registration

Written **before** running held-out evaluation.  
Committed: 2026-11-28, prior to Step 3 (vouch), Step 4 (calibration), or Step 5 (evaluation).

---

## Step 1 findings: scoring-day-to-capture mapping

| Capture | Flow Date (UTC) | Duration | Flows   | Scoring Day (sent) |
|---------|----------------|----------|--------:|-------------------|
| day1    | 2026-11-09     | 12s      |  68,274 | 2026-11-09        |
| day2    | 2026-11-10     | 14s      | 147,315 | 2026-11-10        |
| day3    | 2026-11-12     | 3.8m     | 118,714 | 2026-11-12        |
| day4    | 2026-11-19     | 5s       | 104,806 | 2026-11-19        |
| day5    | 2026-11-21     | 1.96h    | 129,622 | 2026-11-21        |
| day6    | 2026-11-25     | 30m      |   7,994 | 2026-11-25        |
| day7    | 2026-11-26     | 57m      |  12,188 | 2026-11-26        |

**Total:** 588,913 flows across 7 captures.

Each capture was sent on a unique scoring day. No two captures share a
scoring day. The prediction log is partitioned by scoring day
(`predictions/dt=YYYY-MM-DD/`), so the temporal split can be done cleanly
by scoring day — no need for flow-timestamp sub-partitioning.

**S3 prediction log partitions confirmed:**
`dt=2026-11-09`, `dt=2026-11-10`, `dt=2026-11-12`, `dt=2026-11-19`,
`dt=2026-11-21`, `dt=2026-11-25`, `dt=2026-11-26`
(plus `dt=2026-11-07`, `dt=2026-11-08` from earlier smoke/lab runs — excluded)

**Note on capture durations:** day1–day4 are very short captures (5s–3.8min)
but captured many flows because the pcaps were taken on a busy Wi-Fi network
(home NAT, many devices). day5 is ~2 hours; day6 is 30 min; day7 is ~1 hour.
day6 and day7 have far fewer flows (~8K and ~12K) than day1-day5 (~68K–147K).

### Temporal split

**Calibration set:** scoring days 2026-11-09 through 2026-11-21 (5 days:
day1–day5), 568,731 flows.

**Held-out set:** scoring days 2026-11-25 through 2026-11-26 (2 days:
day6–day7), 20,182 flows.

The split is chronological. Calibration uses the first 5 scoring days;
held-out uses the last 2. The 5-day gap between day5 (Nov 21) and day6
(Nov 25) is a natural boundary.

The held-out set is smaller (20K vs 569K), but that is an honest reflection
of the later captures: the laptop was used less on those days (or captured
for shorter periods). The alternative (4+3 split) would put more data in
held-out but would also include day5 (129K flows, the largest capture) in
the held-out, which makes it dominated by one day.

---

## What is already known from earlier ingests

> [!IMPORTANT]
> The existing sensor threshold (0.9934) was built from prediction-log
> days 2026-11-10 through 2026-11-19 (10 days, overlapping with
> calibration days). It showed **4.27% of flows alerting at the release
> threshold** (0.9560), and **~1.0% at the sensor threshold** (0.9934),
> over 370,835 flows.
>
> This means I already know the approximate alert rate at the release
> threshold: about 4.3% of home-01's real traffic alerts. The pre-
> registration below is informed by that number and is labelled honestly
> as such.

---

## Predictions (written before seeing held-out results)

### Predicted FPR at the release threshold (0.9560)

**On held-out captures (day6–day7): ~4–5%.**

Basis: the existing thresholds file shows 4.27% of 370,835 flows alert at
the release threshold across days 2026-11-10 to 2026-11-19. The held-out
captures are from the same laptop on the same home network, 6–7 days later.
No major network changes are expected. The rate could vary because day6 and
day7 are smaller captures that may not be representative of a full day's
traffic mix, but the underlying cause (ordinary HTTPS exchanges scoring as
attacks, documented in `cic_false_alarms.json`) is structural and will not
have changed.

The CIC-IDS2018 result was 7.1% on ordinary hosts; the difference (4.3%
here vs 7.1% there) reflects different traffic mixes and feature
distributions, but both are consistent with the "UNSW-NB15 training data
gap" diagnosis.

### Predicted FPR at the site-calibrated sensor threshold (0.9934)

**On held-out captures: ~1–2%.**

Basis: the sensor threshold was built to hold 1% FPR on the calibration
traffic. The held-out traffic is from the same network, so the threshold
should hold approximately. It may be slightly above 1% because the
threshold was calibrated on somewhat different days, and the held-out
captures are shorter and may have a different traffic composition (fewer
background flows to dilute the false alarms).

If the sensor threshold is rebuilt using only the calibration set from the
temporal split (days 1–5, excluding the overlap with the existing
threshold's window), it should give a similar value because the traffic
is from the same source.

### Predicted alerts per day

Using actual flow counts from the captures, not the "5K flows/day" estimate:

| Capture | Flows  | At release threshold (~4.3%) | At sensor threshold (~1%) |
|---------|-------:|----------------------------:|--------------------------:|
| day6    |  7,994 |                       ~344  |                     ~80   |
| day7    | 12,188 |                       ~524  |                    ~122   |

**At the release threshold:** ~344–524 alerts per capture-day (but
these are partial-day captures, not full 24h days).

**At the sensor threshold:** ~80–122 alerts per capture-day.

If extrapolated to a full day's flows (~100K, based on day1–day5 averages):
- Release threshold: ~4,300 alerts/day
- Sensor threshold: ~1,000 alerts/day

### Predicted scan-detector activity

**Expected: false alarms on benign outbound sources only.**

The laptop is behind home NAT. No inbound connections reach it from the
internet, so there are no real inbound scans to detect. The scan detector
(Threshold Random Walk) tests per-source first contacts for a preponderance
of failures, so it can fire on:

- **P2P or mDNS sources:** devices on the LAN probing ports that are closed
  on the laptop. Likely few or zero — most LAN traffic is multicast DNS
  (port 5353) which is UDP, not tested by TRW.
- **DNS failures:** outbound DNS queries to unreachable resolvers. TRW
  tests TCP first contacts only, so UDP DNS failures would not trigger it.
- **CDN/cloud retries:** outbound TLS connections to CDN endpoints that
  reset or timeout. These are from the laptop itself (the source), so TRW
  would only flag the laptop as a "scanner" if it has >4 consecutive failed
  first contacts to new destinations — unlikely for normal browsing.

Prediction: **0–2 scan-detector alerts across both held-out captures.**
An empty "true positive" column is the expected and honest result for a
laptop behind NAT.

### Predicted day-vs-day PSI

**Expected: low for intra-capture variance, moderate for inter-capture.**

The site baseline (once built from calibration data) will be compared to
each held-out day. Based on the lab results:
- Benign-vs-benign PSI was 0.16–0.64 for same-workload comparisons at
  ~145 flows; with 8K–12K flows the sampling noise should be much smaller.
- Cross-network PSI was 0.20 for benign lab traffic.

Prediction: **held-out days will show PSI 0.1–0.5 against the site
baseline.** The range is wide because (a) the captures may differ in traffic
mix (time of day, usage pattern), and (b) the site baseline is built from a
different set of days. If PSI exceeds 0.25 (the alarm threshold), that is a
benign workload shift, not an attack — same finding as the drift dilution
experiment.

---

## Decision rule

**Written before seeing held-out results.**

| Metric | Threshold | Outcome if met | Outcome if not met |
|--------|-----------|----------------|-------------------|
| Alerts per day at sensor threshold, extrapolated to 100K flows/day | ≤ 10 alerts/day | Sensor is usable for personal monitoring | Measured negative result |
| Alerts per day at sensor threshold, on actual held-out capture sizes | ≤ 100 alerts per capture | Practically tolerable for the captures taken | Not tolerable |

**Definition of "tolerable":** fewer than 10 alerts per day at the sensor
threshold, extrapolated to a full day's traffic (~100K flows). This is
roughly one alert per waking hour, which a single person can review as a
triage list. At 1% FPR on 100K flows that's 1,000 alerts — far above
tolerable. So the decision turns on whether the sensor threshold (which
targets 1% FPR on calibration traffic) actually brings the rate down to
the range where `1 - P(Normal)` is high enough that only the most
anomalous flows alert.

**My honest prediction:** the sensor will **not** meet the ≤10 alerts/day
bar at 100K flows/day. At 1% sensor-calibrated FPR, 100K flows/day
produces ~1,000 alerts/day, which is not tolerable. The sensor threshold
would need to target 0.01% FPR to reach ~10 alerts/day, and at that
operating point the UNSW-NB15 test detection drops from 77.6% to ~59.4%.

**However**, the captures taken (day6: 8K flows, day7: 12K flows) will
produce ~80–122 alerts at sensor threshold, which is a list a person
could scan in a few minutes. For a personal laptop captured for 30–60
minutes, this is marginal but feasible.

**What I will report:**
- If alerts/capture ≤ 100 at sensor threshold on held-out: document the
  sensor as "usable for short captures on a personal network, with the
  understanding that ~1% FPR means the alert list is a triage exercise,
  not a trusted finding."
- If alerts/capture > 100: measured negative result. Document the root
  cause from the alert breakdown, note that the same gap identified in
  CIC-IDS2018 (ordinary HTTPS scored as attacks) persists on personal
  traffic, and stop.

---

## Disclosure

The 4.27% alert rate at the release threshold was visible in the
thresholds file built on 2026-11-19 (from days 2026-11-10 to 2026-11-19).
The sensor threshold of 0.9934 and its 1% rate were also visible. These
numbers inform the predictions above. The pre-registration is still valid
because:

1. The held-out captures (day6, day7) were not used to build that
   threshold.
2. The predictions are about the held-out captures specifically, not a
   restatement of the calibration-set rate.
3. The decision rule is stated before seeing held-out results.
4. The root-cause breakdown (Step 6) will be new.
