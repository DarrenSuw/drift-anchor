# Capture Campaign Pre-Registration

**Written before looking at any alert counts or FPR numbers from held-out captures.**
**This file is committed first. Results are filled in later.**

---

## Step 1 Findings — Scoring-Day-to-Capture Mapping

Determined from `data/ingested/home-01.json` and S3 prediction-log partitions
(`s3://drift-anchor-data-123456789012/predictions/`), read on 2026-11-28.

| Capture dir (sha256 prefix) | Source file | Sent UTC | Scoring day (partition) | Flows published |
|---|---|---|---|---|
| `07869c0f04b76ffc` | `benign.pcap` (lab) | 2026-11-09 13:03 | `dt=2026-11-09` | 80 |
| `e12f8347a122916c` | `day2.pcapng` | 2026-11-10 04:53 | `dt=2026-11-10` | 147,315 |
| `a18018d8fa3d51f3` | `day3.pcapng` | 2026-11-12 17:31 | `dt=2026-11-12` | 118,714 |
| `299b74924061d6ec` | `day4.pcapng` | 2026-11-19 04:48 | `dt=2026-11-19` | 104,806 |
| `7f6772c098423545` | `day5.pcapng` | 2026-11-21 08:43 | `dt=2026-11-21` | 129,622 |
| `e39b47d6847d0c38` | `day6.pcapng` | 2026-11-25 11:30 | `dt=2026-11-25` | 7,994 |
| `db7f660941a81ef4` | `day7.pcapng` | 2026-11-26 09:58 | `dt=2026-11-26` | 12,188 |

**Two capture dirs have no ingest record:**
- `2ebfd1feb750aa36` → `day1.pcapng` (1,580,644 packets) — not sent to SQS; Zeek logs present but no prediction-log entry. This is day 1; it will form part of the calibration set via its Zeek conn.log directly but cannot contribute to the prediction-log-based threshold or baseline.
- `5c5c597c26537829` → `doubled.pcap` — a de-duplication test artefact (50% duplicate share, 4,815 kept packets). Excluded from all analysis.

**S3 prediction-log partitions present (9 total):**
`dt=2026-11-07, dt=2026-11-08, dt=2026-11-09, dt=2026-11-10, dt=2026-11-12, dt=2026-11-19, dt=2026-11-21, dt=2026-11-25, dt=2026-11-26`

`dt=2026-11-07` and `dt=2026-11-08` correspond to the lab-only smoke-test ingest (`benign.pcap`, 80 flows, synthetic sensor `e2e-*`). They are never scored as a real sensor and carry no meaningful real traffic.

**Conclusion:** Each of the 7 real captures maps to its own distinct calendar day. No collisions. Temporal split can be done on scoring day (not flow timestamp). The 7 captured days are:

```
2026-11-09  2026-11-10  2026-11-12  2026-11-19  2026-11-21  2026-11-25  2026-11-26
```

---

## Step 2 — Pre-Registration: Predictions and Decision Rule

> This section is written and committed **before any held-out alert counts or FPR
> numbers are examined**. It is an honest record of the prior, not a post-hoc fit.

### What is already known

The site-calibration threshold has **not** yet been built from this data. No held-out
alert counts have been read. The only numbers from prior work that informed these
predictions:

- CIC-IDS2018 release-threshold FPR on ordinary hosts: **7.1%** (`results/cic_site_adaptation.json`)
- CIC-IDS2018 per-sensor-threshold FPR on ordinary hosts: **~0.9%** (`results/cic_site_adaptation.json`)
- Lab baseline (80–146 flows on a laptop): **0% alerts**, attack scores p95 ≤ 0.14 (`results/zeek_lab.json`)
- Release threshold: **0.9560** (`results/zeek_lab.json`)

The flow counts per day are known (from `data/ingested/home-01.json`) because they were
published as telemetry at ingest time, not derived from any scoring result:

| Day | Flows |
|---|---:|
| dt=2026-11-10 | 147,315 |
| dt=2026-11-12 | 118,714 |
| dt=2026-11-19 | 104,806 |
| dt=2026-11-21 | 129,622 |
| dt=2026-11-25 | 7,994 |
| dt=2026-11-26 | 12,188 |

(dt=2026-11-09 has only 80 flows — the lab artefact — and is excluded from real-traffic counts.)

### Predicted FPR — release threshold (0.9560)

Based on CIC-IDS2018 7.1% on ordinary hosts. Home NAT traffic differs from a corporate
capture point (fewer server flows, higher QUIC/TLS fraction from streaming/browsing,
no ct_* artifacts from multi-host capture), which could move FPR in either direction.

**Expected range: 5–15%** on held-out captures at the release threshold.

The specific shape of the distribution will depend on how much QUIC traffic is present.
CIC-IDS2018's TLS false-alarm share was high (`results/cic_false_alarms.json`).
Home traffic has even more Google/CDN QUIC. Leaning toward the **upper end of the range**
(10–15%) is the more honest prior.

### Predicted FPR — site-calibrated sensor threshold

The site threshold will be set to target 1% FPR on the calibration set
(`scripts/sensor_thresholds.py --target-fpr 0.01`). By construction it cannot exceed
1% on the calibration days. On the **held-out** days:

- If traffic is stationary, FPR should stay close to 1%.
- If traffic shifts (day 6 and day 7 have very few flows: 7,994 and 12,188 vs 100k–147k
  on the busier days — likely shorter capture sessions), FPR may be higher.

**Expected range: 1–5%** on held-out captures at the site threshold. The CIC-IDS2018
result (0.9% on confirmation hosts) is the lower bound. Setting this at **~1–3%** is
the central estimate.

### Predicted alerts per day — site threshold

Using actual flow counts from the ingestion log:

| Day | Flows | Predicted FPR | Expected alerts |
|---|---:|---|---:|
| dt=2026-11-10 | 147,315 | 1–3% | 1,473–4,420 |
| dt=2026-11-12 | 118,714 | 1–3% | 1,187–3,561 |
| dt=2026-11-19 | 104,806 | 1–3% | 1,048–3,144 |
| dt=2026-11-21 | 129,622 | 1–3% | 1,296–3,889 |
| dt=2026-11-25 | 7,994 | 1–5% | 80–400 |
| dt=2026-11-26 | 12,188 | 1–5% | 122–610 |

> [!IMPORTANT]
> These are raw prediction-log alerts, not the analyst alert queue. The prediction log
> counts one row per flow. A real analyst would see many fewer entries because repeated
> alerts on the same destination are grouped. Nevertheless, these raw counts determine
> the operational noise floor.

### Predicted scan-detector activity

The laptop is behind home NAT. Inbound port scans from the internet are blocked at the
router. The scan detector (`src/ingestion/scan_detector.py`) triggers on a source IP
contacting many distinct destination ports with high failure rates in a short window.

**Expected:** False alarms only. Likely sources:
- mDNS / Bonjour (many `5353` contacts visible in `weird.log`)
- P2P apps hitting many random ports
- CDN or DNS resolution failures that look like a brief port sweep

The nmap SYN scan in the lab triggered the detector (`zeek_lab.json`: `log_likelihood_ratio
5.5452`). That was an inbound scan from a container on the same LAN. The captured home
traffic has no such actor. **Expected: 0 true positive scan detections; 0–3 false alarms
per captured day, most from mDNS or P2P.**

### Decision rule (binding)

**Written before any held-out results are examined.**

| Outcome | Decision |
|---|---|
| Mean alerts-per-day on held-out captures with site threshold ≤ **50** | Sensor is **usable** for personal monitoring. Write it up as a positive result. |
| Mean alerts-per-day > **50** | **Measured negative result.** Document it, explain the root cause from Step 6 (alert root-cause breakdown), stop. Do not tune the threshold to force a "pass". |

Rationale for N = 50: a home monitoring setup checking alerts daily can tolerate
10–50 entries/day if they cluster (e.g. QUIC to the same 3 Google prefixes). Above 50
the alert queue becomes noise that trains the user to ignore it, defeating the purpose.
The raw FPR criterion is secondary; the alert count is the operational test.

**If FPR > 10% even with the site threshold**, this is additionally documented as a
structural result — the model's training distribution (UNSW-NB15 lab flows) is too far
from home QUIC/TLS traffic for a threshold to rescue it at this sensor.

---

*Pre-registration written: 2026-11-28.*
*Held-out results to be filled in after Steps 3–6 are complete.*
