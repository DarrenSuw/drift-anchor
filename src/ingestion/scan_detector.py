"""
Port-scan detection by sequential hypothesis testing (Threshold Random Walk).

Jung, Paxson, Berger, Balakrishnan, "Fast Portscan Detection Using Sequential
Hypothesis Testing", IEEE S&P 2004.

Why this exists next to the classifier: a scan is a property of a *source*
over many flows, not of any one flow, and UNSW-NB15 barely contains the
pattern — its Reconnaissance flows are completed exchanges, and its few
half-open (RST) flows are mostly labelled Normal. The real-Zeek lab
(scripts/zeek_lab.py) measured the served model at 0 alerts on 1,032 nmap
SYN-scan flows. No retraining on this dataset can fix that; a detector
built for the behaviour can.

The test. For each source, every *first contact* with a (destination, port)
pair is a Bernoulli trial: the TCP handshake either succeeds or fails.
  H0 (benign):  P(success) = theta0        H1 (scanner): P(success) = theta1
Each outcome multiplies the likelihood ratio L = P(outcomes | H1) / P(outcomes | H0)
by theta1/theta0 (success) or (1 - theta1)/(1 - theta0) (failure). Wald's
sequential test declares a scanner when L >= eta1 = beta/alpha and benign
when L <= eta0 = (1 - beta)/(1 - alpha), where alpha bounds the
probability that *one walk* ends in a false "scanner" and beta is the
required detection probability. With the paper's defaults (theta0 0.8, theta1 0.2,
alpha 0.01, beta 0.99) each failure multiplies L by 4 and each success by
1/4, so four failed first contacts in a row declare a scanner and four
successes clear a source.

Deviations from the paper, deliberately:
  * Contacts are (destination, port) pairs, not destination hosts, so a
    vertical scan of one host's ports counts, not only horizontal sweeps.
  * After "benign" the walk restarts instead of stopping, so a source that
    starts scanning later is still caught. The price: each restart is a new
    walk with its own alpha chance of a false alarm, so a benign source
    watched for a long time is *not* held to a 1% bound overall — alpha is
    per walk, and the cumulative chance grows with the number of walks.
  * After "scanner" the source is reported once, then quiet for
    `cooldown_s`, so one scan is one detection, not one per probe.
  * State is bounded: the number of tracked sources is capped and idle
    sources are forgotten. A source whose contact set fills up starts a
    fresh walk rather than counting endpoints it can no longer remember:
    otherwise retries to one untracked endpoint would each look like a new
    first contact, i.e. scan evidence.

Outcomes come from Zeek conn_state on TCP. A handshake that completed
(SF, S1, S2, S3, RSTO, RSTR) is a success; a probe that was rejected or
never answered (REJ, S0, RSTOS0, RSTRH, SH, SHR) is a failure. Mid-stream
pickups (OTH) and non-TCP flows carry no handshake and are not counted.
"""
from __future__ import annotations

import math
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Mapping

DETECTOR = "trw_scan"

SUCCESS_STATES = frozenset({"SF", "S1", "S2", "S3", "RSTO", "RSTR"})
FAILURE_STATES = frozenset({"REJ", "S0", "RSTOS0", "RSTRH", "SH", "SHR"})


def handshake_outcome(zeek_row: Mapping[str, Any]) -> bool | None:
    """True = handshake succeeded, False = failed, None = not a counted trial."""
    if str(zeek_row.get("proto") or "").lower() != "tcp":
        return None
    state = zeek_row.get("conn_state")
    if state in SUCCESS_STATES:
        return True
    if state in FAILURE_STATES:
        return False
    return None


@dataclass
class _Source:
    llr: float = 0.0
    contacted: set = field(default_factory=set)
    first_contacts: int = 0
    failures: int = 0
    last_ts: float = 0.0
    quiet_until: float = float("-inf")


class ThresholdRandomWalk:
    def __init__(self, theta0: float = 0.8, theta1: float = 0.2, alpha: float = 0.01,
                 beta: float = 0.99, cooldown_s: float = 3600.0, idle_s: float = 3600.0,
                 max_sources: int = 100_000, max_contacts: int = 4096) -> None:
        if not 0 < theta1 < theta0 < 1:
            raise ValueError("need 0 < theta1 < theta0 < 1")
        if not 0 < alpha < beta < 1:
            raise ValueError("need 0 < alpha < beta < 1")
        self.params = {"theta0": theta0, "theta1": theta1, "alpha": alpha, "beta": beta}
        self.step_success = math.log(theta1 / theta0)
        self.step_failure = math.log((1 - theta1) / (1 - theta0))
        self.upper = math.log(beta / alpha)
        self.lower = math.log((1 - beta) / (1 - alpha))
        self.cooldown_s, self.idle_s = cooldown_s, idle_s
        self.max_sources, self.max_contacts = max_sources, max_contacts
        self._sources: OrderedDict[str, _Source] = OrderedDict()

    def _state(self, src: str, ts: float) -> _Source:
        state = self._sources.get(src)
        if state is None or ts - state.last_ts > self.idle_s:
            quiet = state.quiet_until if state else float("-inf")
            state = _Source(quiet_until=quiet)
            self._sources[src] = state
        self._sources.move_to_end(src)
        while len(self._sources) > self.max_sources:
            self._sources.popitem(last=False)
        return state

    def observe(self, zeek_row: Mapping[str, Any]) -> dict | None:
        """Update with one Zeek conn row; returns a detection the moment a
        source is declared a scanner, else None."""
        outcome = handshake_outcome(zeek_row)
        src, dst, port = zeek_row.get("id.orig_h"), zeek_row.get("id.resp_h"), zeek_row.get("id.resp_p")
        if outcome is None or src is None or dst is None:
            return None
        ts = float(zeek_row.get("ts") or 0.0)
        state = self._state(str(src), ts)
        state.last_ts = max(state.last_ts, ts)
        contact = (str(dst), port)
        if contact in state.contacted:
            return None  # only first contacts are trials
        if len(state.contacted) >= self.max_contacts:
            # Undecided after max_contacts trials: start a fresh walk so every
            # endpoint in play is remembered and a retry stays a retry.
            state = _Source(last_ts=state.last_ts, quiet_until=state.quiet_until)
            self._sources[str(src)] = state
        state.contacted.add(contact)
        state.first_contacts += 1
        state.failures += not outcome
        state.llr += self.step_success if outcome else self.step_failure

        if state.llr <= self.lower:  # benign: restart the walk
            self._sources[str(src)] = _Source(last_ts=state.last_ts, quiet_until=state.quiet_until)
            return None
        if state.llr < self.upper:
            return None
        detection = None
        if ts >= state.quiet_until:
            detection = {
                "detector": DETECTOR,
                "verdict": "scanner",
                "src_ip": str(src),
                "first_contacts": state.first_contacts,
                "failed_first_contacts": state.failures,
                "log_likelihood_ratio": round(state.llr, 4),
                "threshold": round(self.upper, 4),
                "params": dict(self.params),
            }
        self._sources[str(src)] = _Source(last_ts=state.last_ts,
                                          quiet_until=ts + self.cooldown_s if detection else state.quiet_until)
        return detection
