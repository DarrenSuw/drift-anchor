"""
Render results/eval_v2.json (from src.train_select) as results/EVALUATION.md.

    python -m src.report_eval
"""
from __future__ import annotations

import json

from src.config import ATTACK_CATEGORIES, RESULTS_DIR
from src.train_select import EVAL_PATH, TARGET_FPRS

OUT = RESULTS_DIR / "EVALUATION.md"


def pct(x: float, digits: int = 1) -> str:
    return f"{x * 100:.{digits}f}%"


def ci(pair: list[float], digits: int = 1) -> str:
    return f"[{pct(pair[0], digits)}, {pct(pair[1], digits)}]"


def _attack_type_accuracy_line(test: dict) -> str:
    """Name the cutoff. Accuracy among attacks scoring >= 0.5 is not accuracy
    among the attacks that actually alert, and the deployed cutoff is much
    higher, so an unqualified figure reads as better than the system is."""
    at_half = test.get("attack_type_accuracy_at_score_0.5")
    on_alerted = test.get("attack_type_accuracy_on_alerted")
    threshold = test.get("attack_type_accuracy_alert_threshold")
    line = (f"Attack-type accuracy among attacks scoring >= 0.5 (not the deployed "
            f"cutoff): {pct(at_half)}.")
    if on_alerted is not None and threshold is not None:
        line += (f" Among attacks that actually alert (score >= {threshold:.6f}): "
                 f"{pct(on_alerted)}.")
    return line


def render(report: dict) -> str:
    levels = report["levels"]
    target = str(report["deploy_target_fpr"])
    chosen = report["selected_deployable"]
    lines = [
        "# Evaluation (v2): selected on validation, reported on test once",
        "",
        f"Generated {report['created_at']} by `python -m src.train_select` "
        f"(xgboost {report['xgboost_version']}). Splits: "
        + ", ".join(f"{k} {v:,}" for k, v in report["split_sizes"].items()) + ".",
        "",
        "**Protocol.** Early stopping, level selection, alert threshold and calibration use the "
        "validation split only. The test split is scored once with those frozen choices. "
        "(The v1 table in `metrics_baseline_v1.json` picked its model by *test* macro F1.)",
        "",
        f"**Alert rule.** `attack_score = 1 - P(Normal) >= threshold`, threshold set so "
        f"{pct(float(target), 0)} of *validation* benign flows alert. "
        f"**Selection metric:** {report['selection_metric']}, among levels the Zeek sensor can "
        f"actually produce. Selected: **{chosen}**.",
        "",
        "## Operating point (test, threshold from validation)",
        "",
        "| Level | Servable | Features | Detection rate | 95% CI | Benign FPR | Alerts / 1M benign | Macro F1 | Argmax FPR (v1-style) |",
        "|---|:-:|--:|--:|--|--:|--:|--:|--:|",
    ]
    order = sorted(levels, key=lambda l: -levels[l]["test"]["operating_points"][target]["detection_rate"])
    for lvl in order:
        r = levels[lvl]
        op = r["test"]["operating_points"][target]
        boot = r["test"]["bootstrap_at_deploy_threshold"]
        name = f"**{lvl}**" if lvl == chosen else lvl
        lines.append(
            f"| {name} | {'yes' if r['servable'] else 'no'} | {r['n_features']} | "
            f"{pct(op['detection_rate'])} | {ci(boot['detection_rate_95ci'])} | {pct(op['fpr'], 2)} | "
            f"{op['alerts_per_1m_benign']:,.0f} | {r['test']['macro_f1']:.4f} | "
            f"{pct(r['test']['argmax_fpr_normal'])} |")

    c = levels[chosen]
    lines += [
        "",
        f"## {chosen}: detection rate at each validation-chosen threshold (test)",
        "",
        "| Target FPR (val) | Threshold | Test FPR | Alerts / 1M benign | Detection rate | Precision* |",
        "|--:|--:|--:|--:|--:|--:|",
    ]
    for f in TARGET_FPRS:
        op = c["test"]["operating_points"][str(f)]
        lines.append(f"| {pct(f, 1)} | {op['threshold']:.6f} | {pct(op['fpr'], 2)} | "
                     f"{op['alerts_per_1m_benign']:,.0f} | {pct(op['detection_rate'])} | {pct(op['precision'])} |")
    lines += [
        "",
        "\\*Precision at this dataset's attack prevalence (~44%); on real traffic, where attacks are "
        "rare, precision is far lower — that is why alerts per 1M benign flows is the number to budget.",
        "",
        f"Calibration of the attack score (test ECE): raw {c['test']['attack_score_ece_raw']:.4f}, "
        f"after isotonic (fitted on val) {c['test']['attack_score_ece_calibrated']:.4f}. "
        f"Alert `confidence` in the API is the calibrated value.",
        "",
        _attack_type_accuracy_line(c["test"]),
        "",
        f"Macro F1 95% CI: "
        f"{c['test']['bootstrap_at_deploy_threshold']['macro_f1_95ci'][0]:.4f} - "
        f"{c['test']['bootstrap_at_deploy_threshold']['macro_f1_95ci'][1]:.4f}.",
        "",
        f"## Per-class F1 (test, argmax)",
        "",
        "| Class | " + " | ".join(order) + " |",
        "|---|" + "--:|" * len(order),
    ]
    for cls in ATTACK_CATEGORIES:
        lines.append(f"| {cls} | " + " | ".join(
            f"{levels[l]['test']['per_class_f1'][cls]:.3f}" for l in order) + " |")
    lines += [
        "",
        "## Caveats",
        "",
        "- UNSW-NB15 is one lab capture (2015). Nothing here measures performance on other networks. "
        "A real-Zeek lab benchmark (`scripts/zeek_lab.py`, `results/zeek_lab.json`) ran an nmap SYN "
        "scan, nikto, an HTTP flood and SSH brute force through the served release: 0 alerts across "
        "4,599 attack flows. These test-split numbers do not transfer to that network; PSI against "
        "this training reference also flags any new network, benign or not, so drift is measured "
        "against the site's own baseline.",
        "- Rare classes are tiny (Worms, Backdoor, Analysis: tens of test rows); their F1 is noisy "
        "and Worms is a confirmed simulation fingerprint (see `config.py`, L4/L5).",
        "- Validation drives early stopping *and* selection/threshold/calibration; test is untouched.",
        "- Servable = computable from Zeek conn.log by `FlowFeatureExtractor` with formulas verified "
        "against the raw CSVs. Non-servable levels score zero-filled inputs live.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    OUT.write_text(render(json.loads(EVAL_PATH.read_text())), encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
