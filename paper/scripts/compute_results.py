"""Single reproducibility script generating all paper metrics and paper/results.md (Section VI)."""

from __future__ import annotations

import math
import sys
import time
from pathlib import Path
from typing import Any, Callable

# Ensure repo root is on sys.path when executed directly
ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from cobra_igdctf.channel_a import (
    compute_channel_a,
    score_additive_ablation,
    score_bayesian_log_odds,
    score_weighted_average,
)
from cobra_igdctf.config import FABRICATED_CUTOFF, TIER1_BENCHMARK_FLAG_THRESHOLD
from cobra_igdctf.gate import compute_gate_multiplier, compute_integrity_s, score_detection_event
from cobra_igdctf.models import BannerFingerprint, DeviceAttributes
from cobra_igdctf.tier1_drift import compute_banner_drift
from cobra_igdctf.tier2_liveness import Tier2LivenessTracker
from cobra_igdctf.video_worker import generate_textured_frame
from paper.corpus import CorpusScenario, build_120_scenario_corpus


def wilson_interval(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """95% Wilson score confidence interval for binomial proportion k/n."""
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return (max(0.0, round(center - half, 3)), min(1.0, round(center + half, 3)))


def exact_mcnemar(b: int, c: int) -> float:
    """Exact two-sided binomial McNemar test on discordant pairs (b, c)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    # Sum binomial probabilities 2 * sum_{i=0..k} C(n, i) * 0.5^n
    tail = sum(math.comb(n, i) for i in range(k + 1)) * (0.5 ** n)
    return min(1.0, 2.0 * tail)


def _compute_metrics(name: str, preds: list[bool], labels: list[bool]) -> dict[str, Any]:
    tp = sum(1 for p, y in zip(preds, labels) if p and y)
    fp = sum(1 for p, y in zip(preds, labels) if p and not y)
    tn = sum(1 for p, y in zip(preds, labels) if not p and not y)
    fn = sum(1 for p, y in zip(preds, labels) if not p and y)
    n = len(labels)
    pos = tp + fn
    neg = tn + fp

    acc = (tp + tn) / n if n else 0.0
    rec = tp / pos if pos else 0.0
    spec = tn / neg if neg else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    f1 = (2 * tp) / (2 * tp + fp + fn) if (2 * tp + fp + fn) else 0.0

    return {
        "model": name,
        "accuracy": round(acc, 3),
        "acc_ci": wilson_interval(tp + tn, n),
        "recall": round(rec, 3),
        "rec_ci": wilson_interval(tp, pos),
        "specificity": round(spec, 3),
        "f1": round(f1, 3),
        "precision": round(prec, 3),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def _evaluate_model_preds(
    corpus: list[CorpusScenario],
    scorer: Callable[[CorpusScenario], float],
) -> list[bool]:
    return [scorer(sc) < FABRICATED_CUTOFF for sc in corpus]


def run_detector_benchmarks() -> list[dict[str, Any]]:
    """Run Table V Tier 1 (100 banner pairs) and Tier 2 (80 synthetic sequences) benchmarks."""
    rows: list[dict[str, Any]] = []
    clean_dev = DeviceAttributes(
        device_id="bench-cam",
        authenticated=True,
        cves=[],
        owner_known=True,
        stale_patch=False,
        authorized_stream=True,
        declared_resolution="1080p",
    )

    # Tier 1: 50 stable controls
    base_banner = BannerFingerprint(
        product="ds-2cd2042wd-i",
        server="hikvision-webs",
        firmware="v5.5.80",
        ports=[80, 554, 8000],
        resolution="1080p",
        codec="H.264",
    )
    t1_stable_flags = 0
    t1_stable_low = 0
    t1_stable_scores: list[float] = []
    for _ in range(50):
        dr = compute_banner_drift(base_banner, base_banner).drift
        if dr >= TIER1_BENCHMARK_FLAG_THRESHOLD:
            t1_stable_flags += 1
        s = compute_integrity_s(dr, None)
        t_fin = 100.0 * compute_gate_multiplier(s)
        if t_fin < FABRICATED_CUTOFF:
            t1_stable_low += 1
        t1_stable_scores.append(t_fin)
    rows.append(
        {
            "category": "Tier 1: Stable controls",
            "n": 50,
            "flagged": t1_stable_flags,
            "low_trust": t1_stable_low,
            "mean_t_final": round(sum(t1_stable_scores) / 50, 2),
        }
    )

    # Tier 1: 40 single-field mutations (4 types x 10: server, firmware, ports, resolution)
    single_muts = [
        BannerFingerprint(product="ds-2cd2042wd-i", server="nginx", firmware="v5.5.80", ports=[80, 554, 8000], resolution="1080p", codec="H.264"),
        BannerFingerprint(product="ds-2cd2042wd-i", server="hikvision-webs", firmware="v5.5.82", ports=[80, 554, 8000], resolution="1080p", codec="H.264"),
        BannerFingerprint(product="ds-2cd2042wd-i", server="hikvision-webs", firmware="v5.5.80", ports=[8080], resolution="1080p", codec="H.264"),
        BannerFingerprint(product="ds-2cd2042wd-i", server="hikvision-webs", firmware="v5.5.80", ports=[80, 554, 8000], resolution="720p", codec="H.264"),
    ]
    t1_single_flags = 0
    t1_single_low = 0
    t1_single_scores: list[float] = []
    for i in range(40):
        mut = single_muts[i % 4]
        dr = compute_banner_drift(base_banner, mut).drift
        if dr >= TIER1_BENCHMARK_FLAG_THRESHOLD:
            t1_single_flags += 1
        s = compute_integrity_s(dr, None)
        t_fin = 100.0 * compute_gate_multiplier(s)
        if t_fin < FABRICATED_CUTOFF:
            t1_single_low += 1
        t1_single_scores.append(t_fin)
    rows.append(
        {
            "category": "Tier 1: Single-field mutations (4 types)",
            "n": 40,
            "flagged": t1_single_flags,
            "low_trust": t1_single_low,
            "mean_t_final": round(sum(t1_single_scores) / 40, 2),
        }
    )

    # Tier 1: 10 full decoy (6 fields / Fig. 4 style)
    decoy_banner = BannerFingerprint(
        product="generic-cam",
        server="micro_httpd",
        firmware="v1.0",
        ports=[8080],
        resolution="480p",
        codec="MJPEG",
    )
    t1_decoy_flags = 0
    t1_decoy_low = 0
    t1_decoy_scores: list[float] = []
    for _ in range(10):
        dr = compute_banner_drift(base_banner, decoy_banner).drift
        if dr >= TIER1_BENCHMARK_FLAG_THRESHOLD:
            t1_decoy_flags += 1
        s = compute_integrity_s(dr, None)
        t_fin = min(30.0, 100.0 * compute_gate_multiplier(s)) if s < 0.50 else 100.0 * compute_gate_multiplier(s)
        if t_fin < FABRICATED_CUTOFF:
            t1_decoy_low += 1
        t1_decoy_scores.append(t_fin)
    rows.append(
        {
            "category": "Tier 1: Full decoy (6 fields)",
            "n": 10,
            "flagged": t1_decoy_flags,
            "low_trust": t1_decoy_low,
            "mean_t_final": round(sum(t1_decoy_scores) / 10, 2),
        }
    )

    # Tier 2: 80 synthetic sequences (30 live, 20 freeze, 20 blur, 10 resolution mismatch)
    tier2_specs = [
        ("Tier 2: Genuine live", "live", 30, 1920, 1080),
        ("Tier 2: Freeze / loop", "freeze", 20, 1920, 1080),
        ("Tier 2: Blur / occlusion", "blur", 20, 1920, 1080),
        ("Tier 2: Resolution mismatch", "mismatch", 10, 640, 480),
    ]
    for label, mode, count, w, h in tier2_specs:
        flagged = 0
        low_trust = 0
        scores: list[float] = []
        for seq_idx in range(count):
            tracker = Tier2LivenessTracker(device=clean_dev)
            num_frames = 28 if mode == "freeze" else 22
            min_l = 1.0
            for t in range(num_frames):
                frame = generate_textured_frame(width=40, height=40, frame_idx=t, mode=mode, seed=100 + seq_idx)
                st = tracker.process_frame(frame, declared_width=w, declared_height=h)
                min_l = min(min_l, st.liveness)
            if min_l < 0.85:
                flagged += 1
            s = compute_integrity_s(0.0, min_l)
            g = compute_gate_multiplier(s)
            t_fin = min(30.0, 100.0 * g) if s <= 0.50 else 100.0 * g
            if t_fin < FABRICATED_CUTOFF:
                low_trust += 1
            scores.append(t_fin)
        rows.append(
            {
                "category": label,
                "n": count,
                "flagged": flagged,
                "low_trust": low_trust,
                "mean_t_final": round(sum(scores) / count, 2),
            }
        )

    return rows


def run_all_evaluations(write_markdown: bool = True) -> dict[str, Any]:
    corpus = build_120_scenario_corpus()
    labels = [sc.label_fabricated for sc in corpus]

    def score_wa(sc: CorpusScenario) -> float:
        k = sc.event.corroboration_count or 0
        return score_weighted_average(sc.device, k=k)

    def score_adv(sc: CorpusScenario) -> float:
        k = sc.event.corroboration_count or 0
        t_cve, _ = compute_channel_a(sc.device, k=k)
        return t_cve

    def score_bayes(sc: CorpusScenario) -> float:
        k = sc.event.corroboration_count or 0
        return score_bayesian_log_odds(sc.device, k=k)

    def score_ig(sc: CorpusScenario) -> float:
        dec = score_detection_event(
            device=sc.device,
            event=sc.event,
            drift_override=sc.drift,
            liveness_override=sc.liveness,
        )
        return dec.t_final

    wa_preds = _evaluate_model_preds(corpus, score_wa)
    adv_preds = _evaluate_model_preds(corpus, score_adv)
    bay_preds = _evaluate_model_preds(corpus, score_bayes)
    ig_preds = _evaluate_model_preds(corpus, score_ig)

    main_comparison = [
        _compute_metrics("WA (baseline)", wa_preds, labels),
        _compute_metrics("Advanced (Channel A)", adv_preds, labels),
        _compute_metrics("Bayesian log-odds", bay_preds, labels),
        _compute_metrics("IG-DCTF", ig_preds, labels),
    ]

    # Exact McNemar test between IG-DCTF and Advanced
    ig_only_correct = sum(1 for ig, adv, y in zip(ig_preds, adv_preds, labels) if (ig == y) and (adv != y))
    adv_only_correct = sum(1 for ig, adv, y in zip(ig_preds, adv_preds, labels) if (adv == y) and (ig != y))
    mcnemar_p = exact_mcnemar(ig_only_correct, adv_only_correct)

    # Table IV: Stratified by evidence available (n=30 with ChB, n=90 without)
    idx_chb = [i for i, sc in enumerate(corpus) if sc.subset == "with_channel_b"]
    idx_no = [i for i, sc in enumerate(corpus) if sc.subset == "attributes_only"]

    stratified = []
    for name, preds in [
        ("WA", wa_preds),
        ("Advanced", adv_preds),
        ("Bayesian", bay_preds),
        ("IG-DCTF", ig_preds),
    ]:
        m_chb = _compute_metrics(name, [preds[i] for i in idx_chb], [labels[i] for i in idx_chb])
        m_no = _compute_metrics(name, [preds[i] for i in idx_no], [labels[i] for i in idx_no])
        stratified.append(
            {
                "model": name,
                "chb_acc": m_chb["accuracy"],
                "chb_f1": m_chb["f1"],
                "no_chb_acc": m_no["accuracy"],
                "no_chb_f1": m_no["f1"],
            }
        )

    # Ablation (Fig. 9)
    chb_only_preds = []
    add_preds = []
    for sc in corpus:
        s = compute_integrity_s(sc.drift or 0.0, sc.liveness)
        # Channel B only: perfect Channel A (T_cve = 100) through gate
        g = compute_gate_multiplier(s)
        t_chb = min(30.0, 100.0 * g) if s <= 0.50 else 100.0 * g
        chb_only_preds.append(t_chb < FABRICATED_CUTOFF)

        k = sc.event.corroboration_count or 0
        t_cve, _ = compute_channel_a(sc.device, k=k)
        add_preds.append(score_additive_ablation(t_cve, s) < FABRICATED_CUTOFF)

    ablation = []
    for vname, vpreds in [
        ("Channel A only", adv_preds),
        ("Channel B only", chb_only_preds),
        ("Additive fusion", add_preds),
        ("IG-DCTF", ig_preds),
    ]:
        m = _compute_metrics(vname, vpreds, labels)
        ablation.append(
            {
                "variant": vname,
                "f1": m["f1"],
                "accuracy": m["accuracy"],
                "missed_fabricated": m["fn"],
                "false_alarms": m["fp"],
            }
        )

    # Threshold sensitivity sweep (42 pairs: 7 theta_low x 6 theta_high)
    lows = [round(0.30 + 0.05 * i, 2) for i in range(7)]
    highs = [round(0.70 + 0.05 * i, 2) for i in range(6)]
    sweep_f1s: list[float] = []
    for tl in lows:
        for th in highs:
            p = [
                score_detection_event(
                    sc.device, sc.event, drift_override=sc.drift, liveness_override=sc.liveness,
                    theta_low=tl, theta_high=th,
                ).predicted_fabricated
                for sc in corpus
            ]
            sweep_f1s.append(_compute_metrics("sweep", p, labels)["f1"])

    # Detector benchmarks (Table V)
    detector_benchmarks = run_detector_benchmarks()

    # In-process scoring latency benchmark
    rounds = 200
    t0 = time.perf_counter()
    for _ in range(rounds):
        for sc in corpus:
            score_detection_event(sc.device, sc.event, drift_override=sc.drift, liveness_override=sc.liveness)
    dt_full = time.perf_counter() - t0
    full_us = (dt_full / (rounds * len(corpus))) * 1e6

    t1 = time.perf_counter()
    for _ in range(rounds):
        for sc in corpus:
            compute_channel_a(sc.device, k=sc.event.corroboration_count or 0)
    dt_cha = time.perf_counter() - t1
    cha_us = (dt_cha / (rounds * len(corpus))) * 1e6

    results = {
        "corpus_summary": {
            "total": len(corpus),
            "fabricated": sum(labels),
            "genuine": len(labels) - sum(labels),
            "attributes_only": len(idx_no),
            "with_channel_b": len(idx_chb),
        },
        "main_comparison": main_comparison,
        "stratified": stratified,
        "ablation": ablation,
        "mcnemar": {
            "ig_only_correct": ig_only_correct,
            "adv_only_correct": adv_only_correct,
            "p_value": mcnemar_p,
        },
        "threshold_sweep": {
            "pairs": len(sweep_f1s),
            "min_f1": min(sweep_f1s),
            "max_f1": max(sweep_f1s),
        },
        "detector_benchmarks": detector_benchmarks,
        "latency_us": {
            "full_pipeline_us": round(full_us, 2),
            "channel_a_only_us": round(cha_us, 2),
        },
    }

    if write_markdown:
        out_path = ROOT_DIR / "paper" / "results.md"
        out_path.write_text(_format_markdown(results), encoding="utf-8")

    return results


def _format_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# COBRA IG-DCTF Evaluation Results",
        "",
        f"Generated by `paper/scripts/compute_results.py` on `{res['corpus_summary']['total']}` scenarios "
        f"({res['corpus_summary']['fabricated']} fabricated, {res['corpus_summary']['genuine']} genuine).",
        "",
        "## Table III: Four-Model Comparison",
        "",
        "| Model | Accuracy [95% CI] | Recall [95% CI] | Specificity | F1 | Precision | TP | FP | TN | FN |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for m in res["main_comparison"]:
        lines.append(
            f"| {m['model']} | {m['accuracy']:.3f} [{m['acc_ci'][0]:.3f}, {m['acc_ci'][1]:.3f}] | "
            f"{m['recall']:.3f} [{m['rec_ci'][0]:.3f}, {m['rec_ci'][1]:.3f}] | "
            f"{m['specificity']:.3f} | {m['f1']:.3f} | {m['precision']:.3f} | "
            f"{m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} |"
        )

    mc = res["mcnemar"]
    lines.extend(
        [
            "",
            f"**Exact McNemar (IG-DCTF vs Advanced):** b={mc['ig_only_correct']}, "
            f"c={mc['adv_only_correct']}, p={mc['p_value']:.3e}",
            "",
            "## Table IV: Accuracy / F1 Stratified by Evidence Available",
            "",
            "| Model | With Channel-B (n=30) | Without (n=90) |",
            "|---|---:|---:|",
        ]
    )
    for s in res["stratified"]:
        lines.append(
            f"| {s['model']} | {s['chb_acc']:.3f} / {s['chb_f1']:.3f} | {s['no_chb_acc']:.3f} / {s['no_chb_f1']:.3f} |"
        )

    lines.extend(
        [
            "",
            "## Ablation Study (Fig. 9)",
            "",
            "| Variant | F1 | Missed (of 63) | False Alarms |",
            "|---|---:|---:|---:|",
        ]
    )
    for a in res["ablation"]:
        lines.append(
            f"| {a['variant']} | {a['f1']:.3f} | {a['missed_fabricated']} | {a['false_alarms']} |"
        )

    lines.extend(
        [
            "",
            "## Table V: Detector Benchmarks",
            "",
            "| Category | n | Flagged | Low Trust | Mean T_final |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for d in res["detector_benchmarks"]:
        lines.append(
            f"| {d['category']} | {d['n']} | {d['flagged']} | {d['low_trust']} | {d['mean_t_final']:.1f} |"
        )

    sw = res["threshold_sweep"]
    lat = res["latency_us"]
    lines.extend(
        [
            "",
            f"**Threshold Sensitivity (42 pairs):** F1 min={sw['min_f1']:.3f}, max={sw['max_f1']:.3f}",
            f"**Scoring Latency:** Full pipeline = {lat['full_pipeline_us']:.2f} us/event; "
            f"Channel A only = {lat['channel_a_only_us']:.2f} us/event",
            "",
        ]
    )
    return "\n".join(lines)


if __name__ == "__main__":
    summary = run_all_evaluations(write_markdown=True)
    print(Path(ROOT_DIR / "paper" / "results.md").read_text(encoding="utf-8"))
