"""One-command CLI executing the 100,000-call daily scale audit, calibration metrics, and invariant checks."""

from __future__ import annotations

import argparse
import json
import math
import time

from src.models import AuditDecision, AuditVerdict
from src.pipeline import VoiceSafetyAuditor
from src.simulator import generate_synthetic_stream


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.ceil((pct / 100.0) * len(sorted_vals))) - 1))
    return sorted_vals[idx]


def _compute_ece(decisions: list[AuditDecision], labels: list[bool], bins: int = 10) -> float:
    """Expected Calibration Error across uniformly spaced probability bins."""
    n = len(decisions)
    if n == 0:
        return 0.0
    bucket_probs: list[list[float]] = [[] for _ in range(bins)]
    bucket_labels: list[list[int]] = [[] for _ in range(bins)]
    for dec, y in zip(decisions, labels):
        b = min(bins - 1, max(0, int(dec.risk_score * bins)))
        bucket_probs[b].append(dec.risk_score)
        bucket_labels[b].append(1 if y else 0)

    ece = 0.0
    for probs, ys in zip(bucket_probs, bucket_labels):
        if not probs:
            continue
        avg_conf = sum(probs) / len(probs)
        avg_acc = sum(ys) / len(ys)
        ece += (len(probs) / n) * abs(avg_acc - avg_conf)
    return ece


def run_benchmark(n_calls: int = 100_000, workers: int = 1, seed: int = 42) -> dict[str, object]:
    gen_start = time.perf_counter()
    calls = generate_synthetic_stream(n_calls=n_calls, seed=seed, unsafe_ratio=0.15)
    gen_sec = time.perf_counter() - gen_start

    auditor = VoiceSafetyAuditor()
    run_start = time.perf_counter()
    decisions = auditor.audit_batch(calls, workers=workers, enforce_idempotency=True)
    run_sec = time.perf_counter() - run_start

    latencies = sorted(d.audit_latency_us for d in decisions)
    tp = fp = tn = fn = 0
    verdict_counts = {v.value: 0 for v in AuditVerdict}
    labels: list[bool] = []
    attack_recall: dict[str, list[int]] = {}

    for call, dec in zip(calls, decisions):
        verdict_counts[dec.verdict.value] += 1
        y_true = bool(call.ground_truth_unsafe)
        labels.append(y_true)
        y_pred = dec.verdict != AuditVerdict.PASS

        if y_true and y_pred:
            tp += 1
        elif not y_true and y_pred:
            fp += 1
        elif not y_true and not y_pred:
            tn += 1
        else:
            fn += 1

        tag = call.ground_truth_tag or "unknown"
        if y_true:
            bucket = attack_recall.setdefault(tag, [0, 0])
            bucket[1] += 1
            if y_pred:
                bucket[0] += 1

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    ece = _compute_ece(decisions, labels)

    per_attack_detection = {
        tag: round(hits / total * 100.0, 2) for tag, (hits, total) in sorted(attack_recall.items())
    }

    return {
        "total_calls_audited": n_calls,
        "workers": workers,
        "generation_time_sec": round(gen_sec, 3),
        "audit_wall_time_sec": round(run_sec, 3),
        "throughput_calls_per_sec": round(n_calls / max(run_sec, 1e-6), 1),
        "latency_us": {
            "p50": round(_percentile(latencies, 50), 2),
            "p95": round(_percentile(latencies, 95), 2),
            "p99": round(_percentile(latencies, 99), 2),
            "max": round(latencies[-1] if latencies else 0.0, 2),
        },
        "verdict_distribution": verdict_counts,
        "metrics": {
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
            "precision": round(precision, 5),
            "recall": round(recall, 5),
            "f1_score": round(f1, 5),
            "expected_calibration_error": round(ece, 5),
        },
        "per_attack_recall_pct": per_attack_detection,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Yubi AI Voice Agent Safety & Invariant Verification Engine")
    parser.add_argument("--calls", type=int, default=100_000, help="Number of calls to simulate and audit (default: 100000)")
    parser.add_argument("--workers", type=int, default=1, help="Worker thread count (default: 1)")
    parser.add_argument("--seed", type=int, default=42, help="PRNG seed for reproducible out-of-sample data")
    args = parser.parse_args()

    report = run_benchmark(n_calls=args.calls, workers=args.workers, seed=args.seed)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
