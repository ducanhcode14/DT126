#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Controlled Experimental Matrix & Evaluation Runner for DT126.
Runs across 3 fixed seeds [42, 123, 999] + 5-fold StratifiedGroupKFold on real public datasets.
Evaluates:
1. Empirical Form Completion Rate (Baseline rigid schema vs Variant Swiss-Cheese schema)
2. Data Minimization & PII Redaction Latency / Residual Leakage
3. De-duplication (Exact Hash, Jaccard, Ablation TF-IDF Only, Variant Hybrid TF-IDF+Metadata)
   with Pairwise Precision/Recall/F1, PR-AUC, Duplicate Leakage Rate, 95% Bootstrap CI, and Error Analysis
4. Triage Classification (Baseline Keyword, LogisticRegression, SGD-SVM) across seeds & 5-fold Group CV
5. System Compute Cost (CPU, RAM, Peak Tracemalloc, Latency)
"""

import json
import os
import platform
import sys
import time
import tracemalloc
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import psutil
from sklearn.model_selection import StratifiedGroupKFold

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.config import ARTIFACTS_DIR, CFG, CV_FOLDS, PREPARED_DATA_PATH, SEEDS
from src.deduplication import (
    BaselineExactHashDeduplicator,
    BaselineJaccardDeduplicator,
    HybridSemanticDeduplicator,
    evaluate_deduplication,
)
from src.privacy import has_residual_pii, sanitize_and_minimize
from src.taxonomy import evaluate_empirical_completion_rate
from src.triage import BaselineKeywordTriage, MLTriageClassifier


def bootstrap_ci(values, n_boot: int = 1000, seed: int = 42):
    arr = np.asarray(values, dtype=float)
    if len(arr) == 0:
        return [0.0, 0.0]
    if len(arr) == 1:
        return [round(float(arr[0]), 4), round(float(arr[0]), 4)]
    rng = np.random.RandomState(seed)
    means = [float(np.mean(rng.choice(arr, size=len(arr), replace=True))) for _ in range(n_boot)]
    return [round(float(np.percentile(means, 2.5)), 4), round(float(np.percentile(means, 97.5)), 4)]


def run_privacy_redaction_check(records):
    """Test Data Minimization regex/redaction on real text plus standard synthetic PII test tokens."""
    t0 = time.perf_counter()
    sample = records[:200]
    injected_count = 0
    redacted_count = 0
    residual_count = 0
    for idx, rec in enumerate(sample):
        # Append deterministic benign test markers purely to measure redaction recall without modifying stored data
        probe = f"{rec['description']} Contact: sec{idx}@example.org IP 10.20.{idx % 250}.5"
        injected_count += 2
        cleaned, counts = sanitize_and_minimize(probe)
        redacted_count += sum(counts.values())
        if has_residual_pii(cleaned):
            residual_count += 1
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "tested_records": len(sample),
        "injected_count": injected_count,
        "redacted_count": redacted_count,
        "residual_leakage_rate": round(residual_count / max(1, len(sample)), 4),
        "avg_redaction_latency_ms": round(elapsed_ms / max(1, len(sample)), 4),
    }


def collect_dedup_error_analysis(records, preds, limit: int = 10):
    false_merges = []
    false_splits = []
    gt_clusters = {}
    for idx, r in enumerate(records):
        gt_clusters.setdefault(r["cluster_id"], []).append(idx)

    for idx, (rec, pred) in enumerate(zip(records, preds)):
        if pred["is_duplicate"] and not rec["is_duplicate"]:
            # Could be a true member whose canonical happened to appear later, or a true false merge across clusters
            canon_rec = next((x for x in records if x["report_id"] == pred["canonical_report_id"]), None)
            if canon_rec and canon_rec["cluster_id"] != rec["cluster_id"] and len(false_merges) < limit:
                false_merges.append({
                    "report_id": rec["report_id"],
                    "true_cluster": rec["cluster_id"],
                    "merged_into": canon_rec["report_id"],
                    "merged_cluster": canon_rec["cluster_id"],
                    "similarity": pred["similarity_score"],
                    "snippet": rec["description"][:140],
                })
        elif rec["is_duplicate"] and not pred["is_duplicate"]:
            if len(false_splits) < limit:
                false_splits.append({
                    "report_id": rec["report_id"],
                    "true_cluster": rec["cluster_id"],
                    "best_similarity": pred["similarity_score"],
                    "snippet": rec["description"][:140],
                })
    return {"sample_false_merges": false_merges, "sample_false_splits": false_splits}


def main():
    if sys.platform.startswith("win"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass

    if not PREPARED_DATA_PATH.exists():
        raise FileNotFoundError(f"Missing {PREPARED_DATA_PATH}. Run scripts/download_data.py and scripts/prepare_dataset.py first.")

    payload = json.loads(PREPARED_DATA_PATH.read_text(encoding="utf-8"))
    all_records = payload["records"]
    train_recs = [r for r in all_records if r["split"] == "train"]
    val_recs = [r for r in all_records if r["split"] == "val"]
    test_recs = [r for r in all_records if r["split"] == "test"]
    eval_pool = test_recs  # Strictly held-out test split (never seen during fit or val calibration)

    tracemalloc.start()
    proc = psutil.Process(os.getpid())

    # Calibrate Variant Hybrid threshold strictly on val_recs
    best_val_thresh = 0.56
    best_val_f1 = -1.0
    for cand_t in (0.48, 0.52, 0.56, 0.60, 0.64):
        probe_model = HybridSemanticDeduplicator(threshold=cand_t, use_metadata=True)
        probe_model.fit_vectorizer(train_recs)
        val_preds = probe_model.fit_predict(val_recs)
        val_f1 = evaluate_deduplication(val_recs, val_preds)["pairwise_f1"]
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_val_thresh = cand_t

    # 1. Empirical Schema Completion Rate (on ALL real records, zero hardcoding)
    usability = evaluate_empirical_completion_rate(all_records)

    # 2. Data Minimization & PII Redaction Benchmark
    privacy = run_privacy_redaction_check(eval_pool)

    # 3. De-duplication Matrix across 3 Seeds (evaluating on held-out val+test stream)
    dedup_rows = []
    last_variant_preds = None
    last_shuffled_eval = None

    for seed in SEEDS:
        rng = np.random.RandomState(seed)
        shuffled = list(eval_pool)
        rng.shuffle(shuffled)

        models = [
            ("Baseline_Exact_Hash", BaselineExactHashDeduplicator(), False),
            ("Baseline_Jaccard", BaselineJaccardDeduplicator(threshold=CFG["deduplication"]["baseline_jaccard_threshold"]), False),
            ("Ablation_TFIDF_Only", HybridSemanticDeduplicator(threshold=best_val_thresh, use_metadata=False), True),
            ("Variant_Hybrid_TFIDF_Meta", HybridSemanticDeduplicator(threshold=best_val_thresh, use_metadata=True), True),
        ]

        for name, model, needs_fit in models:
            t0 = time.perf_counter()
            if needs_fit:
                model.fit_vectorizer(train_recs)
            preds = model.fit_predict(shuffled)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            m = evaluate_deduplication(shuffled, preds)
            m["model"] = name
            m["seed"] = seed
            m["total_latency_ms"] = round(elapsed_ms, 2)
            m["latency_per_report_ms"] = round(elapsed_ms / max(1, len(shuffled)), 4)
            dedup_rows.append(m)
            if name == "Variant_Hybrid_TFIDF_Meta" and seed == SEEDS[0]:
                last_variant_preds = preds
                last_shuffled_eval = shuffled

    df_dedup = pd.DataFrame(dedup_rows)
    df_dedup.to_csv(ARTIFACTS_DIR / "dedup_raw_runs.csv", index=False)

    dedup_summary = {}
    for m_name, grp in df_dedup.groupby("model"):
        dedup_summary[m_name] = {
            "pairwise_f1_mean": round(float(grp["pairwise_f1"].mean()), 4),
            "pairwise_f1_std": round(float(grp["pairwise_f1"].std(ddof=1)), 4),
            "pairwise_f1_ci95": bootstrap_ci(grp["pairwise_f1"].tolist()),
            "pair_pr_auc_mean": round(float(grp["pair_pr_auc"].mean()), 4),
            "duplicate_detection_recall_mean": round(float(grp["duplicate_detection_recall"].mean()), 4),
            "duplicate_leakage_rate_mean": round(float(grp["duplicate_leakage_rate"].mean()), 4),
            "false_merge_rate_mean": round(float(grp["false_merge_rate"].mean()), 4),
            "latency_per_report_ms_mean": round(float(grp["latency_per_report_ms"].mean()), 4),
        }

    error_analysis = collect_dedup_error_analysis(last_shuffled_eval, last_variant_preds) if last_variant_preds else {}

    # 4. Triage Classification Matrix across 3 Seeds + 5-Fold Group CV
    triage_rows = []
    for seed in SEEDS:
        # 5-fold Group CV on full real dataset (zero cluster leakage)
        sgkf = StratifiedGroupKFold(n_splits=CV_FOLDS, shuffle=True, random_state=seed)
        X_dummy = np.zeros(len(all_records))
        y_all = np.array([r["taxonomy_category"] for r in all_records])
        g_all = np.array([r["cluster_id"] for r in all_records])

        for fold_id, (tr_idx, te_idx) in enumerate(sgkf.split(X_dummy, y_all, g_all)):
            tr_fold = [all_records[i] for i in tr_idx]
            te_fold = [all_records[i] for i in te_idx]

            triage_models = [
                ("Baseline_Keyword", BaselineKeywordTriage()),
                ("Variant_LogReg", MLTriageClassifier("logistic_regression", random_state=seed)),
                ("Variant_SGD_SVM", MLTriageClassifier("sgd_svm", random_state=seed)),
            ]
            for t_name, clf in triage_models:
                tr_time = clf.train(tr_fold)
                ev = clf.evaluate(te_fold)
                triage_rows.append({
                    "model": t_name,
                    "seed": seed,
                    "fold": fold_id,
                    "accuracy": ev["accuracy"],
                    "macro_f1": ev["macro_f1"],
                    "weighted_f1": ev["weighted_f1"],
                    "macro_pr_auc": ev["macro_pr_auc"],
                    "avg_triage_latency_ms": ev["avg_triage_latency_ms"],
                    "train_time_sec": tr_time,
                })

    df_triage = pd.DataFrame(triage_rows)
    df_triage.to_csv(ARTIFACTS_DIR / "triage_cv_raw_runs.csv", index=False)

    triage_summary = {}
    for m_name, grp in df_triage.groupby("model"):
        triage_summary[m_name] = {
            "macro_f1_mean": round(float(grp["macro_f1"].mean()), 4),
            "macro_f1_std": round(float(grp["macro_f1"].std(ddof=1)), 4),
            "macro_f1_ci95": bootstrap_ci(grp["macro_f1"].tolist()),
            "weighted_f1_mean": round(float(grp["weighted_f1"].mean()), 4),
            "macro_pr_auc_mean": round(float(grp["macro_pr_auc"].mean()), 4),
            "accuracy_mean": round(float(grp["accuracy"].mean()), 4),
            "avg_triage_latency_ms_mean": round(float(grp["avg_triage_latency_ms"].mean()), 4),
        }

    current_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    env_resources = {
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "cpu_count_logical": os.cpu_count(),
        "process_rss_mb": rss_mb,
        "python_peak_traced_mb": round(peak_mem / (1024 * 1024), 2),
        "seeds": SEEDS,
        "cv_folds": CV_FOLDS,
    }

    summary = {
        "project": "DT126",
        "reference_paper_doi": "10.1093/cybsec/tyaf019",
        "calibrated_variant_threshold_on_val": best_val_thresh,
        "usability": usability,
        "privacy": privacy,
        "deduplication": dedup_summary,
        "triage": triage_summary,
        "error_analysis": error_analysis,
        "environment_and_resources": env_resources,
    }
    (ARTIFACTS_DIR / "experiment_summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    # Save comparison plots
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
    d_names = list(dedup_summary.keys())
    d_f1 = [dedup_summary[k]["pairwise_f1_mean"] for k in d_names]
    d_leak = [dedup_summary[k]["duplicate_leakage_rate_mean"] for k in d_names]
    axes[0].barh(d_names, d_f1, color="#2563eb")
    axes[0].set_title("De-duplication Pairwise F1 (Mean over 3 Seeds)")
    axes[0].set_xlim(0, 1.0)
    axes[1].barh(d_names, d_leak, color="#d97706")
    axes[1].set_title("Duplicate Leakage Rate (Lower is Better)")
    axes[1].set_xlim(0, max(0.3, max(d_leak) + 0.05))
    plt.tight_layout()
    plt.savefig(ARTIFACTS_DIR / "dedup_comparison.png", dpi=150)
    plt.close(fig)

    print("[+] Experiments finished! Summary written to artifacts/experiment_summary.json")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
