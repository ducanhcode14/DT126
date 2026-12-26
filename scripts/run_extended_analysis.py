#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Compute comprehensive genuine statistics for DT126 slides directly from real project data."""

import json
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import chi2_contingency
from sklearn.metrics import confusion_matrix, classification_report, f1_score, accuracy_score

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.deduplication import (
    BaselineExactHashDeduplicator,
    BaselineJaccardDeduplicator,
    HybridSemanticDeduplicator,
    evaluate_deduplication,
)
from src.taxonomy import BASELINE_MANDATORY_FIELDS, TAXONOMY_SPEC
from src.triage import BaselineKeywordTriage, MLTriageClassifier
from src.privacy import SECRET_PATTERNS, sanitize_and_minimize

OUT_PATH = ROOT / "artifacts" / "extended_analysis_stats.json"

payload = json.loads((ROOT / "data" / "processed" / "dataset_prepared.json").read_text(encoding="utf-8"))
records = payload["records"]
exp_summary = json.loads((ROOT / "artifacts" / "experiment_summary.json").read_text(encoding="utf-8"))
df_dedup = pd.read_csv(ROOT / "artifacts" / "dedup_raw_runs.csv")
df_triage = pd.read_csv(ROOT / "artifacts" / "triage_cv_raw_runs.csv")

train_recs = [r for r in records if r["split"] == "train"]
val_recs = [r for r in records if r["split"] == "val"]
test_recs = [r for r in records if r["split"] == "test"]

# 1. Split breakdown by source & taxonomy & severity + Cramér's V balance check
splits = ["train", "val", "test"]
sources = ["CISA_KEV", "NVD_KEV", "VCDB", "NVD_GENERAL"]
taxes = ["LATENT_VULNERABILITY", "CRITICAL_INCIDENT", "PREDISPOSING_CONDITION", "NONCRITICAL_NEAR_MISS"]
sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

def cramers_v(col_values, split_values):
    ct = pd.crosstab(pd.Series(col_values), pd.Series(split_values))
    chi2, p, _, _ = chi2_contingency(ct)
    n = ct.sum().sum()
    k = min(ct.shape) - 1
    v = float(np.sqrt(chi2 / (n * k))) if (n * k) > 0 else 0.0
    return {"chi2": round(float(chi2), 4), "p_value": round(float(p), 4), "cramers_v": round(v, 4)}

split_by_source = {
    s: {sp: sum(1 for r in records if r["source_dataset"] == s and r["split"] == sp) for sp in splits}
    for s in sources
}
split_by_tax = {
    t: {sp: sum(1 for r in records if r["taxonomy_category"] == t and r["split"] == sp) for sp in splits}
    for t in taxes
}
split_by_sev = {
    sv: {sp: sum(1 for r in records if r["severity"] == sv and r["split"] == sp) for sp in splits}
    for sv in sevs
}

# Description length SMD between train vs val and train vs test
len_tr = np.array([len(r["description"]) for r in train_recs], dtype=float)
len_va = np.array([len(r["description"]) for r in val_recs], dtype=float)
len_te = np.array([len(r["description"]) for r in test_recs], dtype=float)
def smd(a, b):
    pooled = np.sqrt((np.var(a, ddof=1) + np.var(b, ddof=1)) / 2.0)
    return round(float(abs(np.mean(a) - np.mean(b)) / pooled), 4) if pooled > 0 else 0.0

balance_stats = {
    "taxonomy": cramers_v([r["taxonomy_category"] for r in records], [r["split"] for r in records]),
    "source": cramers_v([r["source_dataset"] for r in records], [r["split"] for r in records]),
    "severity": cramers_v([r["severity"] for r in records], [r["split"] for r in records]),
    "is_duplicate": cramers_v([r["is_duplicate"] for r in records], [r["split"] for r in records]),
    "desc_len_smd_train_val": smd(len_tr, len_va),
    "desc_len_smd_train_test": smd(len_tr, len_te),
    "cluster_overlap_tr_va": len({r["cluster_id"] for r in train_recs} & {r["cluster_id"] for r in val_recs}),
    "cluster_overlap_tr_te": len({r["cluster_id"] for r in train_recs} & {r["cluster_id"] for r in test_recs}),
    "cluster_overlap_va_te": len({r["cluster_id"] for r in val_recs} & {r["cluster_id"] for r in test_recs}),
}

# 2. Usability breakdown by source & taxonomy & per-field availability
field_avail = {}
for f in BASELINE_MANDATORY_FIELDS:
    cnt = sum(1 for r in records if (r.get("raw_field_flags") or {}).get(f, False))
    field_avail[f] = round(cnt / len(records), 4)

usability_by_source = {}
for s in sources:
    sub = [r for r in records if r["source_dataset"] == s]
    base_ok = sum(1 for r in sub if all((r.get("raw_field_flags") or {}).get(f, False) for f in BASELINE_MANDATORY_FIELDS))
    var_ok = sum(1 for r in sub if all((r.get("raw_field_flags") or {}).get(f, False) for f in TAXONOMY_SPEC[r["taxonomy_category"]]["required_fields"]))
    usability_by_source[s] = {
        "n": len(sub),
        "baseline_rate": round(base_ok / len(sub), 4),
        "variant_rate": round(var_ok / len(sub), 4),
        "variant_complete": var_ok,
    }

usability_by_tax = {}
for t in taxes:
    sub = [r for r in records if r["taxonomy_category"] == t]
    req = TAXONOMY_SPEC[t]["required_fields"]
    var_ok = sum(1 for r in sub if all((r.get("raw_field_flags") or {}).get(f, False) for f in req))
    usability_by_tax[t] = {
        "n": len(sub),
        "req_count": len(req),
        "variant_rate": round(var_ok / len(sub), 4) if sub else 0.0,
        "variant_complete": var_ok,
    }

# 3. De-duplication threshold sweep (on test set across 3 seeds, and on val set for calibration curve)
thresholds = [0.36, 0.42, 0.48, 0.52, 0.56, 0.60, 0.64, 0.70]
sweep_results = {"val_hybrid": [], "test_hybrid": [], "test_tfidf": [], "test_jaccard": []}

for t in thresholds:
    # Val calibration
    m_val = HybridSemanticDeduplicator(threshold=t, use_metadata=True)
    m_val.fit_vectorizer(train_recs)
    val_m = evaluate_deduplication(val_recs, m_val.fit_predict(val_recs))
    sweep_results["val_hybrid"].append({"t": t, "f1": val_m["pairwise_f1"], "recall": val_m["duplicate_detection_recall"], "fmr": val_m["false_merge_rate"], "leak": val_m["duplicate_leakage_rate"]})

    # Test 3-seed average for Hybrid, TFIDF-only, Jaccard
    for key, builder in [
        ("test_hybrid", lambda th=t: HybridSemanticDeduplicator(threshold=th, use_metadata=True)),
        ("test_tfidf", lambda th=t: HybridSemanticDeduplicator(threshold=th, use_metadata=False)),
        ("test_jaccard", lambda th=t: BaselineJaccardDeduplicator(threshold=th)),
    ]:
        f1s, recs_, fmrs, leaks, precs = [], [], [], [], []
        for seed in [42, 123, 999]:
            rng = np.random.RandomState(seed)
            shuf = list(test_recs)
            rng.shuffle(shuf)
            mod = builder()
            if isinstance(mod, HybridSemanticDeduplicator):
                mod.fit_vectorizer(train_recs)
            ev = evaluate_deduplication(shuf, mod.fit_predict(shuf))
            f1s.append(ev["pairwise_f1"])
            recs_.append(ev["duplicate_detection_recall"])
            fmrs.append(ev["false_merge_rate"])
            leaks.append(ev["duplicate_leakage_rate"])
            precs.append(ev["pairwise_precision"])
        sweep_results[key].append({
            "t": t,
            "f1": round(float(np.mean(f1s)), 4),
            "recall": round(float(np.mean(recs_)), 4),
            "fmr": round(float(np.mean(fmrs)), 4),
            "leak": round(float(np.mean(leaks)), 4),
            "precision": round(float(np.mean(precs)), 4),
        })

# 4. De-duplication Ablation Study (at calibrated t=0.56 across 3 seeds)
ablation_configs = [
    ("Hybrid Đầy đủ (TF-IDF + CWE + Vendor - Year)", dict(threshold=0.56, use_metadata=True, cwe_boost=0.10, vendor_boost=0.18, year_mismatch_penalty=0.25)),
    ("Bỏ phạt lệch năm (Year Penalty = 0)", dict(threshold=0.56, use_metadata=True, cwe_boost=0.10, vendor_boost=0.18, year_mismatch_penalty=0.0)),
    ("Bỏ cộng điểm Vendor/Product", dict(threshold=0.56, use_metadata=True, cwe_boost=0.10, vendor_boost=0.0, year_mismatch_penalty=0.25)),
    ("Bỏ cộng điểm CWE-ID", dict(threshold=0.56, use_metadata=True, cwe_boost=0.0, vendor_boost=0.18, year_mismatch_penalty=0.25)),
    ("Chỉ TF-IDF + Phạt lệch năm", dict(threshold=0.56, use_metadata=True, cwe_boost=0.0, vendor_boost=0.0, year_mismatch_penalty=0.25)),
    ("Thuần TF-IDF (Bỏ toàn bộ Metadata)", dict(threshold=0.56, use_metadata=False)),
]
ablation_results = []
for label, kwargs in ablation_configs:
    f1s, recs_, fmrs, leaks, precs, praucs = [], [], [], [], [], []
    for seed in [42, 123, 999]:
        rng = np.random.RandomState(seed)
        shuf = list(test_recs)
        rng.shuffle(shuf)
        mod = HybridSemanticDeduplicator(**kwargs)
        mod.fit_vectorizer(train_recs)
        ev = evaluate_deduplication(shuf, mod.fit_predict(shuf))
        f1s.append(ev["pairwise_f1"])
        recs_.append(ev["duplicate_detection_recall"])
        fmrs.append(ev["false_merge_rate"])
        leaks.append(ev["duplicate_leakage_rate"])
        precs.append(ev["pairwise_precision"])
        praucs.append(ev["pair_pr_auc"])
    ablation_results.append({
        "label": label,
        "pairwise_f1": round(float(np.mean(f1s)), 4),
        "dup_recall": round(float(np.mean(recs_)), 4),
        "false_merge_rate": round(float(np.mean(fmrs)), 4),
        "leakage_rate": round(float(np.mean(leaks)), 4),
        "pairwise_precision": round(float(np.mean(precs)), 4),
        "pr_auc": round(float(np.mean(praucs)), 4),
    })

# 5. Triage Confusion Matrices on held-out Test set (N=683) + per-class metrics + top TF-IDF features
triage_test_eval = {}
triage_cm = {}
triage_top_features = {}

for name, clf in [
    ("Baseline_Keyword", BaselineKeywordTriage()),
    ("Variant_LogReg", MLTriageClassifier("logistic_regression", random_state=42)),
    ("Variant_SGD_SVM", MLTriageClassifier("sgd_svm", random_state=42)),
]:
    clf.train(train_recs + val_recs)
    ev = clf.evaluate(test_recs)
    cm = confusion_matrix(ev["y_true"], ev["y_pred"], labels=taxes).tolist()
    triage_cm[name] = cm
    triage_test_eval[name] = {
        "accuracy": ev["accuracy"],
        "macro_f1": ev["macro_f1"],
        "weighted_f1": ev["weighted_f1"],
        "macro_pr_auc": ev["macro_pr_auc"],
        "per_class": {
            t: {
                "precision": round(ev["report"].get(t, {}).get("precision", 0.0), 4),
                "recall": round(ev["report"].get(t, {}).get("recall", 0.0), 4),
                "f1": round(ev["report"].get(t, {}).get("f1-score", 0.0), 4),
                "support": int(ev["report"].get(t, {}).get("support", 0)),
            }
            for t in taxes
        },
    }
    if name == "Variant_LogReg":
        feat_names = np.array(clf.vectorizer.get_feature_names_out())
        for idx, cls in enumerate(clf.classes_):
            coefs = clf.clf.coef_[idx]
            top_idx = np.argsort(coefs)[::-1][:8]
            triage_top_features[cls] = [
                {"term": str(feat_names[i]), "weight": round(float(coefs[i]), 4)}
                for i in top_idx
            ]

# 6. Paired Bootstrap 95% CI & Holm-Bonferroni on Triage 15 CV runs (3 seeds x 5 folds)
def paired_bootstrap(a, b, n_boot=2000, seed=42):
    diff = np.asarray(a, dtype=float) - np.asarray(b, dtype=float)
    rng = np.random.RandomState(seed)
    means = np.array([np.mean(rng.choice(diff, size=len(diff), replace=True)) for _ in range(n_boot)])
    obs = float(np.mean(diff))
    lo, hi = float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))
    # Two-sided bootstrap p-value (shifted null or proportion crossing 0)
    p_one = min(float(np.mean(means <= 0)), float(np.mean(means >= 0)))
    p_val = min(1.0, max(1.0 / n_boot, 2.0 * p_one))
    return {"diff": round(obs, 4), "ci_low": round(lo, 4), "ci_high": round(hi, 4), "p_raw": round(p_val, 4)}

piv_macro = df_triage.pivot(index=["seed", "fold"], columns="model", values="macro_f1")
piv_weighted = df_triage.pivot(index=["seed", "fold"], columns="model", values="weighted_f1")
piv_acc = df_triage.pivot(index=["seed", "fold"], columns="model", values="accuracy")

triage_pairs = [
    ("Macro-F1: LogReg vs Keyword", piv_macro["Variant_LogReg"], piv_macro["Baseline_Keyword"]),
    ("Macro-F1: SGD-SVM vs Keyword", piv_macro["Variant_SGD_SVM"], piv_macro["Baseline_Keyword"]),
    ("Macro-F1: SGD-SVM vs LogReg", piv_macro["Variant_SGD_SVM"], piv_macro["Variant_LogReg"]),
    ("Weighted-F1: LogReg vs Keyword", piv_weighted["Variant_LogReg"], piv_weighted["Baseline_Keyword"]),
    ("Weighted-F1: SGD-SVM vs Keyword", piv_weighted["Variant_SGD_SVM"], piv_weighted["Baseline_Keyword"]),
    ("Accuracy: LogReg vs Keyword", piv_acc["Variant_LogReg"], piv_acc["Baseline_Keyword"]),
    ("Accuracy: SGD-SVM vs Keyword", piv_acc["Variant_SGD_SVM"], piv_acc["Baseline_Keyword"]),
]
stat_tests = []
for lbl, a, b in triage_pairs:
    res = paired_bootstrap(a, b)
    res["comparison"] = lbl
    stat_tests.append(res)

# Holm-Bonferroni correction
order = np.argsort([x["p_raw"] for x in stat_tests])
m = len(stat_tests)
prev = 0.0
for rank, idx in enumerate(order):
    adj = min(1.0, max(prev, stat_tests[idx]["p_raw"] * (m - rank)))
    prev = adj
    stat_tests[idx]["p_holm"] = round(adj, 4)

# 7. Per-source Triage & Dedup breakdown + PII Redaction breakdown by pattern type
pii_breakdown = Counter()
for idx, rec in enumerate(test_recs[:200]):
    probe = f"{rec['description']} Contact: sec{idx}@example.org IP 10.20.{idx % 250}.5"
    _, c = sanitize_and_minimize(probe)
    for k, v in c.items():
        pii_breakdown[k] += v

# Natural PII found in the 200 real test records before injection
natural_pii = Counter()
for rec in test_recs[:200]:
    _, c = sanitize_and_minimize(rec["description"])
    for k, v in c.items():
        natural_pii[k] += v

out = {
    "split_by_source": split_by_source,
    "split_by_tax": split_by_tax,
    "split_by_sev": split_by_sev,
    "balance_stats": balance_stats,
    "field_avail": field_avail,
    "usability_by_source": usability_by_source,
    "usability_by_tax": usability_by_tax,
    "sweep_results": sweep_results,
    "ablation_results": ablation_results,
    "triage_test_eval": triage_test_eval,
    "triage_cm": triage_cm,
    "triage_top_features": triage_top_features,
    "stat_tests": stat_tests,
    "pii_breakdown": dict(pii_breakdown),
    "natural_pii": dict(natural_pii),
    "triage_cv_by_seed": {
        m_name: {
            str(s): {
                "macro_f1": round(float(g["macro_f1"].mean()), 4),
                "weighted_f1": round(float(g["weighted_f1"].mean()), 4),
                "accuracy": round(float(g["accuracy"].mean()), 4),
                "macro_pr_auc": round(float(g["macro_pr_auc"].mean()), 4),
                "latency_ms": round(float(g["avg_triage_latency_ms"].mean()), 4),
            }
            for s, g in grp.groupby("seed")
        }
        for m_name, grp in df_triage.groupby("model")
    },
    "dedup_summary_full": {
        m_name: {
            "pairwise_precision_mean": round(float(grp["pairwise_precision"].mean()), 4),
            "pairwise_recall_mean": round(float(grp["pairwise_recall"].mean()), 4),
            "pairwise_f1_mean": round(float(grp["pairwise_f1"].mean()), 4),
            "pairwise_f1_std": round(float(grp["pairwise_f1"].std(ddof=1)), 4),
            "pair_pr_auc_mean": round(float(grp["pair_pr_auc"].mean()), 4),
            "dup_recall_mean": round(float(grp["duplicate_detection_recall"].mean()), 4),
            "leakage_mean": round(float(grp["duplicate_leakage_rate"].mean()), 4),
            "fmr_mean": round(float(grp["false_merge_rate"].mean()), 4),
            "latency_ms_mean": round(float(grp["latency_per_report_ms"].mean()), 4),
            "missed_mean": round(float(grp["missed_duplicates"].mean()), 1),
            "false_merges_mean": round(float(grp["false_merges"].mean()), 1),
        }
        for m_name, grp in df_dedup.groupby("model")
    },
}

OUT_PATH.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
print("Saved stats to:", OUT_PATH)
print("Balance stats:", json.dumps(balance_stats, indent=2))
print("Usability by source:", json.dumps(usability_by_source, indent=2))
print("Ablation results:", json.dumps(ablation_results, indent=2))
print("Triage test eval:", json.dumps(triage_test_eval, indent=2))
print("Stat tests:", json.dumps(stat_tests, indent=2))
