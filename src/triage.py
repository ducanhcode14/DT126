#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SOC Incident Triage Classifiers & Priority Routing (DT126).
- Baseline: Keyword / Rule-based Heuristic Triage
- Variant: TF-IDF + Balanced LogisticRegression / LinearSVC (fit strictly on train split)
"""

import time
from typing import Dict, List

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    f1_score,
)
from sklearn.preprocessing import label_binarize

from src.config import TAXONOMY_CATEGORIES
from src.taxonomy import TAXONOMY_SPEC


def _text_of(rec: Dict) -> str:
    return f"{rec.get('title', '')} {rec.get('description', '')} {rec.get('threat_source', '')}".strip()


def assign_priority_and_channel(category: str, severity: str, is_duplicate: bool = False) -> Dict:
    spec = TAXONOMY_SPEC.get(category, TAXONOMY_SPEC["NONCRITICAL_NEAR_MISS"])
    priority = spec["base_priority"]
    if severity == "CRITICAL":
        priority = "P1"
    elif severity == "HIGH" and priority in ("P3", "P4"):
        priority = "P2"
    channel = "Hàng đợi trùng lặp (Đã liên kết cụm)" if is_duplicate else spec["default_channel"]
    return {"priority": priority, "assigned_channel": channel}


class BaselineKeywordTriage:
    """Simple keyword baseline without ML training."""

    def train(self, train_records: List[Dict]) -> float:
        return 0.0

    def predict_one(self, rec: Dict) -> str:
        t = _text_of(rec).lower()
        if "cve-" in t or "vulnerability" in t or "arbitrary code" in t or "buffer overflow" in t:
            return "LATENT_VULNERABILITY"
        if "ransomware" in t or "breach" in t or "exfiltrat" in t or "unauthorized access" in t:
            return "CRITICAL_INCIDENT"
        if "misconfig" in t or "shared" in t or "error" in t or "accidentally" in t:
            return "PREDISPOSING_CONDITION"
        if "blocked" in t or "prevented" in t or "potential" in t:
            return "NONCRITICAL_NEAR_MISS"
        return "NONCRITICAL_NEAR_MISS"

    def evaluate(self, test_records: List[Dict]) -> Dict:
        t0 = time.perf_counter()
        preds = [self.predict_one(r) for r in test_records]
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        y_true = [r["taxonomy_category"] for r in test_records]
        return {
            "accuracy": round(float(accuracy_score(y_true, preds)), 4),
            "macro_f1": round(float(f1_score(y_true, preds, average="macro", zero_division=0)), 4),
            "weighted_f1": round(float(f1_score(y_true, preds, average="weighted", zero_division=0)), 4),
            "macro_pr_auc": 0.0,
            "avg_triage_latency_ms": round(elapsed_ms / max(1, len(test_records)), 4),
            "y_true": y_true,
            "y_pred": preds,
            "report": classification_report(y_true, preds, output_dict=True, zero_division=0),
        }


class MLTriageClassifier:
    def __init__(self, model_type: str = "logistic_regression", random_state: int = 42):
        self.model_type = model_type
        self.random_state = random_state
        self.vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=5000, min_df=2, sublinear_tf=True)
        if model_type == "sgd_svm":
            self.clf = SGDClassifier(loss="log_loss", class_weight="balanced", max_iter=1000, random_state=random_state)
        else:
            self.clf = LogisticRegression(class_weight="balanced", max_iter=1000, random_state=random_state)
        self.classes_: List[str] = []

    def train(self, train_records: List[Dict]) -> float:
        t0 = time.perf_counter()
        X = self.vectorizer.fit_transform([_text_of(r) for r in train_records])
        y = [r["taxonomy_category"] for r in train_records]
        self.clf.fit(X, y)
        self.classes_ = list(self.clf.classes_)
        return round(time.perf_counter() - t0, 4)

    def predict_one(self, rec: Dict) -> str:
        X = self.vectorizer.transform([_text_of(rec)])
        return str(self.clf.predict(X)[0])

    def evaluate(self, test_records: List[Dict]) -> Dict:
        t0 = time.perf_counter()
        X = self.vectorizer.transform([_text_of(r) for r in test_records])
        preds = [str(x) for x in self.clf.predict(X)]
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        y_true = [r["taxonomy_category"] for r in test_records]

        macro_pr_auc = 0.0
        if hasattr(self.clf, "predict_proba") and len(self.classes_) > 1:
            probs = self.clf.predict_proba(X)
            Y_bin = label_binarize(y_true, classes=self.classes_)
            pr_scores = []
            for idx in range(len(self.classes_)):
                if Y_bin[:, idx].sum() > 0:
                    pr_scores.append(average_precision_score(Y_bin[:, idx], probs[:, idx]))
            macro_pr_auc = float(np.mean(pr_scores)) if pr_scores else 0.0

        return {
            "accuracy": round(float(accuracy_score(y_true, preds)), 4),
            "macro_f1": round(float(f1_score(y_true, preds, average="macro", zero_division=0)), 4),
            "weighted_f1": round(float(f1_score(y_true, preds, average="weighted", zero_division=0)), 4),
            "macro_pr_auc": round(macro_pr_auc, 4),
            "avg_triage_latency_ms": round(elapsed_ms / max(1, len(test_records)), 4),
            "y_true": y_true,
            "y_pred": preds,
            "report": classification_report(y_true, preds, output_dict=True, zero_division=0),
        }
