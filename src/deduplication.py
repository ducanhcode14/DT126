#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
De-duplication Models for DT126 (Zero ground-truth leakage):
- Baseline 1: Exact Normalized Text Hash
- Baseline 2: Token Jaccard Similarity
- Variant (Proposed): Hybrid TF-IDF Cosine Similarity + Weak Metadata Alignment (vendor/product, CWE, taxonomy)
  Note: Does NOT use ground-truth cluster_id or cve_id to avoid trivial label leakage.
"""

import hashlib
import re
from collections import Counter
from typing import Dict, List, Set, Tuple

import numpy as np
from scipy.sparse import vstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import average_precision_score
from sklearn.metrics.pairwise import cosine_similarity

TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
# Strip explicit CVE-YYYY-NNNN identifiers when scoring text so de-duplication relies on real content
CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def preprocess_for_dedup(text: str, strip_cve_ids: bool = True) -> str:
    s = (text or "").lower()
    if strip_cve_ids:
        s = CVE_ID_RE.sub(" ", s)
    return re.sub(r"\s+", " ", s).strip()


def tokenize(text: str) -> Set[str]:
    return set(TOKEN_RE.findall(preprocess_for_dedup(text)))


class BaselineExactHashDeduplicator:
    def fit_predict(self, records: List[Dict]) -> List[Dict]:
        seen: Dict[str, str] = {}
        results = []
        for idx, rec in enumerate(records):
            norm = preprocess_for_dedup(f"{rec.get('title', '')} {rec.get('description', '')}")
            sig = hashlib.sha256(norm.encode("utf-8")).hexdigest()
            if sig in seen:
                results.append({
                    "pred_cluster": seen[sig],
                    "canonical_report_id": seen[sig],
                    "is_duplicate": True,
                    "similarity_score": 1.0,
                    "method": "baseline_exact_hash",
                })
            else:
                seen[sig] = rec["report_id"]
                results.append({
                    "pred_cluster": rec["report_id"],
                    "canonical_report_id": rec["report_id"],
                    "is_duplicate": False,
                    "similarity_score": 0.0,
                    "method": "baseline_exact_hash",
                })
        return results


class BaselineJaccardDeduplicator:
    def __init__(self, threshold: float = 0.45):
        self.threshold = threshold

    def fit_predict(self, records: List[Dict]) -> List[Dict]:
        canon_tokens: List[Tuple[str, Set[str]]] = []
        results = []
        for rec in records:
            toks = tokenize(f"{rec.get('title', '')} {rec.get('description', '')}")
            best_sim = 0.0
            best_canon = None
            for cid, c_toks in canon_tokens:
                if not toks or not c_toks:
                    continue
                inter = len(toks & c_toks)
                union = len(toks | c_toks)
                sim = inter / union if union else 0.0
                if sim > best_sim:
                    best_sim = sim
                    best_canon = cid

            if best_canon is not None and best_sim >= self.threshold:
                results.append({
                    "pred_cluster": best_canon,
                    "canonical_report_id": best_canon,
                    "is_duplicate": True,
                    "similarity_score": round(best_sim, 4),
                    "method": "baseline_jaccard",
                })
            else:
                canon_tokens.append((rec["report_id"], toks))
                results.append({
                    "pred_cluster": rec["report_id"],
                    "canonical_report_id": rec["report_id"],
                    "is_duplicate": False,
                    "similarity_score": round(best_sim, 4),
                    "method": "baseline_jaccard",
                })
        return results


class HybridSemanticDeduplicator:
    """
    Variant De-duplication:
    - Fits TF-IDF vectorizer strictly on training corpus (or current index when online)
    - Computes cosine similarity + optional metadata boosts (CWE, vendor/product tokens, taxonomy)
    """

    def __init__(
        self,
        threshold: float = 0.56,
        use_metadata: bool = True,
        cwe_boost: float = 0.10,
        vendor_boost: float = 0.18,
        year_mismatch_penalty: float = 0.25,
    ):
        self.threshold = threshold
        self.use_metadata = use_metadata
        self.cwe_boost = cwe_boost
        self.vendor_boost = vendor_boost
        self.year_mismatch_penalty = year_mismatch_penalty
        self.vectorizer = TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=8000,
            sublinear_tf=True,
            stop_words="english",
        )
        self._is_fit = False

    @staticmethod
    def _extract_year(rec: Dict) -> int | None:
        d = rec.get("published_date") or ""
        if len(d) >= 4 and d[:4].isdigit():
            return int(d[:4])
        return None

    def fit_vectorizer(self, train_records: List[Dict]) -> None:
        texts = [
            preprocess_for_dedup(f"{r.get('title', '')} {r.get('description', '')}")
            for r in train_records
        ]
        if texts:
            self.vectorizer.fit(texts)
            self._is_fit = True

    def _pair_score(self, vec_a, vec_b, rec_a: Dict, rec_b: Dict) -> float:
        text_sim = float(cosine_similarity(vec_a, vec_b)[0, 0])
        if not self.use_metadata:
            return min(1.0, text_sim)

        bonus = 0.0
        if text_sim >= 0.12:
            if rec_a.get("cwe_id") and rec_a.get("cwe_id") == rec_b.get("cwe_id"):
                bonus += self.cwe_boost

            vp_a = tokenize(rec_a.get("vendor_product") or "")
            vp_b = tokenize(rec_b.get("vendor_product") or "")
            if vp_a and vp_b and (vp_a & vp_b):
                vp_jaccard = len(vp_a & vp_b) / len(vp_a | vp_b)
                bonus += self.vendor_boost * vp_jaccard

        y_a, y_b = self._extract_year(rec_a), self._extract_year(rec_b)
        if y_a is not None and y_b is not None and abs(y_a - y_b) > 2:
            bonus -= self.year_mismatch_penalty

        return max(0.0, min(1.0, text_sim + bonus))

    def fit_predict(self, records: List[Dict]) -> List[Dict]:
        texts = [
            preprocess_for_dedup(f"{r.get('title', '')} {r.get('description', '')}")
            for r in records
        ]
        mat = self.vectorizer.transform(texts) if self._is_fit else self.vectorizer.fit_transform(texts)
        self._is_fit = True
        # Precompute full sparse cosine similarity matrix once at C/BLAS speed
        full_sim_mat = (mat @ mat.T).toarray()
        vp_cache = [tokenize(r.get("vendor_product") or "") for r in records]
        year_cache = [self._extract_year(r) for r in records]

        canon_indices: List[int] = []
        results = []
        for idx, rec in enumerate(records):
            best_sim = 0.0
            best_canon_idx = None
            if canon_indices:
                sims = full_sim_mat[idx, canon_indices]
                top_k_pos = np.argsort(sims)[::-1][:10]
                for pos in top_k_pos:
                    c_idx = canon_indices[int(pos)]
                    text_sim = float(sims[int(pos)])
                    score = text_sim
                    if self.use_metadata:
                        bonus = 0.0
                        if text_sim >= 0.12:
                            if rec.get("cwe_id") and rec.get("cwe_id") == records[c_idx].get("cwe_id"):
                                bonus += self.cwe_boost
                            vp_a = vp_cache[idx]
                            vp_b = vp_cache[c_idx]
                            if vp_a and vp_b and (vp_a & vp_b):
                                bonus += self.vendor_boost * (len(vp_a & vp_b) / len(vp_a | vp_b))
                        y_a, y_b = year_cache[idx], year_cache[c_idx]
                        if y_a is not None and y_b is not None and abs(y_a - y_b) > 2:
                            bonus -= self.year_mismatch_penalty
                        score = max(0.0, min(1.0, text_sim + bonus))
                    if score > best_sim:
                        best_sim = score
                        best_canon_idx = c_idx

            if best_canon_idx is not None and best_sim >= self.threshold:
                canon_id = records[best_canon_idx]["report_id"]
                results.append({
                    "pred_cluster": canon_id,
                    "canonical_report_id": canon_id,
                    "is_duplicate": True,
                    "similarity_score": round(best_sim, 4),
                    "method": "variant_hybrid_tfidf_meta" if self.use_metadata else "ablation_tfidf_only",
                })
            else:
                canon_indices.append(idx)
                results.append({
                    "pred_cluster": rec["report_id"],
                    "canonical_report_id": rec["report_id"],
                    "is_duplicate": False,
                    "similarity_score": round(best_sim, 4),
                    "method": "variant_hybrid_tfidf_meta" if self.use_metadata else "ablation_tfidf_only",
                })
        return results


def _comb2(k: int) -> int:
    return (k * (k - 1)) // 2


def evaluate_deduplication(records: List[Dict], predictions: List[Dict]) -> Dict:
    """
    Evaluate pairwise Precision, Recall, F1 in exact O(N) via contingency counts,
    incoming duplicate PR-AUC, and operational Duplicate Leakage Rate.
    Duplicate Leakage Rate = (True duplicates missed by detector) / (Total incoming reports).
    """
    n = len(records)
    true_dups = 0
    missed_dups = 0
    false_dups = 0
    y_true_dup = []
    y_score_dup = []

    gt_counts: Counter = Counter()
    pred_counts: Counter = Counter()
    joint_counts: Counter = Counter()

    for rec, pred in zip(records, predictions):
        gt_dup = bool(rec.get("is_duplicate", False))
        pr_dup = bool(pred.get("is_duplicate", False))
        y_true_dup.append(1 if gt_dup else 0)
        y_score_dup.append(float(pred.get("similarity_score", 0.0)))

        if gt_dup:
            true_dups += 1
            if not pr_dup:
                missed_dups += 1
        elif pr_dup:
            false_dups += 1

        gc = rec["cluster_id"]
        pc = pred["pred_cluster"]
        gt_counts[gc] += 1
        pred_counts[pc] += 1
        joint_counts[(gc, pc)] += 1

    tp = sum(_comb2(c) for c in joint_counts.values())
    same_gt = sum(_comb2(c) for c in gt_counts.values())
    same_pred = sum(_comb2(c) for c in pred_counts.values())
    fp = max(0, same_pred - tp)
    fn = max(0, same_gt - tp)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    pairwise_f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    pr_auc = float(average_precision_score(y_true_dup, y_score_dup)) if sum(y_true_dup) > 0 else 0.0

    dup_detection_recall = (true_dups - missed_dups) / true_dups if true_dups else 0.0
    duplicate_leakage_rate = missed_dups / n if n else 0.0
    false_merge_rate = false_dups / n if n else 0.0

    return {
        "total_reports": n,
        "ground_truth_duplicates": true_dups,
        "missed_duplicates": missed_dups,
        "false_merges": false_dups,
        "duplicate_detection_recall": round(dup_detection_recall, 4),
        "duplicate_leakage_rate": round(duplicate_leakage_rate, 4),
        "false_merge_rate": round(false_merge_rate, 4),
        "pairwise_precision": round(precision, 4),
        "pairwise_recall": round(recall, 4),
        "pairwise_f1": round(pairwise_f1, 4),
        "pair_pr_auc": round(pr_auc, 4),
    }
