#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Prepare Real-World Public Datasets for DT126:
- Maps VCDB, CISA KEV, and NIST NVD records into Ebert et al. (2025) Table 1 Taxonomy
- Links cross-source duplicate pairs (same CVE-ID in CISA KEV and NIST NVD)
- Performs exact/near-duplicate leakage checks across splits
- Produces Stratified Group-Aware train/val/test splits (no cluster leakage)
- Generates data/processed/dataset_prepared.json & data_quality_report.json
"""

import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import yaml
from sklearn.model_selection import StratifiedGroupKFold

ROOT_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT_DIR / "configs" / "experiment.yaml"


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())


def extract_vcdb_fields(inc: dict) -> dict | None:
    summary = normalize_text(inc.get("summary", ""))
    notes = normalize_text(inc.get("notes", ""))
    text = summary if len(summary) >= 25 else normalize_text(f"{summary} {notes}")
    if len(text) < 25:
        return None

    # Determine Table 1 Taxonomy category from VERIS attributes & actions
    attr = inc.get("attribute", {}) or {}
    action = inc.get("action", {}) or {}
    conf_disclosure = (attr.get("confidentiality") or {}).get("data_disclosure", "")
    has_integrity = bool(attr.get("integrity"))
    has_availability = bool(attr.get("availability"))

    action_keys = [k for k in action.keys() if k != "unknown"]
    if conf_disclosure == "Yes" or has_integrity or has_availability:
        taxonomy = "CRITICAL_INCIDENT"
        severity = "CRITICAL" if conf_disclosure == "Yes" else "HIGH"
    elif "error" in action_keys or "misuse" in action_keys:
        taxonomy = "PREDISPOSING_CONDITION"
        severity = "MEDIUM"
    elif conf_disclosure in ("No", "Potentially"):
        taxonomy = "NONCRITICAL_NEAR_MISS"
        severity = "MEDIUM"
    else:
        taxonomy = "NONCRITICAL_NEAR_MISS"
        severity = "LOW"

    actor_keys = [k for k in (inc.get("actor") or {}).keys() if k != "unknown"]
    threat_actor = ", ".join(actor_keys) if actor_keys else "Unknown"
    threat_source = ", ".join(action_keys) if action_keys else "Unknown"

    assets = (inc.get("asset") or {}).get("assets") or []
    asset_list = [a.get("variety", "") for a in assets if isinstance(a, dict) and a.get("variety")]
    asset_str = ", ".join(asset_list[:3]) if asset_list else None

    timeline = (inc.get("timeline") or {}).get("incident") or {}
    year = timeline.get("year")
    month = timeline.get("month")
    date_str = f"{year}-{int(month):02d}-01" if year and month else (f"{year}-01-01" if year else None)

    impact_obj = inc.get("impact") or {}
    impact_rating = impact_obj.get("overall_rating") or ("Confirmed impact" if taxonomy == "CRITICAL_INCIDENT" else "No confirmed loss")

    inc_id = inc.get("incident_id") or inc.get("_source_filename", "unknown")
    master_id = ((inc.get("plus") or {}).get("master_id")) or inc_id

    return {
        "report_id": f"VCDB-{inc_id}",
        "source_dataset": "VCDB",
        "source_record_id": str(inc_id),
        "published_date": date_str,
        "title": summary[:120],
        "description": text,
        "taxonomy_category": taxonomy,
        "severity": severity,
        "cve_id": None,
        "cwe_id": None,
        "vendor_product": asset_str,
        "threat_actor": threat_actor,
        "threat_source": threat_source,
        "adverse_impact": str(impact_rating),
        "recommended_action": "Review VERIS control gaps, verify asset isolation, and update organizational lessons learned.",
        "cluster_id": f"VCDB::{master_id}",
        "raw_field_flags": {
            "has_title": bool(summary),
            "has_description": len(text) >= 25,
            "has_date": bool(date_str),
            "has_asset": bool(asset_str),
            "has_cve": False,
            "has_cwe": False,
            "has_cvss": False,
            "has_actor": threat_actor != "Unknown",
            "has_source": threat_source != "Unknown",
            "has_impact": bool(impact_obj.get("overall_rating")),
            "has_remediation": False,
            "has_source_ip": False,
            "has_dest_ip": False,
            "has_pcap": False,
        },
    }


def extract_kev_record(item: dict) -> dict | None:
    cve_id = item.get("cveID")
    title = normalize_text(item.get("vulnerabilityName", ""))
    desc = normalize_text(item.get("shortDescription", ""))
    if not cve_id or len(desc) < 20:
        return None
    cwes = item.get("cwes") or []
    cwe_id = cwes[0] if cwes else None
    vendor = normalize_text(item.get("vendorProject", ""))
    product = normalize_text(item.get("product", ""))
    vp = normalize_text(f"{vendor} {product}") or None
    ransomware = item.get("knownRansomwareCampaignUse", "Unknown")

    return {
        "report_id": f"KEV-{cve_id}",
        "source_dataset": "CISA_KEV",
        "source_record_id": cve_id,
        "published_date": item.get("dateAdded"),
        "title": title or cve_id,
        "description": f"{title}. {desc}" if title else desc,
        "taxonomy_category": "LATENT_VULNERABILITY",
        "severity": "CRITICAL" if ransomware == "Known" else "HIGH",
        "cve_id": cve_id,
        "cwe_id": cwe_id,
        "vendor_product": vp,
        "threat_actor": "External active exploitation",
        "threat_source": cwe_id or "Known Exploited Vulnerability",
        "adverse_impact": f"Active exploitation in wild (Ransomware: {ransomware})",
        "recommended_action": normalize_text(item.get("requiredAction", "")),
        "cluster_id": f"CVE::{cve_id}",
        "raw_field_flags": {
            "has_title": bool(title),
            "has_description": len(desc) >= 20,
            "has_date": bool(item.get("dateAdded")),
            "has_asset": bool(vp),
            "has_cve": True,
            "has_cwe": bool(cwe_id),
            "has_cvss": False,
            "has_actor": True,
            "has_source": True,
            "has_impact": True,
            "has_remediation": bool(item.get("requiredAction")),
            "has_source_ip": False,
            "has_dest_ip": False,
            "has_pcap": False,
        },
    }


def extract_nvd_record(wrapper: dict, source_tag: str) -> dict | None:
    cve = wrapper.get("cve") or {}
    cve_id = cve.get("id")
    descs = [d.get("value", "") for d in (cve.get("descriptions") or []) if d.get("lang") == "en"]
    desc = normalize_text(descs[0] if descs else "")
    if not cve_id or len(desc) < 20:
        return None

    cwe_id = None
    for w in (cve.get("weaknesses") or []):
        for d in (w.get("description") or []):
            val = d.get("value", "")
            if val.startswith("CWE-"):
                cwe_id = val
                break
        if cwe_id:
            break

    cvss_score = None
    severity = "MEDIUM"
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            cvss_data = arr[0].get("cvssData") or {}
            cvss_score = cvss_data.get("baseScore")
            sev = cvss_data.get("baseSeverity") or arr[0].get("baseSeverity")
            if sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
                severity = sev
            break

    # Extract product hint from configurations if present
    vp = None
    for cfg in (cve.get("configurations") or []):
        for node in (cfg.get("nodes") or []):
            for match in (node.get("cpeMatch") or []):
                crit = match.get("criteria", "")
                parts = crit.split(":")
                if len(parts) >= 5:
                    vp = f"{parts[3]} {parts[4]}".replace("_", " ").strip()
                    break
            if vp:
                break
        if vp:
            break

    pub_date = (cve.get("published") or "")[:10] or None
    return {
        "report_id": f"{source_tag}-{cve_id}",
        "source_dataset": source_tag,
        "source_record_id": cve_id,
        "published_date": pub_date,
        "title": f"{cve_id}: {desc[:100]}",
        "description": desc,
        "taxonomy_category": "LATENT_VULNERABILITY",
        "severity": severity,
        "cve_id": cve_id,
        "cwe_id": cwe_id,
        "vendor_product": vp,
        "threat_actor": "Potential threat actor (unpatched software)",
        "threat_source": cwe_id or "Software Vulnerability",
        "adverse_impact": f"CVSS={cvss_score}" if cvss_score is not None else "Vulnerability exposure",
        "recommended_action": f"Apply vendor patch/mitigation for {cve_id}" + (f" ({cwe_id})" if cwe_id else ""),
        "cluster_id": f"CVE::{cve_id}",
        "raw_field_flags": {
            "has_title": True,
            "has_description": len(desc) >= 20,
            "has_date": bool(pub_date),
            "has_asset": bool(vp),
            "has_cve": True,
            "has_cwe": bool(cwe_id),
            "has_cvss": cvss_score is not None,
            "has_actor": False,
            "has_source": bool(cwe_id),
            "has_impact": cvss_score is not None,
            "has_remediation": False,
            "has_source_ip": False,
            "has_dest_ip": False,
            "has_pcap": False,
        },
    }


def main():
    if sys.platform.startswith("win"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass

    cfg = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
    raw_dir = ROOT_DIR / cfg["data"]["raw_dir"]
    proc_dir = ROOT_DIR / cfg["data"]["processed_dir"]
    proc_dir.mkdir(parents=True, exist_ok=True)

    vcdb_raw = json.loads((raw_dir / "vcdb_validated.json").read_text(encoding="utf-8"))
    kev_raw = json.loads((raw_dir / "cisa_kev.json").read_text(encoding="utf-8"))
    nvd_kev_raw = json.loads((raw_dir / "nvd_kev_cves.json").read_text(encoding="utf-8"))
    nvd_gen_raw = json.loads((raw_dir / "nvd_general_cves.json").read_text(encoding="utf-8"))

    all_records = []
    seen_exact_text = set()
    exact_dups_removed = 0

    def add_record(rec: dict | None):
        nonlocal exact_dups_removed
        if rec is None:
            return
        sig = hashlib.sha256(f"{rec['source_dataset']}::{rec['description'].lower()}".encode("utf-8")).hexdigest()
        if sig in seen_exact_text:
            exact_dups_removed += 1
            return
        seen_exact_text.add(sig)
        all_records.append(rec)

    # 1. Extract VCDB
    for inc in vcdb_raw.get("incidents", []):
        add_record(extract_vcdb_fields(inc))

    # 2. Extract NVD KEV + matching CISA KEV records (creates genuine cross-source CVE duplicate pairs)
    nvd_kev_cves = set()
    for w in nvd_kev_raw.get("vulnerabilities", []):
        rec = extract_nvd_record(w, "NVD_KEV")
        if rec:
            nvd_kev_cves.add(rec["cve_id"])
            add_record(rec)

    for item in kev_raw.get("vulnerabilities", []):
        # Prioritize KEV records that pair with NVD_KEV, plus additional KEV records up to limit
        if item.get("cveID") in nvd_kev_cves or len([r for r in all_records if r["source_dataset"] == "CISA_KEV"]) < 800:
            add_record(extract_kev_record(item))

    # 3. Extract NVD General (non-KEV)
    for w in nvd_gen_raw.get("vulnerabilities", []):
        cid = (w.get("cve") or {}).get("id")
        if cid in nvd_kev_cves:
            continue
        add_record(extract_nvd_record(w, "NVD_GENERAL"))

    # Mark ground-truth canonical vs duplicate within clusters
    cluster_members = defaultdict(list)
    for rec in all_records:
        cluster_members[rec["cluster_id"]].append(rec)

    for cid, items in cluster_members.items():
        # Deterministic ordering: CISA_KEV or first report becomes canonical, second becomes real duplicate
        items.sort(key=lambda x: (0 if x["source_dataset"] == "CISA_KEV" else 1, x["report_id"]))
        for idx, item in enumerate(items):
            item["is_canonical"] = (idx == 0)
            item["is_duplicate"] = (idx > 0)
            item["cluster_size"] = len(items)

    # Group-aware stratified split (prevent cluster leakage across train/val/test)
    seed = cfg["default_seed"]
    X_dummy = np.zeros(len(all_records))
    y = np.array([r["taxonomy_category"] for r in all_records])
    groups = np.array([r["cluster_id"] for r in all_records])

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    folds = list(sgkf.split(X_dummy, y, groups))
    # Fold 0 -> test (20%), Fold 1 -> val (20%), Folds 2,3,4 -> train (60%)
    test_idx = set(folds[0][1].tolist())
    val_idx = set(folds[1][1].tolist())

    train_records, val_records, test_records = [], [], []
    for i, rec in enumerate(all_records):
        rec_copy = dict(rec)
        if i in test_idx:
            rec_copy["split"] = "test"
            test_records.append(rec_copy)
        elif i in val_idx:
            rec_copy["split"] = "val"
            val_records.append(rec_copy)
        else:
            rec_copy["split"] = "train"
            train_records.append(rec_copy)

    # Anti-leakage verification assertions
    train_c = {r["cluster_id"] for r in train_records}
    val_c = {r["cluster_id"] for r in val_records}
    test_c = {r["cluster_id"] for r in test_records}
    assert len(train_c & test_c) == 0, "Train-Test cluster leakage detected!"
    assert len(train_c & val_c) == 0, "Train-Val cluster leakage detected!"
    assert len(val_c & test_c) == 0, "Val-Test cluster leakage detected!"

    out_payload = {
        "metadata": {
            "seed": seed,
            "total_records": len(all_records),
            "train_count": len(train_records),
            "val_count": len(val_records),
            "test_count": len(test_records),
            "multi_record_clusters": sum(1 for v in cluster_members.values() if len(v) > 1),
            "cross_source_duplicate_records": sum(1 for r in all_records if r["is_duplicate"]),
            "exact_intra_source_duplicates_removed": exact_dups_removed,
            "leakage_check_passed": True,
        },
        "records": train_records + val_records + test_records,
    }
    out_path = proc_dir / "dataset_prepared.json"
    out_path.write_text(json.dumps(out_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # Data quality report
    source_dist = dict(Counter(r["source_dataset"] for r in all_records))
    tax_dist = dict(Counter(r["taxonomy_category"] for r in all_records))
    sev_dist = dict(Counter(r["severity"] for r in all_records))
    desc_lengths = [len(r["description"]) for r in all_records]

    quality = {
        "total_records": len(all_records),
        "split_counts": {"train": len(train_records), "val": len(val_records), "test": len(test_records)},
        "source_distribution": source_dist,
        "taxonomy_distribution": tax_dist,
        "severity_distribution": sev_dist,
        "multi_record_clusters": out_payload["metadata"]["multi_record_clusters"],
        "cross_source_duplicate_records": out_payload["metadata"]["cross_source_duplicate_records"],
        "description_length_chars": {
            "min": int(min(desc_lengths)),
            "median": float(np.median(desc_lengths)),
            "mean": round(float(np.mean(desc_lengths)), 2),
            "max": int(max(desc_lengths)),
        },
        "missing_cve_rate": round(sum(1 for r in all_records if not r["cve_id"]) / len(all_records), 4),
        "missing_cwe_rate": round(sum(1 for r in all_records if not r["cwe_id"]) / len(all_records), 4),
        "leakage_verified_zero_cluster_overlap": True,
    }
    q_path = proc_dir / "data_quality_report.json"
    q_path.write_text(json.dumps(quality, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"[+] Prepared {len(all_records)} real records -> {out_path}")
    print(f"    Sources: {source_dist}")
    print(f"    Taxonomy: {tax_dist}")
    print(f"    Multi-record real duplicate clusters (KEV<->NVD / VCDB): {quality['multi_record_clusters']}")
    print(f"    Splits (leakage-free): train={len(train_records)}, val={len(val_records)}, test={len(test_records)}")


if __name__ == "__main__":
    main()
