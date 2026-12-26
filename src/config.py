#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from pathlib import Path
import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT_DIR / "configs" / "experiment.yaml"
CFG = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))

SEEDS = CFG["seeds"]
DEFAULT_SEED = CFG["default_seed"]
CV_FOLDS = CFG["cv_folds"]

PREPARED_DATA_PATH = ROOT_DIR / CFG["data"]["processed_dir"] / "dataset_prepared.json"
QUALITY_REPORT_PATH = ROOT_DIR / CFG["data"]["processed_dir"] / "data_quality_report.json"
MANIFEST_PATH = ROOT_DIR / CFG["data"]["manifest_path"]
SQLITE_DB_PATH = ROOT_DIR / CFG["data"]["sqlite_db_path"]
ARTIFACTS_DIR = ROOT_DIR / "artifacts"
ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

TAXONOMY_CATEGORIES = [
    "CRITICAL_INCIDENT",
    "NONCRITICAL_NEAR_MISS",
    "LATENT_VULNERABILITY",
    "PREDISPOSING_CONDITION",
]
