#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Official Real-World Dataset Downloader & Provenance Manifest Generator (DT126)

Downloads ONLY real, authoritative public datasets:
1. CISA Known Exploited Vulnerabilities (KEV) Catalog (Public Domain, 17 U.S.C. § 105)
2. NIST National Vulnerability Database (NVD) API 2.0 (Public Domain, 15 U.S.C. § 105)
3. VERIS Community Database (VCDB) from github.com/vz-risk/VCDB (Open Data / CC)

Outputs:
- data/raw/cisa_kev.json
- data/raw/nvd_kev_cves.json
- data/raw/nvd_general_cves.json
- data/raw/vcdb_validated.json
- data/raw/vcdb_LICENSE.txt
- data/manifest.json (with exact URLs, download timestamp, versions/commit SHA, SHA-256)
"""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests
import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT_DIR / "configs" / "experiment.yaml"

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_KEV_GITHUB_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VCDB_REPO_URL = "https://github.com/vz-risk/VCDB.git"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def download_cisa_kev(raw_dir: Path) -> dict:
    out_path = raw_dir / "cisa_kev.json"
    headers = {"User-Agent": "DT126-Academic-Research-Prototype/1.0"}
    used_url = CISA_KEV_URL
    print(f"[*] Downloading CISA KEV Catalog from {CISA_KEV_URL} ...")
    try:
        resp = requests.get(CISA_KEV_URL, headers=headers, timeout=60)
        resp.raise_for_status()
    except requests.RequestException as exc:
        print(f"[!] Primary CISA KEV URL failed ({exc}); falling back to official GitHub mirror ...")
        used_url = CISA_KEV_GITHUB_MIRROR_URL
        resp = requests.get(used_url, headers=headers, timeout=60)
        resp.raise_for_status()
    out_path.write_bytes(resp.content)
    payload = resp.json()
    info = {
        "name": "CISA Known Exploited Vulnerabilities (KEV) Catalog",
        "source_url": used_url,
        "homepage": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "license": "Public Domain (17 U.S.C. § 105)",
        "catalog_version": payload.get("catalogVersion"),
        "date_released": payload.get("dateReleased"),
        "record_count": len(payload.get("vulnerabilities", [])),
        "local_path": str(out_path.relative_to(ROOT_DIR)).replace("\\", "/"),
        "sha256": sha256_file(out_path),
    }
    if used_url != CISA_KEV_URL:
        info["canonical_url"] = CISA_KEV_URL
    return info


def download_nvd_slice(out_path: Path, params: dict, label: str) -> dict:
    headers = {"User-Agent": "DT126-Academic-Research-Prototype/1.0"}
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key

    print(f"[*] Downloading NIST NVD ({label}) from {NVD_API_URL} with {params} ...")
    resp = requests.get(NVD_API_URL, params=params, headers=headers, timeout=90)
    resp.raise_for_status()
    out_path.write_bytes(resp.content)
    payload = resp.json()
    return {
        "name": f"NIST NVD API 2.0 ({label})",
        "source_url": resp.url,
        "terms_of_use": "https://nvd.nist.gov/developers/terms-of-use",
        "attribution_notice": "This product uses the NVD API but is not endorsed or certified by the NVD.",
        "license": "Public Domain (15 U.S.C. § 105); NVD Terms of Use",
        "timestamp": payload.get("timestamp"),
        "total_results_available": payload.get("totalResults"),
        "record_count": len(payload.get("vulnerabilities", [])),
        "local_path": str(out_path.relative_to(ROOT_DIR)).replace("\\", "/"),
        "sha256": sha256_file(out_path),
    }


def _force_rmtree(path: Path) -> None:
    if not path.exists():
        return
    def _onexc(func, p, exc_info):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    shutil.rmtree(path, onexc=_onexc)


def download_vcdb(raw_dir: Path, limit: int) -> dict:
    clone_dir = raw_dir / "_vcdb_tmp_clone"
    _force_rmtree(clone_dir)

    print(f"[*] Cloning VCDB (sparse: LICENSE.txt + data/json/validated) from {VCDB_REPO_URL} ...")
    subprocess.run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--filter=blob:none",
            "--sparse",
            VCDB_REPO_URL,
            str(clone_dir),
        ],
        check=True,
    )
    subprocess.run(
        ["git", "-C", str(clone_dir), "sparse-checkout", "set", "data/json/validated"],
        check=True,
    )
    commit_sha = subprocess.check_output(
        ["git", "-C", str(clone_dir), "rev-parse", "HEAD"], text=True
    ).strip()

    license_candidates = list(clone_dir.glob("LICENSE*")) + list(clone_dir.glob("license*"))
    license_src = license_candidates[0] if license_candidates else None
    license_dst = raw_dir / "vcdb_LICENSE.txt"
    license_text = "See repository LICENSE (github.com/vz-risk/VCDB)"
    if license_src and license_src.exists():
        shutil.copy2(license_src, license_dst)
        license_text = license_src.read_text(encoding="utf-8", errors="replace").strip().splitlines()[0]

    validated_dir = clone_dir / "data" / "json" / "validated"
    json_files = sorted(validated_dir.glob("*.json"))[:limit]
    records = []
    for jf in json_files:
        try:
            with open(jf, "r", encoding="utf-8") as f:
                obj = json.load(f)
            obj["_source_filename"] = jf.name
            records.append(obj)
        except Exception:
            continue

    out_path = raw_dir / "vcdb_validated.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "source_repository": "https://github.com/vz-risk/VCDB",
                "commit_sha": commit_sha,
                "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
                "total_files_available": len(list(validated_dir.glob("*.json"))),
                "selected_count": len(records),
                "incidents": records,
            },
            f,
            ensure_ascii=False,
            indent=2,
        )

    _force_rmtree(clone_dir)
    return {
        "name": "VERIS Community Database (VCDB)",
        "source_url": "https://github.com/vz-risk/VCDB",
        "subset_path_in_repo": "data/json/validated (sorted deterministically)",
        "commit_sha": commit_sha,
        "license": license_text,
        "license_file": str(license_dst.relative_to(ROOT_DIR)).replace("\\", "/") if license_dst.exists() else None,
        "record_count": len(records),
        "local_path": str(out_path.relative_to(ROOT_DIR)).replace("\\", "/"),
        "sha256": sha256_file(out_path),
    }


def main():
    if sys.platform.startswith("win"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass

    cfg = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
    raw_dir = ROOT_DIR / cfg["data"]["raw_dir"]
    raw_dir.mkdir(parents=True, exist_ok=True)

    downloaded_at = datetime.now(timezone.utc).isoformat()
    sources = {}

    # 1. CISA KEV
    sources["cisa_kev"] = download_cisa_kev(raw_dir)

    # 2. NIST NVD (KEV-linked CVEs)
    sources["nvd_kev_cves"] = download_nvd_slice(
        raw_dir / "nvd_kev_cves.json",
        params={"hasKev": "", "resultsPerPage": cfg["data"]["nvd_kev_limit"], "startIndex": 0},
        label="KEV-linked CVEs",
    )

    # Respect NVD unauthenticated rate limit (5 req / 30s)
    time.sleep(6.5)

    # 3. NIST NVD (Fixed-window general CVEs)
    sources["nvd_general_cves"] = download_nvd_slice(
        raw_dir / "nvd_general_cves.json",
        params={
            "pubStartDate": cfg["data"]["nvd_pub_start"],
            "pubEndDate": cfg["data"]["nvd_pub_end"],
            "noRejected": "",
            "resultsPerPage": cfg["data"]["nvd_general_limit"],
            "startIndex": 0,
        },
        label="2024-01 to 2024-03 Published CVEs",
    )

    # 4. VCDB validated real-world incidents
    sources["vcdb_validated"] = download_vcdb(raw_dir, limit=cfg["data"]["vcdb_limit"])

    manifest = {
        "project": cfg["project"]["code"],
        "reference_paper_doi": cfg["project"]["reference_paper_doi"],
        "downloaded_at_utc": downloaded_at,
        "data_policy": "100% authentic public datasets; zero fabricated/synthetic text.",
        "sources": sources,
    }
    manifest_path = ROOT_DIR / cfg["data"]["manifest_path"]
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n[+] All real datasets downloaded and manifest written to {manifest_path}")


if __name__ == "__main__":
    main()
