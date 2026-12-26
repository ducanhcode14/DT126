# DT126 — Thiết kế và Đánh giá Hệ thống Báo cáo Sự cố An ninh mạng dựa trên Khoa học An toàn

**Môn học:** An toàn và Bảo mật Hệ thống Thông tin — Khoa Công nghệ Thông tin, Trường Đại học Tài nguyên và Môi trường TP.HCM  
**Sinh viên thực hiện:** Bùi Đức Anh  
**Repository:** https://github.com/ducanhcode14/DT126

---

## 1. Giới thiệu đề tài

Nguyên mẫu **DT126** hiện thực hóa và đánh giá định lượng khung thiết kế Hệ thống Báo cáo Sự cố An ninh mạng (IRS) dựa trên Khoa học An toàn (Swiss Cheese Model) từ bài báo Q1:

> N. Ebert, T. Schaltegger, B. Ambuehl, T. Geppert, A. Trammell, M. Knieps, and V. Zimmermann (2025). *Learning from safety science: designing incident reporting systems in cybersecurity*. **Journal of Cybersecurity**, Vol. 11, No. 1, tyaf019, Oxford University Press. DOI: https://doi.org/10.1093/cybsec/tyaf019

### Các trụ cột kỹ thuật chính
1. **100% Dữ liệu thật công khai có kiểm chứng (`data/manifest.json` + SHA-256):** 3.417 bản ghi từ **Verizon VCDB**, **CISA KEV Catalog**, và **NIST NVD API 2.0** (757 cụm trùng lặp đa nguồn thật KEV ↔ NVD).
2. **Chia tập chống rò rỉ cụm (Zero Cluster Leakage):** `StratifiedGroupKFold` 60/20/20 (Train 2.051 / Val 683 / Test 683), 0 cụm giao nhau, Cramér's V < 0,05 và |SMD| ≤ 0,0518.
3. **Usability & Privacy-by-Design:** Biểu mẫu phân nhánh Swiss Cheese (2–3 trường vs 10 trường Baseline) nâng tỷ lệ hoàn tất thực chứng từ **0,00% → 91,72%**; 5 mẫu Regex ẩn sạch **423/400 mẫu PII/Secret (0,00% rò rỉ dư)**; Tracking Token chỉ lưu băm **HMAC-SHA256** để tra cứu phản hồi kín ẩn danh.
4. **Khử trùng lặp đa nguồn & Auto-Triage cân bằng lớp:** Khóa ngưỡng τ* = 0,56 trên Validation; TF-IDF Only đạt Pairwise F1 = **0,2947**; Hybrid (bỏ phạt lệch năm qua Ablation) đạt Duplicate Recall **49,01%** (Leakage **11,27%**); Auto-Triage đạt Accuracy **98,61%**, Weighted-F1 **0,9826** (`p_Holm = 0,0035`, giảm **94,9%** bỏ sót Critical Incident). Tổng độ trễ xử lý ≈ **3,13 ms/báo cáo** (`< 200 MB RAM`).
5. **Ứng dụng Web Flask tiếng Việt + SQLite 4 bảng:** Đầy đủ `reports`, `dedup_clusters`, `triage_decisions`, `feedback_events` và **7/7 ca kiểm thử Unit, Integration & Security PASS**.

---

## 2. Cấu trúc thư mục dự án

```text
DT126/
├── app.py                                   # Máy chủ Web Flask + REST API tiếng Việt (http://127.0.0.1:5050)
├── requirements.txt                         # Danh sách thư viện Python cần thiết
├── BaoCao_ATBM_DT126_BuiDucAnh.docx         # Báo cáo môn học đầy đủ (44 trang)
├── configs/
│   └── experiment.yaml                      # Cấu hình hạt giống, 5-fold CV và siêu tham số
├── data/
│   ├── manifest.json                        # Dấu vết URL nguồn, giấy phép & mã băm SHA-256
│   ├── irs_dt126.db                         # Cơ sở dữ liệu SQLite 4 bảng
│   ├── raw/                                 # Dữ liệu gốc tải từ VCDB, CISA KEV, NIST NVD API 2.0
│   └── processed/                           # dataset_prepared.json (3.417 bản ghi) & data_quality_report.json
├── src/
│   ├── config.py                            # Đọc cấu hình & đường dẫn
│   ├── db.py                                # Khởi tạo & truy vấn tham số hóa SQLite 4 bảng
│   ├── taxonomy.py                          # Đặc tả 4 nhóm Swiss-Cheese Taxonomy & đo Usability
│   ├── privacy.py                           # 5 mẫu Regex ẩn PII/Secret & HMAC-SHA256 Token
│   ├── deduplication.py                     # Exact Hash, Jaccard, TF-IDF Only & Hybrid De-duplication
│   ├── triage.py                            # Baseline Keyword, LogisticRegression & SGD-SVM cân bằng lớp
│   └── feedback.py                          # Sinh bài học Swiss Cheese & phản hồi kín ẩn danh
├── scripts/
│   ├── download_data.py                     # Tải 100% dữ liệu thật & sinh SHA-256 manifest
│   ├── prepare_dataset.py                   # Chuẩn hóa 3.417 bản ghi & chia cụm chống rò rỉ
│   ├── run_experiments.py                   # Chạy ma trận thực nghiệm chính (3 seeds × 5-fold CV)
│   ├── run_extended_analysis.py             # Chạy phân tích mở rộng (Sweep τ, Ablation, Bootstrap, Top-k)
│   └── generate_report_figures.py           # Sinh trọn bộ biểu đồ & sơ đồ 300 DPI cho báo cáo
├── artifacts/
│   ├── experiment_summary.json              # Tổng hợp kết quả thực nghiệm chính
│   ├── extended_analysis_stats.json         # Số liệu quét ngưỡng τ, Ablation, Bootstrap & Top-k features
│   ├── dedup_raw_runs.csv                   # Kết quả chi tiết từng hạt giống của De-duplication
│   ├── triage_cv_raw_runs.csv               # Kết quả 15 lượt CV (3 seeds × 5-fold) của Auto-Triage
│   ├── chart_*.png                          # 6 biểu đồ tóm tắt nhanh
│   └── figures/                             # Toàn bộ 17 hình ảnh, sơ đồ ERD/Sequence, ảnh chụp Web & biểu đồ trong báo cáo Word
├── templates/
│   └── index.html                           # Giao diện Web báo cáo sự cố & tra cứu phản hồi tiếng Việt
├── tests/
│   ├── test_unit.py                         # Unit tests (PII, Token, CR_emp, Dedup)
│   ├── test_integration.py                  # End-to-end API submit → dedup → feedback lookup
│   └── test_negative.py                     # Security & negative tests (Baseline thiếu trường, 404, SQLi)
└── docs/
    ├── PHIEU_TAI_LAP_TYAF019.md             # Phiếu tái lập bài báo Ebert et al. (2025)
    └── NGUON_GOC_DU_LIEU.md                 # Chi tiết nguồn dữ liệu, giấy phép & mã băm SHA-256
```

---

## 3. Hướng dẫn cài đặt và chạy chương trình

Yêu cầu: **Python 3.10+** (đã kiểm chứng trên Python 3.13.2 / Windows 11).

```powershell
# 1. Clone repository và cài đặt thư viện
git clone https://github.com/ducanhcode14/DT126.git
cd DT126
pip install -r requirements.txt

# 2. (Tùy chọn) Tải mới 100% dữ liệu thật và chuẩn hóa chia tập
python scripts/download_data.py
python scripts/prepare_dataset.py

# 3. Chạy bộ 7 ca kiểm thử tự động (Unit, Integration & Security)
python -m unittest discover -s tests -v

# 4. Chạy thực nghiệm chính, phân tích mở rộng và sinh toàn bộ biểu đồ báo cáo
python scripts/run_experiments.py
python scripts/run_extended_analysis.py
python scripts/generate_report_figures.py

# 5. Khởi chạy giao diện Web tiếng Việt tại http://127.0.0.1:5050
python app.py
```

---

## 4. Tóm tắt kết quả thực nghiệm chính

| Hạng mục đánh giá | Baseline truyền thống | Variant đề xuất (DT126) | Ghi chú kiểm chứng |
| :--- | :---: | :---: | :--- |
| **Usability (CR_emp)** | 0,00% (10 trường) | **91,72%** (TB 2,99 trường) | Trên toàn tập 3.417 bản ghi thật |
| **Privacy (Ẩn hóa PII)** | 100,00% rò rỉ | **0,00% rò rỉ dư** (423/400 mẫu) | Gồm 23 IP thật tự nhiên; trễ 0,168 ms |
| **De-duplication (Test N=683)** | Exact Hash: F1 0,0000 / Leak 22,11% | TF-IDF Only: **F1 0,2947**; Hybrid (bỏ phạt năm): **Recall 49,01% / Leak 11,27%** | Ẩn hoàn toàn mã CVE-ID; khóa τ* = 0,56 trên Val |
| **Auto-Triage (15 lượt CV)** | Keyword: Acc 86,63% / W-F1 0,8893 | **SGD-SVM: Acc 98,61% / W-F1 0,9826**; LogReg: **98,51% / 0,9823** | Paired Bootstrap `p_Holm = 0,0035`; giảm 94,9% FN Critical |
| **Hiệu năng & Kiểm thử** | — | **≈ 3,13 ms/báo cáo**; **199,74 MB RAM** | **7/7 tests PASS** (0,208 giây) |

---

*Attribution Notice: This product uses the NVD API but is not endorsed or certified by the NVD.*
