# NGUỒN GỐC DỮ LIỆU THẬT CÔNG KHAI & CÁCH SỬ DỤNG TRONG ĐỒ ÁN DT126

Tài liệu này mô tả chính xác **dữ liệu lấy ở đâu, tải phần nào về, giấy phép là gì, và sử dụng vào phần nào** trong nguyên mẫu `D:\ATBM\dt126_real` cũng như trong báo cáo Word. Toàn bộ hệ thống **không sử dụng dữ liệu ảo tự bịa**.

---

## 1. Nguồn 1: VERIS Community Database (VCDB)
* **Đơn vị phát hành:** Verizon RISK Team
* **Link nguồn chính thức:** https://github.com/vz-risk/VCDB
* **Phần tải về (`scripts/download_data.py`):**
  * File giấy phép gốc: `LICENSE.txt`
  * Kho dữ liệu sự cố đã kiểm định (*validated incident JSONs*): thư mục `data/json/validated/` (tải bằng `git clone --depth 1 --filter=blob:none --sparse` và trích xuất có kiểm soát một tập cố định theo thứ tự từ điển tên file, lưu kèm **Git Commit SHA** và **SHA-256** vào `data/manifest.json`).
* **Các trường trích xuất từ mỗi file JSON VCDB:**
  * `incident_id`, `summary`, `notes`, `timeline.incident.year`, `actor` (External/Internal/Partner), `action` (Hacking/Malware/Social/Misuse/Error/Physical), `asset.assets`, `attribute` (Confidentiality/Integrity/Availability), `impact`, `reference`.
* **Cách sử dụng trong bài & ánh xạ vào Taxonomy (Ebert et al., 2025 - Table 1):**
  1. **Critical Incident:** Các vụ việc VCDB có `attribute.confidentiality.data_disclosure == "Yes"` hoặc tác động toàn vẹn/sẵn sàng đã xảy ra.
  2. **Near Miss:** Các vụ việc VCDB có `data_disclosure` là `"No"` hoặc `"Potentially"`, hoặc hành vi tấn công bị chặn/không thành công mà không xác nhận thất thoát dữ liệu.
  3. **Predisposing Condition / Marginal Incident:** Các vụ việc xuất phát từ lỗi nội bộ/quy trình (`action.error` hoặc `action.misuse`) chưa gây rò rỉ dữ liệu nghiêm trọng.
  4. Dùng để đánh giá **Triage Classification**, **Data Minimization / PII Redaction** (trích xuất và kiểm tra thực thể nhạy cảm/tham chiếu trong mô tả), và **Empirical Schema Completeness** (so tỷ lệ bản ghi thật đáp ứng đủ 14 trường của Baseline Form so với 4 trường của Variant Form).

---

## 2. Nguồn 2: CISA Known Exploited Vulnerabilities (KEV) Catalog
* **Đơn vị phát hành:** Cybersecurity and Infrastructure Security Agency (CISA — Chính phủ Hoa Kỳ)
* **Link trang chủ:** https://www.cisa.gov/known-exploited-vulnerabilities-catalog
* **Link tải trực tiếp (JSON Feed):** https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
* **Giấy phép / Điều khoản:** Public Domain tại Hoa Kỳ (17 U.S.C. § 105); không dùng logo CISA để ngụ ý bảo chứng.
* **Phần tải về:** Toàn bộ file `known_exploited_vulnerabilities.json` (lưu `catalogVersion`, `dateReleased`, `count` và SHA-256 trong `data/manifest.json`).
* **Các trường trích xuất:** `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `shortDescription`, `requiredAction`, `knownRansomwareCampaignUse`, `cwes`.
* **Cách sử dụng trong bài:**
  1. Ánh xạ vào nhánh **Latent Factors → Vulnerability** (Table 1) với mức ưu tiên cao (*P1/P2* khi đã bị khai thác ngoài thực tế).
  2. Dùng trường `requiredAction` thật từ CISA để sinh **nội dung phản hồi khắc phục thực tế** trong **Closed-loop Feedback** (`src/feedback.py`).
  3. Kết hợp với NIST NVD theo cùng `cveID` để tạo **cặp báo cáo trùng lặp đa nguồn thật 100%** (xem Mục 3).

---

## 3. Nguồn 3: NIST National Vulnerability Database (NVD) API 2.0
* **Đơn vị phát hành:** National Institute of Standards and Technology (NIST — Bộ Thương mại Hoa Kỳ)
* **Link tài liệu / Data Feeds:** https://nvd.nist.gov/vuln/data-feeds
* **Link API chính thức:** https://services.nvd.nist.gov/rest/json/cves/2.0
* **Điều khoản sử dụng:** https://nvd.nist.gov/developers/terms-of-use (Public Domain theo 15 U.S.C. § 105; tuân thủ thông báo: *"This product uses the NVD API but is not endorsed or certified by the NVD."*).
* **Phần tải về (`scripts/download_data.py`):**
  1. **Tập KEV-linked từ NVD:** Truy vấn `?hasKev&resultsPerPage=800&startIndex=0` để lấy mô tả chuẩn NVD cho các CVE có trong CISA KEV.
  2. **Tập CVE phổ thông cố định theo thời gian:** Truy vấn `?pubStartDate=2024-01-01T00:00:00.000Z&pubEndDate=2024-03-01T00:00:00.000Z&noRejected&resultsPerPage=500&startIndex=0` (cửa sổ cố định 60 ngày, dưới giới hạn 120 ngày của NVD API) để có thêm các bản ghi lỗ hổng nền không nằm trong KEV.
* **Cách sử dụng trong bài (Điểm sáng phương pháp luận):**
  * **Tạo Ground Truth De-duplication THẬT 100% không cần dữ liệu ảo:**
    * Cùng một lỗ hổng `CVE-XXXX-YYYY` xuất hiện ở **2 nguồn độc lập**: một mô tả ngắn gọn từ **CISA KEV** (`vulnerabilityName + shortDescription`) và một mô tả kỹ thuật từ **NIST NVD** (`descriptions`). Hai bản ghi có văn phong/từ vựng khác nhau nhưng cùng `cluster_id = CVE-XXXX-YYYY` → tạo thành **cặp báo cáo trùng lặp thật** để chấm *Duplicate Detection Recall/Precision/F1/Leakage Rate*!
    * Các CVE khác nhau (khác `CVE-ID`) hoặc có độ tương đồng ngữ cảnh theo cùng `CWE-ID` giúp kiểm thử chính xác ngưỡng *False Merge* (gộp nhầm hai lỗ hổng khác nhau) và *False Split* (tách nhầm cùng một lỗ hổng).
  * **Ngăn rò rỉ Train-Test:** Khi chia tập bằng `GroupKFold` / group-aware split theo `cluster_id` (`CVE-ID` hoặc `incident_id`), cặp KEV + NVD của cùng một CVE không bao giờ bị tách nửa vào `train`, nửa vào `test`.

---

## 4. Nguồn tài liệu khoa học tham chiếu kèm theo (Không có arXiv)
* **Bài báo nền chính:** Ebert et al. (2025), *Journal of Cybersecurity*, https://doi.org/10.1093/cybsec/tyaf019
* **Ngưỡng báo cáo NIS/NIS2:** Schmitz-Berndt (2023), *Journal of Cybersecurity*, https://doi.org/10.1093/cybsec/tyad009
* **Triage lỗ hổng theo ngữ cảnh:** Hore et al. (2023), *IEEE TDSC*, https://doi.org/10.1109/TDSC.2022.3152164
* **Automated Cyber Security Data Triage:** Zhong et al. (2019), *IEEE Systems Journal*, https://doi.org/10.1109/JSYST.2018.2828832
* **Duplicate Report Detection:** Ben Messaoud et al. (2022/2023), *IEEE Transactions on Reliability*, https://doi.org/10.1109/TR.2022.3193645
* **Severity-based Incident Triage:** Sadlek et al. (2024/2025), *Journal of Information Security and Applications*, https://doi.org/10.1016/j.jisa.2024.103956
