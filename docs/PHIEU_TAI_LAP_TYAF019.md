# PHIẾU TÁI LẬP BÀI BÁO NỀN (BƯỚC 1 — ĐỀ TÀI DT126)

## 1. Thông tin định danh bài báo
* **Tiêu đề:** *Learning from safety science: designing incident reporting systems in cybersecurity*
* **Tác giả:** Nico Ebert, Thierry Schaltegger, Benjamin Ambuehl, Tim Geppert, Ariane Trammell, Melanie Knieps, Verena Zimmermann
* **Tạp chí:** *Journal of Cybersecurity* (Oxford University Press), Vol. 11, Issue 1, 2025, `tyaf019` (ISSN 2057-2093 / 2057-2085)
* **Mốc phản biện:** Received 23 Jan 2025; Revised 24 Jun 2025; Accepted 30 Jul 2025
* **Giấy phép:** Open Access (CC BY 4.0)
* **Link DOI chính thức:** https://doi.org/10.1093/cybsec/tyaf019

## 2. Trích xuất Phương pháp, Dữ liệu, Metric & Khung đề xuất
* **Bài toán:** Báo cáo sự cố thủ công trong an ninh mạng còn thiếu đồng bộ, gặp vấn đề thiếu báo cáo (*underreporting*), thiếu kênh chuẩn, mơ hồ về sự kiện cần báo cáo, báo cáo thừa sự kiện không liên quan (*overreporting*) và thiếu phản hồi (*feedback*).
* **Phương pháp:** Tổng quan hệ thống (*review-of-reviews*) theo PRISMA trên 4 CSDL (WoS `n=289`, Scopus `n=1367`, IEEE `n=370`, ACM `n=27`; tổng `n=2053`, loại `142` trùng, sàng lọc `1911`, đánh giá toàn văn `49`, loại `24`, bổ sung `12` từ snowballing → **`37` toàn văn** từ 1996–2023 gồm 33 bài y tế, 4 bài hàng không và 2 sách), kết hợp phân tích chủ đề (*thematic analysis*) theo Braun & Clarke trên MaxQDA.
* **Dữ liệu bài báo gốc:** 37 tài liệu học thuật toàn văn (không có tập dữ liệu sự cố thực nghiệm hay mã nguồn).
* **Metric bài báo gốc:** Tần suất xuất hiện 14 chủ đề thiết kế trên 37 tài liệu (Table A2, tr. 13): *Impunity* (28/37), *Competence* (27/37), *Case-based learning* (19/37), *Standardization* (19/37), *Feedback* (18/37), *Management support* (18/37), *Ease of use* (15/37), *Confidentiality* (13/37), *Integration* (12/37), *Shared ownership* (9/37), *System-orientation* (9/37), *Speed and adaptivity* (8/37), *Voluntariness* (8/37), *Independence* (6/37).
* **Khung đề xuất:**
  1. Thích ứng *Swiss Cheese Model* sang an ninh mạng theo thuật ngữ NIST SP 800-30 / 800-137 / 800-150 (Fig. 1).
  2. Taxonomy báo cáo 5 nhóm / 8 thực thể (Table 1): *Threat actor*, *Threat source*, *Threat event* (*Marginal incident*, *Near miss*, *Critical incident*), *Latent factors* (*Vulnerability*, *Predisposing condition*), *Adverse impact*.
  3. Kiến trúc đa kênh báo cáo & vòng phản hồi (*Feedback*) (Fig. 2, Fig. 4).

## 3. Hạn chế của bài báo & Điểm tái lập/mở rộng trong DT126 (>= 5 điểm)
1. **Thiếu bằng chứng thực nghiệm trong an ninh mạng (tr. 11):** Bài báo mới chuyển giao lý thuyết tương tự từ safety science, chưa có kiểm chứng định lượng trên dữ liệu an ninh mạng. → *DT126 hiện thực hóa thành nguyên mẫu chạy trên dữ liệu thật VCDB + CISA KEV + NIST NVD.*
2. **Thiên lệch chọn lọc & loại trừ gray literature (tr. 11):** Loại tài liệu kỹ thuật (như NASA) nên một số lĩnh vực bị thiếu đại diện và gán mã chủ đề mang tính chủ quan. → *DT126 đối chiếu bằng dữ liệu báo cáo thực tế công khai.*
3. **Thiếu chuẩn hóa schema dữ liệu triển khai (tr. 11):** Định nghĩa *near miss* phụ thuộc ngữ cảnh và chưa có đặc tả trường dữ liệu hay CSDL. → *DT126 chuyển hóa Table 1 thành schema SQLite và biểu mẫu phân nhánh.*
4. **Chưa kiểm chứng khả năng dự báo của sự kiện phi nghiêm trọng (tr. 11–12):** Chưa rõ *noncritical events* và *latent factors* có là *leading indicators* hay không. → *DT126 xây dựng bộ phân loại triage và thống kê tương quan phân bố nhóm taxonomy.*
5. **Xung đột Confidentiality vs Case-based learning (tr. 12):** Cần giữ bí mật để tránh lộ lỗ hổng/danh tính nhưng vẫn cần đủ ngữ cảnh để học hỏi. → *DT126 triển khai Data Minimization + PII/Secret Redaction + Tracking Token ẩn danh (không lưu IP).*
6. **Chưa có pipeline De-duplication & Triage định lượng (tr. 9):** Chỉ gợi ý ý tưởng dùng ML/LLM lọc báo cáo mà chưa có thuật toán khử trùng lặp hay metric *completion rate, triage time, duplicate rate*. → *DT126 cài đặt và đánh giá Baseline vs Biến thể Hybrid qua 3 seeds & 5-fold CV.*

## 4. Bảng ánh xạ Bài báo gốc <-> Nguyên mẫu DT126
| Thành phần trong `10.1093/cybsec/tyaf019` | Hiện thực hóa trong mã nguồn DT126 |
| :--- | :--- |
| Table 1: Swiss Cheese Taxonomy | `src/taxonomy.py`, `src/db.py` (cột `taxonomy_category`, `threat_actor`, `threat_source`, `adverse_impact`) |
| Table 2: Ease of use & Standardization | `templates/report_form.html` (Guided Form phân nhánh ít trường bắt buộc vs Baseline form 14 trường) |
| Table 2: Confidentiality & Impunity | `src/privacy.py` (Data Minimization, PII/Secret Redaction, HMAC/SHA-256 token, no-IP logging) |
| Table 2 & tr. 9: Speed, Adaptivity & Triage | `src/deduplication.py` (Hybrid TF-IDF + Metadata) & `src/triage.py` (Auto-triage & Priority) |
| Table 2 & Fig. 2/4: Feedback & Case-based learning | `src/feedback.py` & `templates/feedback_lookup.html` (Tra cứu ẩn danh & khuyến nghị khắc phục) |
