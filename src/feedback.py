#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Closed-Loop Feedback & Case-Based Learning Generator (Ebert et al., 2025).
"""

from typing import Dict


SWISS_CHEESE_LEARNING = {
    "CRITICAL_INCIDENT": "Các lớp phòng thủ đã không ngăn được sự cố. Cần cô lập tài sản bị ảnh hưởng, bảo toàn chứng cứ và rà soát lại kiểm soát truy cập/giám sát.",
    "NONCRITICAL_NEAR_MISS": "Lớp bảo vệ hoặc sự cảnh giác của nhân sự đã chặn đứng leo thang (hoặc tác động không đáng kể). Ghi nhận cơ chế kiểm soát hiệu quả và chia sẻ bài học không quy trách nhiệm.",
    "LATENT_VULNERABILITY": "Đã phát hiện điểm yếu kỹ thuật trong lớp phòng thủ Swiss Cheese. Ưu tiên vá lỗi hoặc áp dụng biện pháp giảm thiểu bù đắp theo khuyến nghị CISA/NVD.",
    "PREDISPOSING_CONDITION": "Phát hiện bất cập hệ thống/quy trình (ví dụ: khó sử dụng hoặc xung đột chính sách). Cần xử lý tận gốc điều kiện quản trị và vận hành.",
}


def build_feedback_event(
    taxonomy_category: str,
    is_duplicate: bool,
    canonical_report_id: str,
    recommended_action: str = "",
) -> Dict:
    status = "Đã khử trùng & Liên kết cụm" if is_duplicate else "Đã phân loại & Xếp hàng xử lý"
    learning = SWISS_CHEESE_LEARNING.get(taxonomy_category, SWISS_CHEESE_LEARNING["NONCRITICAL_NEAR_MISS"])
    if is_duplicate:
        learning = f"Đã gộp vào cụm sự cố sẵn có ({canonical_report_id}). {learning}"
    action = (recommended_action or "").strip() or "Thực hiện theo danh mục kiểm tra ứng cứu sự cố CSIRT của tổ chức."
    return {
        "status": status,
        "learning_summary": learning,
        "recommended_action": action,
    }
