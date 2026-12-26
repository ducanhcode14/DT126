#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate all 16 synchronized publication-style figures & 3 LaTeX equation PNGs for DT126 slides."""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np

ROOT_DIR = Path(__file__).resolve().parent.parent
STATS_PATH = ROOT_DIR / "artifacts" / "extended_analysis_stats.json"
EXP_PATH = ROOT_DIR / "artifacts" / "experiment_summary.json"
OUT_DIR = ROOT_DIR / "artifacts" / "figures"
OUT_DIR.mkdir(parents=True, exist_ok=True)

stats = json.loads(STATS_PATH.read_text(encoding="utf-8"))
exp = json.loads(EXP_PATH.read_text(encoding="utf-8"))

# Academic matplotlib styling matching the sample slide deck
plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.labelsize": 10,
    "xtick.labelsize": 9,
    "ytick.labelsize": 9,
    "legend.fontsize": 8.8,
    "axes.edgecolor": "#333333",
    "axes.linewidth": 0.9,
    "grid.color": "#cccccc",
    "grid.linestyle": "--",
    "grid.linewidth": 0.6,
    "grid.alpha": 0.55,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "mathtext.fontset": "cm",
})

NAVY = "#16305D"
RED = "#D62828"
BLUE = "#1f77b4"
LIGHT_BLUE = "#aec7e8"
ORANGE = "#ff7f0e"
LIGHT_ORANGE = "#ffbb78"
GREEN = "#2ca02c"
PURPLE = "#9467bd"
CRIMSON = "#d62728"
GRAY = "#7f7f7f"


def draw_box(ax, x, y, w, h, title, body, edge=NAVY, lw=1.2, title_fs=9.5, body_fs=8.0, fill="white"):
    rect = patches.FancyBboxPatch(
        (x, y), w, h,
        boxstyle="round,pad=0.0,rounding_size=0.008",
        linewidth=lw, edgecolor=edge, facecolor=fill
    )
    ax.add_patch(rect)
    cx = x + w / 2.0
    if body:
        ax.text(cx, y + h * 0.72, title, ha="center", va="center",
                fontsize=title_fs, fontweight="bold", color=NAVY)
        ax.text(cx, y + h * 0.32, body, ha="center", va="center",
                fontsize=body_fs, color="#222222", linespacing=1.35)
    else:
        ax.text(cx, y + h / 2.0, title, ha="center", va="center",
                fontsize=title_fs, fontweight="bold", color=NAVY)


def draw_arrow(ax, x1, y1, x2, y2):
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>,head_width=0.22,head_length=0.32", color="#222222", lw=1.1)
    )


# ==============================================================================
# HÌNH 1 (Slide 2): Problem & Safety-Science Framework Flowchart
# ==============================================================================
def make_fig01():
    fig, ax = plt.subplots(figsize=(6.8, 4.9), dpi=300)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Row 1: Two top input boxes
    draw_box(ax, 0.02, 0.80, 0.46, 0.18,
             "Sự cố & Dấu hiệu an ninh mạng",
             "Critical Incident, Near Miss, Lỗ hổng (CVE)\n& Điều kiện tiền đề (Lỗi quy trình / cấu hình)",
             edge="#444444", lw=1.0)
    draw_box(ax, 0.52, 0.80, 0.46, 0.18,
             "Báo cáo thủ công truyền thống",
             "Biểu mẫu cứng nhắc (10 trường bắt buộc)\nThiếu ẩn danh → Ngại báo cáo & Quá tải SOC",
             edge="#444444", lw=1.0)

    draw_arrow(ax, 0.25, 0.80, 0.25, 0.73)
    draw_arrow(ax, 0.75, 0.80, 0.75, 0.73)

    # Row 2: Wide central challenge/transfer box
    draw_box(ax, 0.02, 0.53, 0.96, 0.20,
             "Chuyển giao Khoa học An toàn (Ebert et al., 2025)",
             "• Khung Swiss Cheese Model (Table 1): Chuẩn hóa 4 nhóm sự kiện & nhân tố ẩn\n"
             "• 14 chủ đề thiết kế (Table 2): Miễn trừ trách nhiệm, Dễ dùng, Bảo mật, Phản hồi kín",
             edge=NAVY, lw=1.35)

    for cx in (0.17, 0.50, 0.83):
        draw_arrow(ax, cx, 0.53, cx, 0.46)

    # Row 3: 3 pillar boxes
    draw_box(ax, 0.02, 0.25, 0.30, 0.21,
             "Guided Form & Privacy",
             "2–3 trường tối giản\nẨn hóa PII & Token HMAC\nKhông lưu IP / danh tính",
             edge="#444444", lw=1.0, title_fs=9.0, body_fs=7.6)
    draw_box(ax, 0.35, 0.25, 0.30, 0.21,
             "Hybrid De-duplication",
             "TF-IDF Cosine + Metadata\n(CWE, Vendor, Năm)\nChặn trùng đa nguồn",
             edge="#444444", lw=1.0, title_fs=9.0, body_fs=7.6)
    draw_box(ax, 0.68, 0.25, 0.30, 0.21,
             "Auto-Triage & Feedback",
             "ML phân loại Taxonomy\nĐịnh tuyến CSIRT / SecOps\nPhản hồi khắc phục kín",
             edge="#444444", lw=1.0, title_fs=9.0, body_fs=7.6)

    for cx in (0.17, 0.50, 0.83):
        draw_arrow(ax, cx, 0.25, cx, 0.18)

    # Row 4: Bottom goal box
    draw_box(ax, 0.02, 0.01, 0.96, 0.17,
             "Mục tiêu nguyên mẫu DT126: Tối ưu Trải nghiệm – Bảo mật – Vận hành SOC",
             "Tăng tỷ lệ hoàn tất báo cáo (0% → 91,7%), 0% rò rỉ PII, giảm lặp SOC\nvà nâng cao độ chính xác phân loại Triage trên 100% dữ liệu thật công khai",
             edge=NAVY, lw=1.35)

    plt.subplots_adjust(left=0.01, right=0.99, top=0.99, bottom=0.01)
    fig.savefig(OUT_DIR / "fig01_problem_framework.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 2 (Slide 7 top): Train / Val / Test split across 4 data components
# ==============================================================================
def make_fig02():
    sources = ["CISA_KEV", "NVD_KEV", "VCDB", "NVD_GENERAL"]
    labels = ["CISA KEV", "NIST NVD (KEV)", "VCDB Validated", "NIST NVD (2024)"]
    tr = [stats["split_by_source"][s]["train"] for s in sources]
    va = [stats["split_by_source"][s]["val"] for s in sources]
    te = [stats["split_by_source"][s]["test"] for s in sources]
    totals = [tr[i] + va[i] + te[i] for i in range(4)]

    x = np.arange(4)
    fig, ax = plt.subplots(figsize=(5.9, 2.75), dpi=300)
    w = 0.48
    ax.bar(x, tr, w, label="Train (60%, n=2.051)", color=BLUE)
    ax.bar(x, va, w, bottom=tr, label="Validation (20%, n=683)", color=LIGHT_BLUE)
    ax.bar(x, te, w, bottom=np.array(tr) + np.array(va), label="Test (20%, n=683)", color=LIGHT_ORANGE)

    for i, tot in enumerate(totals):
        ax.text(i, tot + 35, f"{tot:,}".replace(",", "."), ha="center", va="bottom", fontsize=8.5, fontweight="bold", color="#222222")

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.8)
    ax.set_ylabel("Số bản ghi", fontsize=9.2)
    ax.set_title("Phân chia Train / Validation / Test trên 4 tập thành phần", fontsize=10, pad=6)
    ax.set_ylim(0, max(totals) * 1.18)
    ax.grid(axis="y")
    ax.legend(loc="upper right", frameon=True, fontsize=8.2)
    plt.tight_layout()
    fig.savefig(OUT_DIR / "fig02_split_sources.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 3 (Slide 7 bottom): Taxonomy Distribution (%)
# ==============================================================================
def make_fig03():
    taxes = ["LATENT_VULNERABILITY", "CRITICAL_INCIDENT", "PREDISPOSING_CONDITION", "NONCRITICAL_NEAR_MISS"]
    labels = ["Latent\nVulnerability", "Critical\nIncident", "Predisposing\nCondition", "Noncritical\nNear Miss"]
    counts = [sum(stats["split_by_tax"][t].values()) for t in taxes]
    tot = sum(counts)
    pcts = [c / tot * 100.0 for c in counts]

    x = np.arange(4)
    fig, ax = plt.subplots(figsize=(5.9, 2.65), dpi=300)
    bars = ax.bar(x, pcts, width=0.48, color=BLUE)
    for b, p, c in zip(bars, pcts, counts):
        ax.text(b.get_x() + b.get_width() / 2, p + 1.8, f"{p:.2f}%\n(n={c:,})".replace(",", "."),
                ha="center", va="bottom", fontsize=8.0, color="#222222")

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.6)
    ax.set_ylabel("Tỷ lệ bản ghi (%)", fontsize=9.2)
    ax.set_title("Phân bố 4 nhóm Swiss-Cheese Taxonomy trên toàn tập (N = 3.417)", fontsize=10, pad=6)
    ax.set_ylim(0, 98)
    ax.grid(axis="y")
    plt.tight_layout()
    fig.savefig(OUT_DIR / "fig03_taxonomy_dist.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 4 (Slide 8): Split Balance Verification (Cramér's V & |SMD|)
# ==============================================================================
def make_fig04():
    b = stats["balance_stats"]
    fig, axes = plt.subplots(1, 2, figsize=(10.2, 3.35), dpi=300)
    fig.suptitle("Kiểm định cân bằng phân phối giữa Train / Validation / Test (0 cụm trùng lặp)", fontsize=10.5, y=0.98)

    # Panel (a) Cramér's V
    ax = axes[0]
    cats = ["Nguồn dữ liệu\n(Source)", "Cờ trùng lặp\n(Duplicate)", "Mức độ\n(Severity)", "Phân loại\n(Taxonomy)"]
    vals = [b["source"]["cramers_v"], b["is_duplicate"]["cramers_v"], b["severity"]["cramers_v"], b["taxonomy"]["cramers_v"]]
    colors = [BLUE, GREEN, ORANGE, PURPLE]
    bars = ax.bar(np.arange(4), vals, width=0.52, color=colors)
    ax.axhline(0.10, color=CRIMSON, linestyle="--", linewidth=1.1, label="Ngưỡng cân bằng = 0,10")
    for bar, v in zip(bars, vals):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 0.004, f"{v:.4f}", ha="center", va="bottom", fontsize=8.5)
    ax.set_xticks(np.arange(4))
    ax.set_xticklabels(cats, fontsize=8.4)
    ax.set_ylabel("Cramér's V")
    ax.set_ylim(0, 0.13)
    ax.set_title("(a) Cân bằng biến phân loại (Cramér's V)", fontsize=9.8)
    ax.grid(axis="y")
    ax.legend(loc="upper left", frameon=True, fontsize=8.2)

    # Panel (b) |SMD| description length & cluster overlap
    ax = axes[1]
    pairs = ["Train vs Val\n(Độ dài mô tả)", "Train vs Test\n(Độ dài mô tả)", "Trùng cụm\n(Train∩Val∩Test)"]
    svals = [b["desc_len_smd_train_val"], b["desc_len_smd_train_test"], 0.0]
    bars2 = ax.bar(np.arange(3), svals, width=0.45, color=[BLUE, ORANGE, GREEN])
    ax.axhline(0.10, color=CRIMSON, linestyle="--", linewidth=1.1, label="Ngưỡng cân bằng = 0,10")
    lbls2 = [f"{svals[0]:.4f}", f"{svals[1]:.4f}", "0 cụm (0,0%)"]
    for bar, v, lb in zip(bars2, svals, lbls2):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 0.004, lb, ha="center", va="bottom", fontsize=8.5, fontweight="bold" if v == 0 else "normal")
    ax.set_xticks(np.arange(3))
    ax.set_xticklabels(pairs, fontsize=8.6)
    ax.set_ylabel("|SMD| / Tỷ lệ rò rỉ cụm")
    ax.set_ylim(0, 0.13)
    ax.set_title("(b) Cân bằng biến liên tục (|SMD|) & Chống rò rỉ cụm", fontsize=9.8)
    ax.grid(axis="y")
    ax.legend(loc="upper right", frameon=True, fontsize=8.2)

    plt.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(OUT_DIR / "fig04_split_balance.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 5 (Slide 9): Overall Architecture of DT126 Prototype
# ==============================================================================
def make_fig05():
    fig, ax = plt.subplots(figsize=(6.8, 5.2), dpi=300)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Tier 1: Inputs
    draw_box(ax, 0.02, 0.85, 0.46, 0.13,
             "Người báo cáo / Luồng dữ liệu thật",
             "Web Form (Guided vs Baseline)\nhoặc 3 nguồn VCDB, CISA KEV, NIST NVD",
             edge="#444444", lw=1.0, title_fs=8.8, body_fs=7.5)
    draw_box(ax, 0.52, 0.85, 0.46, 0.13,
             "Cấu hình & Khung Swiss Cheese",
             "Taxonomy 4 nhóm (Table 1) & Ngưỡng τ* = 0,56\nkhóa trên tập Validation (0% rò rỉ)",
             edge="#444444", lw=1.0, title_fs=8.8, body_fs=7.5)

    draw_arrow(ax, 0.25, 0.85, 0.25, 0.79)
    draw_arrow(ax, 0.75, 0.85, 0.75, 0.79)

    # Tier 2: Data Minimization & Privacy
    draw_box(ax, 0.02, 0.65, 0.96, 0.14,
             "1. Tối giản dữ liệu & Ẩn hóa PII / Secret (src/privacy.py)",
             "Xóa danh tính trực tiếp (tên, IP, mã NV) • Regex ẩn Email/IPv4/API Key/SĐT/Password\n"
             "Cấp phát Tracking Token ngẫu nhiên & chỉ lưu HMAC-SHA256 vào CSDL",
             edge="#444444", lw=1.05, title_fs=9.0, body_fs=7.6)

    draw_arrow(ax, 0.50, 0.65, 0.50, 0.59)

    # Tier 3: Feature extraction
    draw_box(ax, 0.02, 0.45, 0.96, 0.14,
             "2. Chuẩn hóa văn bản & Trích xuất đặc trưng TF-IDF (Fit trên Train)",
             "Ẩn chuỗi CVE-YYYY-NNNN khi chấm trùng • TF-IDF (1–2 gram, sublinear_tf)\n"
             "Kết hợp tín hiệu Metadata yếu (CWE-ID, Vendor/Product Jaccard, Năm công bố)",
             edge="#444444", lw=1.05, title_fs=9.0, body_fs=7.6)

    draw_arrow(ax, 0.25, 0.45, 0.25, 0.39)
    draw_arrow(ax, 0.75, 0.45, 0.75, 0.39)

    # Tier 4: Dual processing branches
    draw_box(ax, 0.02, 0.24, 0.46, 0.15,
             "3a. Khử trùng lặp Hybrid (deduplication.py)",
             "Top-10 cosine + Metadata boost/penalty\nGộp cụm trùng khi Score ≥ τ* = 0,56",
             edge="#444444", lw=1.0, title_fs=8.0, body_fs=7.5)
    draw_box(ax, 0.52, 0.24, 0.46, 0.15,
             "3b. Phân loại Auto-Triage (triage.py)",
             "LogReg / SGD-SVM cân bằng lớp\nGán mức ưu tiên P1–P3 & kênh CSIRT/SecOps",
             edge="#444444", lw=1.0, title_fs=8.0, body_fs=7.5)

    draw_arrow(ax, 0.25, 0.24, 0.25, 0.18)
    draw_arrow(ax, 0.75, 0.24, 0.75, 0.18)

    # Tier 5: SQLite Persistence & Closed-Loop Feedback
    draw_box(ax, 0.02, 0.01, 0.96, 0.17,
             "4. Lưu trữ SQLite 4 bảng & Phản hồi kín (src/db.py, src/feedback.py)",
             "Bảng: reports | dedup_clusters | triage_decisions | feedback_events\n"
             "Tra cứu ẩn danh qua Tracking Token → Trả về trạng thái, bài học Swiss Cheese & khuyến nghị khắc phục",
             edge=NAVY, lw=1.35, title_fs=9.0, body_fs=7.6)

    plt.subplots_adjust(left=0.01, right=0.99, top=0.99, bottom=0.01)
    fig.savefig(OUT_DIR / "fig05_architecture.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# LATEX EQUATIONS (Slide 10)
# ==============================================================================
def render_eq(latex_str, fname, figsize=(10.5, 0.95), fs=14.5):
    fig, ax = plt.subplots(figsize=figsize, dpi=300)
    ax.axis("off")
    ax.text(0.5, 0.5, latex_str, ha="center", va="center", fontsize=fs, color="#111111")
    plt.subplots_adjust(left=0.01, right=0.99, top=0.98, bottom=0.02)
    fig.savefig(OUT_DIR / fname, dpi=300, transparent=False, facecolor="white")
    plt.close(fig)


def make_equations():
    render_eq(
        r"$\mathrm{Score}(a,b)=\mathrm{clip}_{[0,1]}\!\left(\cos(\mathbf{v}_a,\mathbf{v}_b)+\mathbb{I}[\cos\geq 0.12]\cdot\left(\beta_{\mathrm{cwe}}\,\mathbb{I}_{\mathrm{CWE}}+\beta_{\mathrm{vp}}\,\frac{|V_a\cap V_b|}{|V_a\cup V_b|}\right)-\gamma_{\mathrm{yr}}\,\mathbb{I}[|y_a-y_b|>2]\right)$",
        "eq01_hybrid.png", figsize=(11.5, 0.85), fs=13.0
    )
    render_eq(
        r"$P_{\mathrm{pair}}=\frac{\mathrm{TP}}{\mathrm{TP}+\mathrm{FP}},\qquad R_{\mathrm{pair}}=\frac{\mathrm{TP}}{\mathrm{TP}+\mathrm{FN}},\qquad F_{1,\mathrm{pair}}=\frac{2\,P_{\mathrm{pair}}\,R_{\mathrm{pair}}}{P_{\mathrm{pair}}+R_{\mathrm{pair}}},\qquad \mathrm{Leakage}=\frac{N_{\mathrm{missed}}}{N}$",
        "eq02_metrics.png", figsize=(11.5, 0.85), fs=13.5
    )
    render_eq(
        r"$w_c=\frac{N}{K\cdot N_c},\qquad \mathcal{L}_{\mathrm{Triage}}=-\frac{1}{N}\sum_{i=1}^{N} w_{y_i}\log p_{\theta}(y_i\mid \mathbf{x}_i),\qquad \mathrm{CR}_{\mathrm{emp}}=\frac{1}{N}\sum_{i=1}^{N}\;\mathbb{I}\!\left[\forall f\in \mathcal{F}_{\mathrm{req}}(y_i),\; x_{i,f}=1\right]$",
        "eq03_triage_cr.png", figsize=(11.5, 0.85), fs=13.0
    )


# ==============================================================================
# HÌNH 6 (Slide 14): Trade-off Scatter Plot (False Merge Rate vs Dup Recall)
# ==============================================================================
def make_fig06():
    d = stats["dedup_summary_full"]
    ab_no_yr = next(x for x in stats["ablation_results"] if "Year Penalty = 0" in x["label"])

    pts = [
        ("Baseline Exact Hash", d["Baseline_Exact_Hash"]["fmr_mean"], d["Baseline_Exact_Hash"]["dup_recall_mean"], d["Baseline_Exact_Hash"]["pairwise_f1_mean"], PURPLE, (10, 8), "left"),
        ("Baseline Jaccard", d["Baseline_Jaccard"]["fmr_mean"], d["Baseline_Jaccard"]["dup_recall_mean"], d["Baseline_Jaccard"]["pairwise_f1_mean"], ORANGE, (-10, -24), "right"),
        ("Ablation TF-IDF Only", d["Ablation_TFIDF_Only"]["fmr_mean"], d["Ablation_TFIDF_Only"]["dup_recall_mean"], d["Ablation_TFIDF_Only"]["pairwise_f1_mean"], GREEN, (-12, 16), "right"),
        ("Variant Hybrid (Full)", d["Variant_Hybrid_TFIDF_Meta"]["fmr_mean"], d["Variant_Hybrid_TFIDF_Meta"]["dup_recall_mean"], d["Variant_Hybrid_TFIDF_Meta"]["pairwise_f1_mean"], BLUE, (-6, -34), "center"),
        ("Hybrid (Bỏ phạt lệch năm)", ab_no_yr["false_merge_rate"], ab_no_yr["dup_recall"], ab_no_yr["pairwise_f1"], CRIMSON, (-14, -4), "right"),
    ]

    fig, ax = plt.subplots(figsize=(6.4, 4.4), dpi=300)
    ax.axvline(0.20, color=GRAY, linestyle="--", linewidth=1.1, label="Ngưỡng tham chiếu False Merge Rate (0,20)")

    for name, fmr, rec, f1, col, off, ha in pts:
        ax.scatter(fmr, rec, s=90, color=col, edgecolor="#222222", linewidth=0.8, zorder=5)
        ax.annotate(
            f"{name}\n(F1={f1:.3f})", (fmr, rec), xytext=off, textcoords="offset points",
            fontsize=8.1, color="#1a1a1a", ha=ha,
            fontweight="bold" if ("TF-IDF Only" in name or "Hybrid" in name) else "normal",
            arrowprops=dict(arrowstyle="-", color="#888888", lw=0.7, shrinkA=0, shrinkB=5),
        )

    ax.set_xlabel("False Merge Rate — Tỷ lệ gộp nhầm (Thấp hơn tốt hơn)")
    ax.set_ylabel("Duplicate Detection Recall (Cao hơn tốt hơn)")
    ax.set_title("Đánh đổi giữa False Merge Rate và Duplicate Recall (Test N = 683)", fontsize=10)
    ax.set_xlim(-0.02, 0.305)
    ax.set_ylim(-0.04, 0.56)
    ax.grid(True)
    ax.legend(loc="lower right", frameon=True, fontsize=8.3)
    plt.tight_layout()
    fig.savefig(OUT_DIR / "fig06_dedup_tradeoff.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 7 (Slide 15): 3-Panel Bar Chart for De-duplication
# ==============================================================================
def make_fig07():
    d = stats["dedup_summary_full"]
    keys = ["Baseline_Exact_Hash", "Baseline_Jaccard", "Ablation_TFIDF_Only", "Variant_Hybrid_TFIDF_Meta"]
    short = ["Exact Hash", "Jaccard", "TF-IDF Only", "Hybrid"]

    f1s = [d[k]["pairwise_f1_mean"] for k in keys]
    leaks = [d[k]["leakage_mean"] * 100 for k in keys]
    praucs = [d[k]["pair_pr_auc_mean"] for k in keys]

    fig, axes = plt.subplots(1, 3, figsize=(11.2, 3.35), dpi=300)
    fig.suptitle("So sánh Pairwise F1, Duplicate Leakage Rate và Pair PR-AUC (3 seeds, τ* = 0,56)", fontsize=10.5, y=0.98)

    configs = [
        (axes[0], f1s, BLUE, "(a) Pairwise F1 (↑)", "Pairwise F1", 0.36, "{:.3f}"),
        (axes[1], leaks, ORANGE, "(b) Duplicate Leakage Rate (↓)", "Leakage Rate (%)", 26.5, "{:.2f}%"),
        (axes[2], praucs, GREEN, "(c) Pair PR-AUC (↑)", "PR-AUC", 0.36, "{:.3f}"),
    ]

    for ax, vals, col, title, ylab, ymax, fmt in configs:
        x = np.arange(4)
        bars = ax.bar(x, vals, width=0.52, color=col)
        for bar, v in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width() / 2, v + ymax * 0.025, fmt.format(v),
                    ha="center", va="bottom", fontsize=8.5)
        ax.set_xticks(x)
        ax.set_xticklabels(short, rotation=20, ha="right", fontsize=8.6)
        ax.set_ylabel(ylab)
        ax.set_title(title, fontsize=9.8)
        ax.set_ylim(0, ymax)
        ax.grid(axis="y")

    plt.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(OUT_DIR / "fig07_dedup_multimetric.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 8 (Slide 16): Empirical Form Completion & Field Availability / PII Redaction
# ==============================================================================
def make_fig08():
    us = stats["usability_by_source"]
    fig, axes = plt.subplots(1, 2, figsize=(11.2, 3.65), dpi=300)
    fig.suptitle("Đánh giá thực chứng Tỷ lệ hoàn tất biểu mẫu (Usability) và Độ sẵn có trường dữ liệu thật", fontsize=10.5, y=0.98)

    # Panel (a) Completion Rate by source
    ax = axes[0]
    src_keys = ["CISA_KEV", "NVD_KEV", "NVD_GENERAL", "VCDB"]
    src_lbls = ["CISA KEV\n(n=1.479)", "NVD KEV\n(n=783)", "NVD 2024\n(n=492)", "VCDB\n(n=663)", "TỔNG THỂ\n(N=3.417)"]
    base_rates = [us[k]["baseline_rate"] * 100 for k in src_keys] + [exp["usability"]["baseline_completion_rate"] * 100]
    var_rates = [us[k]["variant_rate"] * 100 for k in src_keys] + [exp["usability"]["variant_completion_rate"] * 100]

    x = np.arange(5)
    w = 0.36
    b1 = ax.bar(x - w / 2, base_rates, w, label="Baseline (10 trường cứng nhắc)", color=ORANGE)
    b2 = ax.bar(x + w / 2, var_rates, w, label="Variant Swiss-Cheese (TB 2,99 trường)", color=BLUE)
    for bar, v in zip(b1, base_rates):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 2.0, f"{v:.1f}%", ha="center", va="bottom", fontsize=7.8)
    for bar, v in zip(b2, var_rates):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 2.0, f"{v:.1f}%", ha="center", va="bottom", fontsize=8.0, fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels(src_lbls, fontsize=8.2)
    ax.set_ylabel("Tỷ lệ hoàn tất biểu mẫu (%)")
    ax.set_title("(a) Tỷ lệ hoàn tất biểu mẫu trên từng nguồn dữ liệu", fontsize=9.8)
    ax.set_ylim(0, 146)
    ax.grid(axis="y")
    ax.legend(loc="upper center", ncol=1, frameon=True, fontsize=7.6)

    # Panel (b) Availability of 10 Baseline Mandatory Fields
    ax = axes[1]
    fa = stats["field_avail"]
    f_items = sorted(fa.items(), key=lambda kv: kv[1])
    f_names = [k.replace("has_", "") for k, _ in f_items]
    f_vals = [v * 100 for _, v in f_items]
    cols = [CRIMSON if v < 50 else (ORANGE if v < 90 else GREEN) for v in f_vals]
    y = np.arange(len(f_names))
    bars = ax.barh(y, f_vals, height=0.62, color=cols)
    for bar, v in zip(bars, f_vals):
        ax.text(min(v + 2.0, 102), bar.get_y() + bar.get_height() / 2, f"{v:.1f}%", va="center", ha="left", fontsize=8.0)
    ax.set_yticks(y)
    ax.set_yticklabels(f_names, fontsize=8.4)
    ax.set_xlabel("Tỷ lệ bản ghi có sẵn trường thông tin (%)")
    ax.set_title("(b) Độ sẵn có của 10 trường bắt buộc Baseline (N = 3.417)", fontsize=9.8)
    ax.set_xlim(0, 116)
    ax.grid(axis="x")

    plt.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(OUT_DIR / "fig08_usability_privacy.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 9 (Slide 17): Threshold Sweep (τ = 0.36 -> 0.70)
# ==============================================================================
def make_fig09():
    sw = stats["sweep_results"]
    ts = [x["t"] for x in sw["test_hybrid"]]

    fig, axes = plt.subplots(1, 3, figsize=(11.4, 3.4), dpi=300)
    fig.suptitle("Ảnh hưởng của ngưỡng tương đồng τ đến hiệu năng De-duplication trên tập Test (3 seeds)", fontsize=10.5, y=0.98)

    series = [
        ("Variant Hybrid (TF-IDF + Meta)", sw["test_hybrid"], BLUE, "o"),
        ("Ablation TF-IDF Only", sw["test_tfidf"], GREEN, "s"),
        ("Baseline Jaccard", sw["test_jaccard"], ORANGE, "^"),
    ]

    # (a) Pairwise F1
    ax = axes[0]
    for lbl, data, col, mk in series:
        ax.plot(ts, [x["f1"] for x in data], marker=mk, linewidth=1.7, markersize=5, color=col, label=lbl)
    ax.axvline(0.56, color=CRIMSON, linestyle="--", linewidth=1.0, label="Ngưỡng khóa Val (τ* = 0,56)")
    ax.set_title("(a) Pairwise F1 theo τ", fontsize=9.6)
    ax.set_xlabel("Ngưỡng tương đồng τ")
    ax.set_ylabel("Pairwise F1")
    ax.set_ylim(0.10, 0.36)
    ax.grid(True)

    # (b) Duplicate Detection Recall
    ax = axes[1]
    for lbl, data, col, mk in series:
        ax.plot(ts, [x["recall"] * 100 for x in data], marker=mk, linewidth=1.7, markersize=5, color=col)
    ax.axvline(0.56, color=CRIMSON, linestyle="--", linewidth=1.0)
    ax.set_title("(b) Duplicate Detection Recall theo τ", fontsize=9.6)
    ax.set_xlabel("Ngưỡng tương đồng τ")
    ax.set_ylabel("Duplicate Recall (%)")
    ax.set_ylim(0, 62)
    ax.grid(True)

    # (c) False Merge Rate
    ax = axes[2]
    for lbl, data, col, mk in series:
        ax.plot(ts, [x["fmr"] * 100 for x in data], marker=mk, linewidth=1.7, markersize=5, color=col)
    ax.axvline(0.56, color=CRIMSON, linestyle="--", linewidth=1.0)
    ax.set_title("(c) False Merge Rate theo τ (↓)", fontsize=9.6)
    ax.set_xlabel("Ngưỡng tương đồng τ")
    ax.set_ylabel("False Merge Rate (%)")
    ax.set_ylim(0, 42)
    ax.grid(True)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=4, frameon=True, fontsize=8.4, bbox_to_anchor=(0.5, 0.01))
    plt.tight_layout(rect=[0, 0.11, 1, 0.93])
    fig.savefig(OUT_DIR / "fig09_threshold_sweep.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 10 (Slide 18): Ablation Study of Hybrid De-duplication
# ==============================================================================
def make_fig10():
    ab = stats["ablation_results"]
    # Order cleanly matching sample style (full model at top)
    labels = [
        "Thuần TF-IDF (Bỏ Metadata)",
        "Bỏ phạt lệch năm (Year=0)",
        "Bỏ cộng điểm Vendor/Product",
        "Hybrid đầy đủ (Cấu hình gốc)",
        "Bỏ cộng điểm CWE-ID",
        "Chỉ TF-IDF + Phạt lệch năm",
    ]
    order_idx = [5, 1, 2, 0, 3, 4]
    f1s = [ab[i]["pairwise_f1"] for i in order_idx]
    recs = [ab[i]["dup_recall"] * 100 for i in order_idx]

    y = np.arange(len(labels))
    fig, axes = plt.subplots(1, 2, figsize=(11.2, 3.6), dpi=300, sharey=True)
    fig.suptitle("Kết quả Ablation Study các thành phần Metadata trong Hybrid De-duplication (τ* = 0,56; 3 seeds)", fontsize=10.3, y=0.98)

    ax = axes[0]
    bars1 = ax.barh(y, f1s, height=0.56, color=BLUE)
    for bar, v in zip(bars1, f1s):
        ax.text(v + 0.006, bar.get_y() + bar.get_height() / 2, f"{v:.4f}", va="center", ha="left", fontsize=8.4)
    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=8.8)
    ax.invert_yaxis()
    ax.set_xlabel("Pairwise F1")
    ax.set_title("(a) Pairwise F1 (↑)", fontsize=9.8)
    ax.set_xlim(0, 0.36)
    ax.grid(axis="x")

    ax = axes[1]
    bars2 = ax.barh(y, recs, height=0.56, color=ORANGE)
    for bar, v in zip(bars2, recs):
        ax.text(v + 1.0, bar.get_y() + bar.get_height() / 2, f"{v:.2f}%", va="center", ha="left", fontsize=8.4)
    ax.set_xlabel("Duplicate Detection Recall (%)")
    ax.set_title("(b) Duplicate Detection Recall (↑)", fontsize=9.8)
    ax.set_xlim(0, 60)
    ax.grid(axis="x")

    plt.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(OUT_DIR / "fig10_ablation.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 11 (Slide 19): Confusion Matrices for 3 Triage Models (Held-out Test N=683)
# ==============================================================================
def make_fig11():
    short_cls = ["Latent\nVuln", "Critical\nInc", "Predisp.\nCond", "Near\nMiss"]
    models = [
        ("Baseline_Keyword", "Baseline Keyword\nAcc=87,9% | W-F1=0,902"),
        ("Variant_LogReg", "Variant LogisticRegression\nAcc=98,2% | W-F1=0,979"),
        ("Variant_SGD_SVM", "Variant SGD-SVM\nAcc=98,1% | W-F1=0,976"),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(7.6, 3.3), dpi=300)
    fig.suptitle("Confusion Matrix của 3 mô hình Auto-Triage trên tập Test (N = 683)", fontsize=10.2, y=0.98)

    for ax, (key, title) in zip(axes, models):
        cm = np.array(stats["triage_cm"][key], dtype=int)
        row_sums = cm.sum(axis=1, keepdims=True)
        norm = np.divide(cm, np.maximum(row_sums, 1))
        ax.imshow(norm, cmap="Blues", vmin=0, vmax=1.0)
        for i in range(4):
            for j in range(4):
                val = cm[i, j]
                pct = norm[i, j] * 100
                color = "white" if norm[i, j] > 0.55 else "#1a1a1a"
                txt = f"{val}\n({pct:.0f}%)" if val > 0 else "0"
                ax.text(j, i, txt, ha="center", va="center", fontsize=7.2, color=color, fontweight="bold" if i == j and val > 0 else "normal")
        ax.set_xticks(range(4))
        ax.set_xticklabels(short_cls, fontsize=7.2)
        ax.set_yticks(range(4))
        ax.set_yticklabels(short_cls if ax is axes[0] else [], fontsize=7.2)
        ax.set_title(title, fontsize=8.3, pad=5)
        ax.set_xlabel("Predicted", fontsize=8.0)
        if ax is axes[0]:
            ax.set_ylabel("Actual", fontsize=8.0)

    plt.tight_layout(rect=[0, 0, 1, 0.91])
    fig.savefig(OUT_DIR / "fig11_confusion_matrices.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 12 (Slide 20): Paired Bootstrap 95% CI & Holm-Bonferroni Forest Plot
# ==============================================================================
def make_fig12():
    st = stats["stat_tests"]
    fig, ax = plt.subplots(figsize=(9.2, 3.85), dpi=300)

    y = np.arange(len(st))
    ax.axvline(0.0, color=CRIMSON, linestyle="--", linewidth=1.1)

    for i, item in enumerate(st):
        sig = item["p_holm"] < 0.05
        col = BLUE if sig else GRAY
        diff = item["diff"]
        lo = diff - item["ci_low"]
        hi = item["ci_high"] - diff
        ax.errorbar(diff, i, xerr=[[lo], [hi]], fmt="o", color=col, ecolor=col, elinewidth=1.6, capsize=3.5, markersize=5.5)
        ax.text(item["ci_high"] + 0.006, i, f"{diff:+.4f} (p_holm = {item['p_holm']:.4f})",
                va="center", ha="left", fontsize=8.4, color="#1a1a1a", fontweight="bold" if sig else "normal")

    ax.set_yticks(y)
    ax.set_yticklabels([x["comparison"] for x in st], fontsize=8.8)
    ax.invert_yaxis()
    ax.set_xlabel("Chênh lệch hiệu năng Δ (Paired Bootstrap 95% CI, n = 2.000; 15 lượt CV)")
    ax.set_title("Paired Bootstrap 95% CI và hiệu chỉnh Holm-Bonferroni cho Auto-Triage (3 seeds × 5-fold CV)", fontsize=10.2)
    ax.set_xlim(-0.04, 0.275)
    ax.grid(True)
    plt.tight_layout()
    fig.savefig(OUT_DIR / "fig12_bootstrap_forest.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 13 (Slide 21): Multi-Seed & Multi-Metric Robustness (2x2 Grouped Bar)
# ==============================================================================
def make_fig13():
    cv = stats["triage_cv_by_seed"]
    seeds = ["42", "123", "999"]
    models = [
        ("Baseline_Keyword", "Baseline Keyword", ORANGE),
        ("Variant_LogReg", "Variant LogReg", BLUE),
        ("Variant_SGD_SVM", "Variant SGD-SVM", GREEN),
    ]
    metrics = [
        ("accuracy", "Accuracy (5-fold CV)", (0.75, 1.04)),
        ("weighted_f1", "Weighted-F1 (5-fold CV)", (0.75, 1.04)),
        ("macro_f1", "Macro-F1 (5-fold CV)", (0.0, 0.72)),
        ("macro_pr_auc", "Macro PR-AUC (5-fold CV)", (0.0, 0.76)),
    ]

    fig, axes = plt.subplots(2, 2, figsize=(9.4, 4.15), dpi=300)
    fig.suptitle("Kiểm chứng độ bền 3 mô hình Auto-Triage qua 3 Seed (42, 123, 999) × 5-Fold Group CV", fontsize=10.4, y=0.98)

    x = np.arange(3)
    w = 0.25
    for ax, (mkey, mtitle, ylim) in zip(axes.flat, metrics):
        for j, (mod_k, mod_lbl, col) in enumerate(models):
            vals = [cv[mod_k][s][mkey] for s in seeds]
            bars = ax.bar(x + (j - 1) * w, vals, w, label=mod_lbl, color=col)
            for bar, v in zip(bars, vals):
                if v > 0:
                    ax.text(bar.get_x() + bar.get_width() / 2, v + (ylim[1] - ylim[0]) * 0.025, f"{v:.3f}",
                            ha="center", va="bottom", fontsize=7.0, rotation=0)
        ax.set_xticks(x)
        ax.set_xticklabels([f"Seed {s}" for s in seeds], fontsize=8.4)
        ax.set_title(mtitle, fontsize=9.3)
        ax.set_ylim(*ylim)
        ax.grid(axis="y")

    handles, labels = axes[0, 0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=3, frameon=True, fontsize=8.6, bbox_to_anchor=(0.5, 0.01))
    plt.tight_layout(rect=[0, 0.08, 1, 0.94])
    fig.savefig(OUT_DIR / "fig13_triage_multiseed.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 14 (Slide 22): Post-hoc Interpretability & Dedup Error Analysis
# ==============================================================================
def make_fig14():
    fig, axes = plt.subplots(1, 2, figsize=(11.2, 3.65), dpi=300)
    fig.suptitle("Giải thích hậu kiểm đặc trưng Triage và Phân tích lỗi De-duplication trên tập Test", fontsize=10.4, y=0.98)

    # Panel (a): Top TF-IDF feature weights from LogisticRegression across main classes
    ax = axes[0]
    tf = stats["triage_top_features"]
    selected = [
        ("vulnerability (Latent)", tf["LATENT_VULNERABILITY"][0]["weight"], BLUE),
        ("error (Predisposing)", tf["PREDISPOSING_CONDITION"][1]["weight"], ORANGE),
        ("misuse (Predisposing)", tf["PREDISPOSING_CONDITION"][5]["weight"], ORANGE),
        ("cwe (Latent)", tf["LATENT_VULNERABILITY"][1]["weight"], BLUE),
        ("hacking (Critical)", tf["CRITICAL_INCIDENT"][0]["weight"], CRIMSON),
        ("cve (Latent)", tf["LATENT_VULNERABILITY"][2]["weight"], BLUE),
        ("malware (Critical)", tf["CRITICAL_INCIDENT"][1]["weight"], CRIMSON),
        ("stolen (Critical)", tf["CRITICAL_INCIDENT"][5]["weight"], CRIMSON),
    ]
    selected.sort(key=lambda x: x[1], reverse=True)
    y = np.arange(len(selected))
    bars = ax.barh(y, [s[1] for s in selected], height=0.58, color=[s[2] for s in selected])
    for bar, (_, w_val, _) in zip(bars, selected):
        ax.text(w_val + 0.06, bar.get_y() + bar.get_height() / 2, f"{w_val:.2f}", va="center", ha="left", fontsize=8.2)
    ax.set_yticks(y)
    ax.set_yticklabels([s[0] for s in selected], fontsize=8.3)
    ax.invert_yaxis()
    ax.set_xlabel("Trọng số hồi quy dương (LogisticRegression)")
    ax.set_title("(a) Top đặc trưng TF-IDF phân biệt các lớp Taxonomy", fontsize=9.6)
    ax.set_xlim(0, 3.6)
    ax.grid(axis="x")

    # Panel (b): Sample False Merges vs False Splits similarity distribution
    ax = axes[1]
    fms = exp["error_analysis"]["sample_false_merges"][:6]
    fss = exp["error_analysis"]["sample_false_splits"][:6]
    err_lbls = [x["report_id"].replace("NVD_GENERAL-", "NVD-").replace("KEV-", "KEV-") for x in fms] + \
               [x["report_id"].replace("NVD_KEV-", "NVD-") for x in fss]
    err_vals = [x["similarity"] for x in fms] + [x["best_similarity"] for x in fss]
    err_cols = [CRIMSON] * len(fms) + [ORANGE] * len(fss)

    x = np.arange(len(err_lbls))
    bars2 = ax.bar(x, err_vals, width=0.62, color=err_cols)
    ax.axhline(0.56, color=NAVY, linestyle="--", linewidth=1.1, label="Ngưỡng khóa τ* = 0,56")
    for bar, v in zip(bars2, err_vals):
        ax.text(bar.get_x() + bar.get_width() / 2, v + 0.025, f"{v:.2f}", ha="center", va="bottom", fontsize=7.2)

    # Custom legend patches
    p_fm = patches.Patch(color=CRIMSON, label="False Merge (Gộp nhầm, sim ≥ 0,56)")
    p_fs = patches.Patch(color=ORANGE, label="False Split (Tách nhầm, sim < 0,56)")
    l_th = plt.Line2D([0], [0], color=NAVY, linestyle="--", lw=1.1, label="Ngưỡng τ* = 0,56")
    ax.legend(handles=[p_fm, p_fs, l_th], loc="upper right", frameon=True, fontsize=7.6)

    ax.set_xticks(x)
    ax.set_xticklabels(err_lbls, rotation=38, ha="right", fontsize=7.2)
    ax.set_ylabel("Điểm tương đồng Hybrid")
    ax.set_title("(b) Điểm tương đồng các mẫu lỗi False Merge & False Split", fontsize=9.6)
    ax.set_ylim(0, 1.25)
    ax.grid(axis="y")

    plt.tight_layout(rect=[0, 0, 1, 0.93])
    fig.savefig(OUT_DIR / "fig14_interpret_errors.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 15 (Slide 23 left): 14 Themes from Ebert et al. (2025) Table A2 & DT126 Coverage
# ==============================================================================
def make_fig15():
    # Exact counts from docs/PHIEU_TAI_LAP_TYAF019.md (Table A2, n=37)
    themes = [
        ("Impunity (Miễn trừ)", 28, True),
        ("Competence (Năng lực)", 27, False),
        ("Case-based learning", 19, True),
        ("Standardization", 19, True),
        ("Feedback (Phản hồi)", 18, True),
        ("Management support", 18, False),
        ("Ease of use (Dễ dùng)", 15, True),
        ("Confidentiality (Bảo mật)", 13, True),
        ("Integration (Tích hợp)", 12, True),
        ("Shared ownership", 9, False),
        ("System-orientation", 9, True),
        ("Speed & adaptivity", 8, True),
        ("Voluntariness", 8, True),
        ("Independence", 6, False),
    ]
    fig, ax = plt.subplots(figsize=(5.7, 3.7), dpi=300)
    y = np.arange(len(themes))
    vals = [t[1] for t in themes]
    cols = [BLUE if t[2] else "#b0bec5" for t in themes]
    bars = ax.barh(y, vals, height=0.68, color=cols)
    for bar, v in zip(bars, vals):
        ax.text(v + 0.5, bar.get_y() + bar.get_height() / 2, f"{v}/37", va="center", ha="left", fontsize=7.5)
    ax.set_yticks(y)
    ax.set_yticklabels([t[0] for t in themes], fontsize=7.8)
    ax.invert_yaxis()
    ax.set_xlabel("Số tài liệu đề cập trong Ebert et al. (2025) (n = 37)")
    ax.set_title("14 chủ đề thiết kế (Table A2) & Phạm vi hiện thực hóa DT126", fontsize=9.2)
    ax.set_xlim(0, 33)
    ax.grid(axis="x")
    p1 = patches.Patch(color=BLUE, label="Hiện thực hóa kỹ thuật trong DT126 (10/14)")
    p2 = patches.Patch(color="#b0bec5", label="Yếu tố quản trị / tổ chức (4/14)")
    ax.legend(handles=[p1, p2], loc="lower right", frameon=True, fontsize=7.3)
    plt.tight_layout()
    fig.savefig(OUT_DIR / "fig15_paper_themes.png", dpi=300)
    plt.close(fig)


# ==============================================================================
# HÌNH 16 (Slide 23 right): Processing Latency per Report (Log Scale)
# ==============================================================================
def make_fig16():
    d = exp["deduplication"]
    t = exp["triage"]
    p = exp["privacy"]

    items = [
        ("Triage\nKeyword", t["Baseline_Keyword"]["avg_triage_latency_ms_mean"], ORANGE),
        ("Dedup\nExact Hash", d["Baseline_Exact_Hash"]["latency_per_report_ms_mean"], PURPLE),
        ("Privacy\nRedaction", p["avg_redaction_latency_ms"], GREEN),
        ("Triage\nSGD-SVM", t["Variant_SGD_SVM"]["avg_triage_latency_ms_mean"], BLUE),
        ("Triage\nLogReg", t["Variant_LogReg"]["avg_triage_latency_ms_mean"], BLUE),
        ("Dedup\nJaccard", d["Baseline_Jaccard"]["latency_per_report_ms_mean"], ORANGE),
        ("Dedup\nTF-IDF", d["Ablation_TFIDF_Only"]["latency_per_report_ms_mean"], GREEN),
        ("Dedup\nHybrid", d["Variant_Hybrid_TFIDF_Meta"]["latency_per_report_ms_mean"], CRIMSON),
    ]

    fig, ax = plt.subplots(figsize=(5.7, 3.7), dpi=300)
    x = np.arange(len(items))
    vals = [it[1] for it in items]
    cols = [it[2] for it in items]
    bars = ax.bar(x, vals, width=0.58, color=cols)
    ax.set_yscale("log")
    for bar, v in zip(bars, vals):
        lbl = f"{v:.3f}ms" if v < 0.05 else f"{v:.2f}ms"
        ax.text(bar.get_x() + bar.get_width() / 2, v * 1.25, lbl, ha="center", va="bottom", fontsize=7.2)

    ax.set_xticks(x)
    ax.set_xticklabels([it[0] for it in items], fontsize=7.6)
    ax.set_ylabel("Độ trễ trung bình / báo cáo (ms, thang log)")
    ax.set_title("Thời gian xử lý thực tế các mô-đun DT126 (Thang log)", fontsize=9.4)
    ax.set_ylim(0.001, 12.0)
    ax.grid(axis="y", which="both", alpha=0.45)
    plt.tight_layout()
    fig.savefig(OUT_DIR / "fig16_runtime_log.png", dpi=300)
    plt.close(fig)


if __name__ == "__main__":
    make_fig01()
    make_fig02()
    make_fig03()
    make_fig04()
    make_fig05()
    make_equations()
    make_fig06()
    make_fig07()
    make_fig08()
    make_fig09()
    make_fig10()
    make_fig11()
    make_fig12()
    make_fig13()
    make_fig14()
    make_fig15()
    make_fig16()
    print("Generated all 16 charts + 3 equation images in:", OUT_DIR)
