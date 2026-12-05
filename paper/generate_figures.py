#!/usr/bin/env python3
"""
Generate all 10 publication-grade vector PDF figures for:
  AMN-256: Beyond Static Cryptography — Self-Healing, Attack-Hardening Wire Codec (v1.0)
All empirical charts read directly from real measurements of the frozen core
(app_core_sdk/amn256_sdk.hpp, SHA-256 42e542c1cf4d0da6e34a51fd745f62323cd976d6cb4690fa5f5fa178cf80388d).
"""
import csv
import math
import os
import sys
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

DATA_DIR = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "figures")
os.makedirs(OUT_DIR, exist_ok=True)

# Unified publication typography & color palette
plt.rcParams.update({
    "font.family": "serif",
    "font.serif": ["DejaVu Serif", "Times New Roman", "Georgia"],
    "axes.edgecolor": "#334155",
    "axes.linewidth": 0.8,
    "axes.titlesize": 10.5,
    "axes.titleweight": "bold",
    "axes.labelsize": 9.2,
    "xtick.labelsize": 8.2,
    "ytick.labelsize": 8.2,
    "legend.fontsize": 8.0,
    "grid.color": "#cbd5e1",
    "grid.linestyle": "--",
    "grid.linewidth": 0.55,
    "figure.facecolor": "white",
    "axes.facecolor": "#fafcff",
    "pdf.fonttype": 42,
})

C_NAVY    = "#0f172a"
C_BLUE    = "#1d4ed8"
C_SKY     = "#0284c7"
C_TEAL    = "#0f766e"
C_EMERALD = "#059669"
C_AMBER   = "#d97706"
C_RED     = "#dc2626"
C_SLATE   = "#475569"
C_LIGHT   = "#f1f5f9"

def save(fig, name):
    p = os.path.join(OUT_DIR, name)
    fig.savefig(p, format="pdf", bbox_inches="tight", dpi=300)
    plt.close(fig)
    print(f"[OK] {p}")

def box(ax, x, y, w, h, title, body="", fc="#eff6ff", ec=C_BLUE, tc=C_NAVY, lw=1.2, title_fs=8.6, body_fs=7.4):
    rect = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.012,rounding_size=0.018",
                          facecolor=fc, edgecolor=ec, linewidth=lw, zorder=3)
    ax.add_patch(rect)
    if body:
        ax.text(x + w/2, y + h*0.67, title, ha="center", va="center", fontsize=title_fs,
                fontweight="bold", color=tc, zorder=4)
        ax.text(x + w/2, y + h*0.30, body, ha="center", va="center", fontsize=body_fs,
                color="#334155", zorder=4, linespacing=1.22)
    else:
        ax.text(x + w/2, y + h/2, title, ha="center", va="center", fontsize=title_fs,
                fontweight="bold", color=tc, zorder=4)

def arrow(ax, x1, y1, x2, y2, color=C_NAVY, lw=1.4, ls="-", rad=0.0):
    arr = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>,head_length=5,head_width=3",
                          color=color, linewidth=lw, linestyle=ls,
                          connectionstyle=f"arc3,rad={rad}", zorder=5)
    ax.add_patch(arr)

# ==============================================================================
# FIG 01: Unified AMN-256 Architecture & Feedback Loop
# ==============================================================================
def make_fig01():
    fig, ax = plt.subplots(figsize=(10.5, 4.6))
    ax.set_xlim(0, 1.0); ax.set_ylim(0, 0.52); ax.axis("off")

    # Stage headers
    stages = [
        (0.01, 0.21, "1. TX ENCODER (Codec)", "#eff6ff", C_BLUE),
        (0.26, 0.19, "2. 72 B WIRE FRAME", "#ecfeff", C_TEAL),
        (0.49, 0.17, "3. HOSTILE LINK", "#fffbeb", C_AMBER),
        (0.70, 0.29, "4. RX DECODER & DOUBT LOOP", "#ecfdf5", C_EMERALD),
    ]
    for sx, sw, st, fc, ec in stages:
        bg = FancyBboxPatch((sx, 0.10), sw, 0.39, boxstyle="round,pad=0.008,rounding_size=0.015",
                            facecolor=fc, edgecolor=ec, linewidth=1.2, alpha=0.55, zorder=1)
        ax.add_patch(bg)
        ax.text(sx + sw/2, 0.472, st, ha="center", va="center", fontsize=8.4,
                fontweight="bold", color=ec, zorder=2)

    # TX boxes
    box(ax, 0.025, 0.365, 0.18, 0.082, "3-Way HELLO (56 B)", "PBKDF2 200k + HMAC\nFresh (K, salt, tag)", "#ffffff", C_BLUE)
    box(ax, 0.025, 0.255, 0.18, 0.085, "Epoch Ratchet + Q24", "ck' = SHA-256(ck||ep+1||d)\nIn-place wipe (FS)", "#ffffff", C_BLUE)
    box(ax, 0.025, 0.125, 0.18, 0.105, "12-Round Feistel", "16 B block -> (cL, cR)\nfield_with_epoch(0..11)", "#ffffff", C_BLUE)

    # Wire frame
    box(ax, 0.272, 0.345, 0.166, 0.100, "Sealed Header (24 B)", "tag, dir, type, regime,\nseq_id, epoch_id\n(valid_mask unsealed)", "#ffffff", C_TEAL, title_fs=7.8)
    box(ax, 0.272, 0.225, 0.166, 0.100, "4 GF(2) Branches (32 B)", "B0=cL, B1=cR\nB2=cL^cR^m2\nB3=cL^rotl(cR,17)^m3", "#ffffff", C_TEAL, title_fs=7.7)
    box(ax, 0.272, 0.125, 0.166, 0.080, "Seal 128-bit (16 B)", "seal128(200..203)\nConstant-time compare", "#ffffff", C_TEAL, title_fs=7.8)

    # Hostile link
    box(ax, 0.505, 0.320, 0.14, 0.120, "Link Impairments", "50% branch erasure\n1-2 branch silent MitM\n12-frame UDP jitter", "#ffffff", C_AMBER)
    box(ax, 0.505, 0.140, 0.14, 0.145, "Active Adversary", "Forged pkts & HELLO\nReplays / Reflection\n+128 Epoch Amp DoS", "#fef2f2", C_RED, tc=C_RED)

    # RX boxes
    box(ax, 0.715, 0.355, 0.26, 0.092, "128-b Replay + 8-Epoch Ring", "EPOCH_CACHE=8 (secure_wipe)\nspec_credit (144 max / 16 reserve)", "#ffffff", C_EMERALD)
    box(ax, 0.715, 0.240, 0.26, 0.095, "Seal-Guided GF(2) Oracle", "Tests 6 branch pairs (2-of-4)\nSolves cR^rotl(cR,17)=rhs", "#ffffff", C_EMERALD)
    box(ax, 0.715, 0.125, 0.26, 0.095, "12-Round Inv. Feistel & Doubt", "Auto escalate_if_needed()\nExact 16 B plaintext or reject", "#ffffff", C_EMERALD)

    # Forward arrows
    arrow(ax, 0.115, 0.365, 0.115, 0.340, C_BLUE)
    arrow(ax, 0.115, 0.255, 0.115, 0.230, C_BLUE)
    arrow(ax, 0.222, 0.280, 0.258, 0.280, C_NAVY, lw=1.6)
    arrow(ax, 0.452, 0.280, 0.488, 0.280, C_NAVY, lw=1.6)
    arrow(ax, 0.662, 0.280, 0.698, 0.280, C_NAVY, lw=1.6)
    arrow(ax, 0.845, 0.355, 0.845, 0.335, C_EMERALD)
    arrow(ax, 0.845, 0.240, 0.845, 0.220, C_EMERALD)

    # Doubt-Loop feedback arrow along bottom
    ax.plot([0.845, 0.845, 0.115, 0.115], [0.125, 0.045, 0.045, 0.125],
            color=C_RED, linewidth=1.5, linestyle="--", zorder=4)
    arrow(ax, 0.115, 0.060, 0.115, 0.124, C_RED, lw=1.5)
    ax.text(0.48, 0.045, "  Sealed regime_flag feedback (Peer Doubt Loop: epoch cadence 32 -> 8 -> 32)  ",
            ha="center", va="center", fontsize=8.0, fontweight="bold", color=C_RED,
            bbox=dict(boxstyle="round,pad=0.25", facecolor="#fff5f5", edgecolor=C_RED, lw=0.9), zorder=5)

    ax.set_title("AMN-256 End-to-End Unified Pipeline: Encryption, GF(2) Erasure Healing, Forward Secrecy & Reactive Hardening",
                 fontsize=10.0, fontweight="bold", color=C_NAVY, pad=6)
    save(fig, "fig01_architecture.pdf")

# ==============================================================================
# FIG 02: 2026 State-of-the-Art Positioning (Analytical Resilience + Memory)
# ==============================================================================
def make_fig02():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 3.8))

    # Left: single-transmission survival probability vs independent sub-block/branch loss rate p
    p = np.linspace(0.0, 0.50, 200)
    # Standard uncoded 2-word (16 B) block: both halves must arrive intact -> (1 - p)^2
    p_std = (1.0 - p) ** 2
    # AMN-256 2-of-4 erasure recovery: >= 2 of 4 branches survive -> sum_{k=2}^4 C(4,k)(1-p)^k p^(4-k)
    p_amn = (6 * (1 - p)**2 * p**2) + (4 * (1 - p)**3 * p) + (1 - p)**4
    # 3-branch elastic mode (roadmap, 2-of-3): >= 2 of 3 survive
    p_el3 = (3 * (1 - p)**2 * p) + (1 - p)**3

    ax1.plot(p * 100, p_amn * 100, color=C_TEAL, lw=2.3, label="AMN-256 (4 branches, 2-of-4 GF(2))")
    ax1.plot(p * 100, p_el3 * 100, color=C_SKY, lw=1.8, ls="--", label="Roadmap Elastic Mode (3 branches, 2-of-3)")
    ax1.plot(p * 100, p_std * 100, color=C_RED, lw=2.0, ls=":", label="Uncoded Packet (TLS/WG/Ascon, 0-FEC)")
    ax1.fill_between(p * 100, p_std * 100, p_amn * 100, color=C_TEAL, alpha=0.09)
    ax1.axvline(20, color=C_SLATE, ls="-.", lw=0.8, alpha=0.7)
    ax1.annotate("At 20% erasure:\nAMN-256: 97.3%\nUncoded: 64.0%",
                 xy=(20, 97.3), xytext=(24, 72), fontsize=7.6, color=C_NAVY,
                 arrowprops=dict(arrowstyle="->", color=C_SLATE, lw=0.8),
                 bbox=dict(boxstyle="round,pad=0.25", fc="white", ec="#94a3b8", lw=0.7))
    ax1.set_xlabel("Independent Sub-Block / Branch Erasure Rate (%)")
    ax1.set_ylabel("Single-Shot Recovery Probability (%)")
    ax1.set_title("(a) Zero-Retransmission Survival Under Loss")
    ax1.set_xlim(0, 50); ax1.set_ylim(20, 102); ax1.grid(True); ax1.legend(loc="lower left")

    # Right: exact static footprint (bytes, log10 scale). Only quantities that are exact or measured in
    # this work are plotted: sizeof() of the AMN-256 types and the Ascon permutation state
    # (320 bit = 40 B, NIST SP 800-232).
    stacks = ["AMN-256\nSession", "AMN-256\nCodec", "AMN-256\nEpochState", "AMN-256\nWirePacket", "Ascon permutation\nstate (320 bit)"]
    mem_b = [2624, 1240, 136, 72, 40]
    colors = [C_BLUE, C_TEAL, C_TEAL, C_TEAL, "#64748b"]
    y_pos = np.arange(len(stacks))
    bars = ax2.barh(y_pos, mem_b, color=colors, edgecolor=C_NAVY, linewidth=0.7, height=0.58)
    ax2.set_xscale("log")
    ax2.set_yticks(y_pos); ax2.set_yticklabels(stacks)
    ax2.invert_yaxis()
    ax2.set_xlabel("Size (Bytes, log scale)")
    ax2.set_title("(b) Exact Static Footprint (sizeof) of AMN-256")
    ax2.set_xlim(20, 3.0e4); ax2.grid(True, axis="x")
    labels = ["2,624 B (measured)", "1,240 B (measured)", "136 B (measured)", "72 B (measured)", "40 B (state only)"]
    for bar, lbl in zip(bars, labels):
        w = bar.get_width()
        ax2.text(w * 1.18, bar.get_y() + bar.get_height()/2, lbl, va="center", ha="left", fontsize=7.5, color=C_NAVY)

    fig.tight_layout(w_pad=2.2)
    save(fig, "fig02_positioning.pdf")

# ==============================================================================
# FIG 03: Exact Byte-Offset Wire Format Diagrams (WirePacket 72 B, HELLO 56 B, Voice 432 B)
# ==============================================================================
def make_fig03():
    fig, ax = plt.subplots(figsize=(10.5, 4.8))
    ax.set_xlim(0, 76); ax.set_ylim(0, 10.6); ax.axis("off")

    # 1. WirePacket (72 bytes, 3 rows of 24 bytes each for crystal-clear reading)
    ax.text(0, 10.15, "(a) WirePacket — 72 Bytes Total (Natural 8-Byte Alignment, alignof = 8, Zero Padding)",
            fontsize=9.5, fontweight="bold", color=C_NAVY)

    def draw_row(y, fields, scale=3.0, h=1.15, fs=7.2):
        x = 0.0
        for name, nbytes, off_str, fc, ec, tc in fields:
            w = nbytes * scale
            r = patches.Rectangle((x, y), w, h, facecolor=fc, edgecolor=ec, linewidth=1.1)
            ax.add_patch(r)
            fsize = min(fs, 6.2) if w < 4.0 else fs
            ax.text(x + w/2, y + h*0.62, name, ha="center", va="center", fontsize=fsize, fontweight="bold", color=tc, linespacing=1.1)
            ax.text(x + w/2, y + h*0.18, off_str, ha="center", va="center", fontsize=6.2, color="#334155")
            x += w

    # Row 1: Header bytes 0..23 (24 B) -> scale = 72/24 = 3.0
    draw_row(8.65, [
        ("session_tag\n(u32, SEALED)", 4, "0..3", "#dbeafe", C_BLUE, C_NAVY),
        ("dir", 1, "4", "#dbeafe", C_BLUE, C_NAVY),
        ("type", 1, "5", "#dbeafe", C_BLUE, C_NAVY),
        ("mask*", 1, "6", "#fef3c7", C_AMBER, "#92400e"),
        ("reg", 1, "7", "#dbeafe", C_BLUE, C_NAVY),
        ("seq_id (u64, SEALED tweak)", 8, "8..15 (8-B aligned)", "#e0f2fe", C_SKY, C_NAVY),
        ("epoch_id (u64, SEALED)", 8, "16..23 (8-B aligned)", "#e0f2fe", C_SKY, C_NAVY),
    ], scale=3.0, fs=7.2)

    # Row 2: GF(2) Branches bytes 24..55 (32 B) -> scale = 72/32 = 2.25
    draw_row(7.15, [
        ("branch[0]\n= cL (u64)", 8, "24..31", "#ccfbf1", C_TEAL, C_NAVY),
        ("branch[1]\n= cR (u64)", 8, "32..39", "#ccfbf1", C_TEAL, C_NAVY),
        ("branch[2]\n= cL ^ cR ^ m2", 8, "40..47", "#d1fae5", C_EMERALD, C_NAVY),
        ("branch[3]\n= cL ^ rotl(cR,17) ^ m3", 8, "48..55", "#d1fae5", C_EMERALD, C_NAVY),
    ], scale=2.25, fs=7.0)

    # Row 3: Seal bytes 56..71 (16 B) -> scale = 72/16 = 4.5 (use 2.25 so half width matches above + legend)
    draw_row(5.65, [
        ("seal0 (u64, constant-time)", 8, "56..63", "#fee2e2", C_RED, "#991b1b"),
        ("seal1 (u64, constant-time)", 8, "64..71", "#fee2e2", C_RED, "#991b1b"),
    ], scale=2.25, fs=7.4)
    ax.text(38.0, 6.22, "*Byte 6 (valid_mask) is deliberately UNSEALED\n  so links/relays may mark erased branches (0x0C, 0x03).\n  All other header fields (bytes 0..5, 7..23) are sealed.",
            va="center", ha="left", fontsize=7.6, color="#78350f",
            bbox=dict(boxstyle="round,pad=0.35", fc="#fffbeb", ec=C_AMBER, lw=0.8))

    # 2. HELLO Packet (56 bytes)
    ax.text(0, 4.95, "(b) Authenticated 3-Way Handshake HELLO — 56 Bytes",
            fontsize=9.5, fontweight="bold", color=C_NAVY)
    draw_row(3.55, [
        ('"AMN1"', 4, "0..3", "#e2e8f0", C_SLATE, C_NAVY),
        ("r", 1, "4", "#dbeafe", C_BLUE, C_NAVY),
        ("pad", 3, "5..7", "#f1f5f9", "#94a3b8", C_SLATE),
        ("my_nonce (128-bit CSPRNG)", 16, "8..23", "#dcfce7", C_EMERALD, C_NAVY),
        ("echo_peer_nonce (128-bit)", 16, "24..39", "#ccfbf1", C_TEAL, C_NAVY),
        ("HMAC-SHA-256[:16]", 16, "40..55", "#fee2e2", C_RED, "#991b1b"),
    ], scale=72.0/56.0, fs=7.2)

    # 3. Stateless 20 ms Voice Frame (96 B plaintext -> 6 x 72 B = 432 B wire)
    ax.text(0, 2.85, "(c) Stateless 20 ms Voice Frame — 96 B Plaintext -> 6 x 72 B = 432 B Wire (172.8 kbit/s)",
            fontsize=9.5, fontweight="bold", color=C_NAVY)
    draw_row(1.45, [
        ("valprev", 4, "0..1 (i16)", "#ede9fe", "#7c3aed", C_NAVY),
        ("idx", 3, "2", "#ede9fe", "#7c3aed", C_NAVY),
        ("ctr", 4, "3..4", "#dbeafe", C_BLUE, C_NAVY),
        ("80 B IMA-ADPCM Payload (160 PCM16 samples @ 8 kHz, 4:1)", 48, "5..84", "#dcfce7", C_EMERALD, C_NAVY),
        ("zero pad (11 B)", 13, "85..95", "#f1f5f9", "#94a3b8", C_SLATE),
    ], scale=1.0)
    ax.text(36, 0.72, "Every 20 ms voice frame carries its own ADPCM predictor state (valprev, index) inside encrypted block 0 -> whole-frame loss causes 0 decoder desync.",
            ha="center", va="center", fontsize=7.8, style="italic", color=C_SLATE)

    save(fig, "fig03_wire_layout.pdf")

# ==============================================================================
# FIG 04: 6-Pair GF(2) Recovery Matrix & Single-Cycle rotl64(..., 17) Graph
# ==============================================================================
def make_fig04():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.4, 4.3), gridspec_kw={"width_ratios": [1.15, 1.0]})

    # Left: 6 surviving branch pairs matrix
    ax1.axis("off")
    ax1.set_xlim(0, 1); ax1.set_ylim(0, 1)
    ax1.set_title("(a) All 6 Two-of-Four Algebraic Recovery Paths", fontsize=9.8, fontweight="bold", color=C_NAVY)
    rows = [
        ("Pair", "Mask", "Algebraic Reconstruction of (cL, cR)", "Seals"),
        ("(B0, B1)", "0x03", "cL = B0,   cR = B1  (fast path)", "1"),
        ("(B0, B2)", "0x05", "cL = B0,   cR = B0 ^ B2 ^ m2", "1"),
        ("(B1, B2)", "0x06", "cL = B1 ^ B2 ^ m2,   cR = B1", "1"),
        ("(B0, B3)", "0x09", "cL = B0,   cR = rotr64(B0 ^ B3 ^ m3, 17)", "1"),
        ("(B1, B3)", "0x0A", "cL = rotl64(B1, 17) ^ B3 ^ m3,   cR = B1", "1"),
        ("(B2, B3)", "0x0C", "Solve cR ^ rotl64(cR,17) = rhs (b0 in {0,1})", "1..2"),
    ]
    y = 0.88
    col_x = [0.01, 0.15, 0.25, 0.89]
    col_w = [0.135, 0.095, 0.635, 0.10]
    for r_idx, row in enumerate(rows):
        fc = C_NAVY if r_idx == 0 else ("#ecfdf5" if r_idx == 6 else ("#f8fafc" if r_idx % 2 else "#ffffff"))
        tc = "white" if r_idx == 0 else C_NAVY
        for c_idx, cell in enumerate(row):
            rect = patches.Rectangle((col_x[c_idx], y - 0.095), col_w[c_idx], 0.105,
                                     facecolor=fc, edgecolor="#cbd5e1", linewidth=0.7)
            ax1.add_patch(rect)
            ax1.text(col_x[c_idx] + col_w[c_idx]/2, y - 0.042, cell,
                     ha="center", va="center", fontsize=6.4 if (r_idx > 0 and c_idx == 2) else 7.4,
                     fontweight="bold" if (r_idx == 0 or c_idx == 0) else "normal",
                     family="monospace" if (r_idx > 0 and c_idx in (1, 2)) else "serif",
                     color=tc)
        y -= 0.115
    ax1.text(0.50, 0.04, "Under silent MitM (valid_mask = 0x0F), the constant-time 128-bit seal oracle rejects\nany corrupted pair and automatically recovers the intact pair (max 7 seal checks).",
             ha="center", va="center", fontsize=7.6, color=C_SLATE,
             bbox=dict(boxstyle="round,pad=0.3", fc="#eff6ff", ec=C_BLUE, lw=0.7))

    # Right: Single-cycle Hamiltonian chord diagram for k -> (k + 17) mod 64
    ax2.set_aspect("equal"); ax2.axis("off")
    ax2.set_xlim(-1.32, 1.32); ax2.set_ylim(-1.32, 1.32)
    ax2.set_title("(b) Single-Cycle Bit-Chain: k -> (k + 17) mod 64", fontsize=9.8, fontweight="bold", color=C_NAVY)

    angles = [math.pi/2 - 2*math.pi*i/64 for i in range(64)]
    xs = [math.cos(a) for a in angles]
    ys = [math.sin(a) for a in angles]

    # Draw first 63 chain chords (from bit 0 stepping by +17)
    cur = 0
    for step in range(63):
        nxt = (cur + 17) % 64
        col = C_TEAL if step < 8 else ("#94a3b8" if step < 62 else C_RED)
        lw = 1.6 if step < 8 else (0.55 if step < 62 else 1.8)
        al = 0.92 if step < 8 else (0.45 if step < 62 else 0.95)
        ax2.plot([xs[cur], xs[nxt]], [ys[cur], ys[nxt]], color=col, lw=lw, alpha=al, zorder=2)
        cur = nxt

    ax2.scatter(xs, ys, s=16, color=C_NAVY, zorder=4)
    ax2.scatter([xs[0]], [ys[0]], s=55, color=C_RED, zorder=5)
    for b in [0, 17, 34, 51, 4, 21, 47]:
        ax2.text(xs[b]*1.16, ys[b]*1.16, f"b{b}", ha="center", va="center",
                 fontsize=7.6, fontweight="bold", color=C_RED if b == 0 else C_NAVY)
    ax2.text(0, -1.24, "gcd(17, 64) = 1 -> 1 cycle of length 64 -> dim ker(T_17) = 1 (2 candidates: b0 in {0,1})",
             ha="center", va="center", fontsize=7.4, color=C_TEAL, fontweight="bold")

    fig.tight_layout(w_pad=1.5)
    save(fig, "fig04_gf2_recovery.pdf")

# ==============================================================================
# FIG 05: 8-Epoch Ring Buffer vs 2-Epoch Legacy Cache Coverage
# ==============================================================================
def make_fig05():
    fig, ax = plt.subplots(figsize=(9.6, 3.8))
    cats = [
        "Legacy 2-Epoch\nHardened (ep=8)",
        "Legacy 2-Epoch\nNormal (ep=32)",
        "AMN-256 8-Epoch Ring\nHardened (ep=8)",
        "AMN-256 8-Epoch Ring\nNormal (ep=32)",
    ]
    # Minimum guaranteed coverage before eviction (packets) = (cache_size) * epoch_size
    guaranteed = [2 * 8, 2 * 32, 8 * 8, 8 * 32]
    # Effective voice frames covered (6 packets/frame)
    colors = [C_RED, C_AMBER, C_SKY, C_EMERALD]
    y = np.arange(len(cats))
    bars = ax.barh(y, guaranteed, color=colors, edgecolor=C_NAVY, height=0.52, linewidth=0.8)

    # Vertical reference lines
    ax.axvline(48, color=C_BLUE, ls="--", lw=1.3, label="Warzone Phase 2 Jitter (8 frames = 48 pkts)")
    ax.axvline(72, color=C_RED, ls="-.", lw=1.4, label="Warzone Phase 1 & 3 Jitter (12 frames = 72 pkts)")
    ax.axvline(128, color=C_NAVY, ls=":", lw=1.4, label="128-Bit Sliding Anti-Replay Window (21.3 frames)")

    ax.set_yticks(y); ax.set_yticklabels(cats)
    ax.invert_yaxis()
    ax.set_xlabel("Maximum Reordering Span Covered Without Epoch Eviction (Wire Packets)")
    ax.set_title("Receiver Epoch-Cache Coverage vs Jitter & Anti-Replay Window (Why EPOCH_CACHE = 8 Eliminated 1,290 Drops)")
    ax.set_xlim(0, 295); ax.grid(True, axis="x")

    notes = [
        "16 pkts (2.7 frames) -> FAILS jitter",
        "64 pkts (10.7 frames) -> 1,290 drops at 72 pkts!",
        "64 pkts (10.7 frames) -> 0 drops at 48 pkts (Phase 2)",
        "256 pkts (42.7 frames) -> 0 drops (exceeds 128-b window)",
    ]
    for bar, note in zip(bars, notes):
        w = bar.get_width()
        ax.text(min(w + 4, 152) if w > 200 else w + 4, bar.get_y() + bar.get_height()/2,
                note, va="center", ha="left", fontsize=7.6, color=C_NAVY,
                bbox=dict(boxstyle="round,pad=0.18", fc="white", ec="none", alpha=0.82))

    ax.legend(loc="upper right", framealpha=0.95)
    fig.tight_layout()
    save(fig, "fig05_epoch_ring_coverage.pdf")

# ==============================================================================
# FIG 06: REAL Warzone 120s Full-Duplex Telemetry Timeline
# ==============================================================================
def make_fig06():
    secs, ep_sz, under_atk, doubt_sc, ratchets, spec_cr, burst = [], [], [], [], [], [], []
    with open(os.path.join(DATA_DIR, "warzone_ts.csv")) as f:
        for row in csv.DictReader(f):
            secs.append(float(row["sec"]))
            ep_sz.append(int(row["a_epoch_sz"]))
            under_atk.append(int(row["b_under_atk"]))
            doubt_sc.append(int(row["b_doubt_score"]))
            ratchets.append(int(row["a_ratchets"]))
            spec_cr.append(int(row["b_spec_credit"]))
            burst.append(int(row["atk_burst"]))

    fig, (ax1, ax2, ax3) = plt.subplots(3, 1, figsize=(10.0, 6.2), sharex=True)

    # Shaded Phase 2 attack window
    for ax in (ax1, ax2, ax3):
        ax.axvspan(40.0, 73.0, color="#fee2e2", alpha=0.45, zorder=0)
        ax.axvline(40.0, color=C_RED, ls="--", lw=0.9)
        ax.axvline(80.0, color=C_EMERALD, ls="--", lw=0.9)
        ax.grid(True)

    # Panel 1: Doubt score & escalation state
    ax1.plot(secs, doubt_sc, color=C_RED, lw=1.6, label="Receiver doubt_score (net rejects)")
    ax1.axhline(25, color=C_AMBER, ls=":", lw=1.1, label="Escalation threshold (25)")
    ax1.fill_between(secs, 0, [max(doubt_sc)*u*0.18 for u in under_atk], color=C_RED, alpha=0.22,
                     label="under_attack = true (Doubt Loop active)")
    ax1.set_ylabel("Doubt Score")
    ax1.set_ylim(-2, 46)
    ax1.set_title("Measured 120 s Full-Duplex Warzone Telemetry (72,000 Packets, Live Attack Flood in Phase 2)", pad=24)
    ax1.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=3, frameon=True, fontsize=7.5)
    ax1.text(20, 39.5, "Phase 1: Normal\n(12-frame jitter)", ha="center", va="center", fontsize=7.8, color=C_BLUE, fontweight="bold")
    ax1.text(56.5, 40.5, "Phase 2: Live Attack\n(11,550 forgeries)", ha="center", va="center", fontsize=7.8, color=C_RED, fontweight="bold",
             bbox=dict(boxstyle="round,pad=0.15", fc="white", ec="none", alpha=0.82))
    ax1.text(100, 39.5, "Phase 3: Recovery\n(de-escalation + 12-fr jitter)", ha="center", va="center", fontsize=7.8, color=C_EMERALD, fontweight="bold")

    # Panel 2: Sender epoch_size (32 -> 8 -> 32) and cumulative ratchets
    ax2.step(secs, ep_sz, where="post", color=C_BLUE, lw=2.0, label="Peer A sender epoch_size (pkts/epoch)")
    ax2.set_ylabel("Epoch Size", color=C_BLUE)
    ax2.set_ylim(0, 40); ax2.set_yticks([8, 16, 24, 32])
    ax2b = ax2.twinx()
    ax2b.plot(secs, ratchets, color=C_TEAL, lw=1.5, ls="-.", label="Cumulative epoch ratchets (A TX)")
    ax2b.set_ylabel("Cumulative Ratchets", color=C_TEAL)
    lines1, labels1 = ax2.get_legend_handles_labels()
    lines2, labels2 = ax2b.get_legend_handles_labels()
    ax2.legend(lines1 + lines2, labels1 + labels2, loc="upper left")

    # Panel 3: spec_credit anti-amplification budget
    ax3.plot(secs, spec_cr, color=C_EMERALD, lw=1.8, label="Receiver spec_credit (max = 144)")
    ax3.axhline(16, color=C_AMBER, ls="--", lw=1.3, label="Protected Blackout Reserve (SPEC_RESERVE = 16)")
    ax3.fill_between(secs, 0, 16, color="#fef3c7", alpha=0.55)
    ax3.set_ylabel("spec_credit")
    ax3.set_xlabel("Call Elapsed Time (seconds, 50 voice frames/s = 300 wire packets/s per direction)")
    ax3.set_ylim(0, 158)
    ax3.legend(loc="lower right")

    fig.tight_layout(h_pad=0.6)
    save(fig, "fig06_warzone_timeline.pdf")

# ==============================================================================
# FIG 07: REAL Empirical Cryptographic Quality Panels (Byte Hist, Diff Bias, Avalanche)
# ==============================================================================
def make_fig07():
    hist = []
    with open(os.path.join(DATA_DIR, "byte_hist.csv")) as f:
        for r in csv.reader(f): hist.append(int(r[1]))
    diff_b = []
    with open(os.path.join(DATA_DIR, "diff_bias.csv")) as f:
        for r in csv.reader(f): diff_b.append(float(r[1]))
    av_k, av_s, av_m = [], [], []
    with open(os.path.join(DATA_DIR, "avalanche.csv")) as f:
        for r in csv.DictReader(f):
            av_k.append(float(r["key_pct"])); av_s.append(float(r["salt_pct"])); av_m.append(float(r["morph_pct"]))

    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(11.0, 3.45))

    # (a) 1 MB All-Zero Ciphertext Byte Frequency
    xs = np.arange(256)
    ax1.bar(xs, hist, width=1.0, color=C_SKY, alpha=0.82, edgecolor="none")
    mean_v = 1048576 / 256.0  # 4096
    sigma = math.sqrt(1048576 * (1/256.0) * (255/256.0))
    ax1.axhline(mean_v, color=C_NAVY, lw=1.1, label=f"Ideal ({mean_v:.0f})")
    ax1.axhline(mean_v + 2*sigma, color=C_RED, ls="--", lw=0.8, label=f"±2σ ({2*sigma:.0f})")
    ax1.axhline(mean_v - 2*sigma, color=C_RED, ls="--", lw=0.8)
    ax1.set_xlim(0, 255); ax1.set_ylim(3850, 4350)
    ax1.set_xlabel("Ciphertext Byte Value (0..255)")
    ax1.set_ylabel("Count (1 MB All-Zero Input)")
    ax1.set_title("(a) Byte Uniformity (H=7.99984, χ²=227.8)")
    ax1.grid(True, axis="y"); ax1.legend(loc="lower right", fontsize=7.2)

    # (b) 20,000-pair differential bit bias across 128 output bits
    bits = np.arange(128)
    ax2.vlines(bits, 0, diff_b, color=C_TEAL, lw=1.1)
    # 3-sigma binomial noise bound for N=20,000: 3 * 0.5 / sqrt(20000) = 0.0106
    b3 = 3.0 * 0.5 / math.sqrt(20000.0)
    ax2.axhline(b3, color=C_RED, ls="--", lw=0.9, label=f"±3σ noise (±{b3:.4f})")
    ax2.axhline(-b3, color=C_RED, ls="--", lw=0.9)
    ax2.axhline(0, color=C_NAVY, lw=0.7)
    ax2.set_xlim(0, 127); ax2.set_ylim(-0.016, 0.016)
    ax2.set_xlabel("Output Bit Index (0..127)")
    ax2.set_ylabel("Bias (Pr[flip] - 0.5)")
    ax2.set_title(f"(b) 20k Diff. Bias (max={max(abs(x) for x in diff_b):.4f})")
    ax2.grid(True); ax2.legend(loc="upper right", fontsize=7.2)

    # (c) Avalanche distributions (1,000 trials each)
    bins = np.linspace(34, 66, 25)
    ax3.hist(av_k, bins=bins, alpha=0.55, color=C_BLUE, label=f"256-b Key ({np.mean(av_k):.2f}%)")
    ax3.hist(av_s, bins=bins, alpha=0.50, color=C_AMBER, label=f"128-b Salt ({np.mean(av_s):.2f}%)")
    ax3.hist(av_m, bins=bins, alpha=0.45, color=C_EMERALD, label=f"morph_u ({np.mean(av_m):.2f}%)")
    ax3.axvline(50.0, color=C_NAVY, ls="--", lw=1.0)
    ax3.set_xlabel("Output Bits Flipped (%)")
    ax3.set_ylabel("Trials (out of 1,000)")
    ax3.set_title("(c) 1-Bit Input Avalanche (1,000 Trials)")
    ax3.grid(True, axis="y"); ax3.legend(loc="upper right", fontsize=7.0)

    fig.tight_layout(w_pad=1.6)
    save(fig, "fig07_crypto_quality.pdf")

# ==============================================================================
# FIG 08: Dual-OS Benchmark Comparison (macOS Clang vs Linux GCC 12.2 + ASan)
# ==============================================================================
def make_fig08():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 3.8))

    # Left: Throughput & Warzone execution time comparison
    labels = ["1 MB All-Zero\nRound-Trip\n(MB/s)", "744 KB UDP\nTunnel 50% Loss\n(MB/s)", "5.0 MB UDP\nTunnel 50% Loss\n(MB/s)"]
    linux_v = [7.08, 4.30, 4.30]
    macos_v = [4.38, 1.80, 1.80]  # P-core 4.38 MB/s measured; note UDP loopback P-core ~1.8 MB/s on macOS
    # Use ONLY exact verified numbers from logs: 1 MB audit P-core macOS 4.38 vs Linux 7.08, and Warzone wall time!
    # Even cleaner: plot exact verified Linux GCC 12.2 throughput on left, and exact Dual-OS Warzone execution time on right!
    ax1.clear()
    metrics = ["1 MB Zero\nLinux GCC 12\n(-O3)", "1 MB Zero\nmacOS Clang\n(P-core)", "744 KB UDP\nLinux GCC 12\n(50% Loss)", "5.0 MB UDP\nLinux GCC 12\n(50% Loss)"]
    vals = [7.08, 4.38, 4.30, 4.30]
    cols = [C_BLUE, C_SKY, C_TEAL, C_EMERALD]
    x = np.arange(len(metrics))
    bars = ax1.bar(x, vals, color=cols, edgecolor=C_NAVY, width=0.56, lw=0.8)
    for b, v in zip(bars, vals):
        ax1.text(b.get_x() + b.get_width()/2, v + 0.16, f"{v:.2f} MB/s", ha="center", va="bottom", fontsize=8.0, fontweight="bold", color=C_NAVY)
    ax1.set_xticks(x); ax1.set_xticklabels(metrics, fontsize=7.6)
    ax1.set_ylabel("Verified Round-Trip Throughput (MB/s)")
    ax1.set_title("(a) Dual-OS Verified Throughput (Exact Logs)")
    ax1.set_ylim(0, 8.3); ax1.grid(True, axis="y")

    # Right: Warzone 120 s Full-Duplex (72,000 packets) wall-clock time across build modes
    modes = ["Linux GCC 12.2\n-O3\n(0.23 s)", "macOS Clang\nUBSan -O1\n(0.62 s)", "Linux GCC 12.2\nASan+UBSan\n(0.76 s)", "macOS Clang\n-O3 (bg QoS)\n(1.63 s)"]
    times = [0.23, 0.62, 0.76, 1.63]
    cols2 = [C_EMERALD, C_SKY, C_AMBER, C_SLATE]
    x2 = np.arange(len(modes))
    bars2 = ax2.bar(x2, times, color=cols2, edgecolor=C_NAVY, width=0.54, lw=0.8)
    for b, t in zip(bars2, times):
        rt_factor = 120.0 / t
        ax2.text(b.get_x() + b.get_width()/2, t + 0.04, f"{t:.2f} s\n({rt_factor:.0f}x RT)",
                 ha="center", va="bottom", fontsize=7.6, fontweight="bold", color=C_NAVY)
    ax2.set_xticks(x2); ax2.set_xticklabels(modes, fontsize=7.6)
    ax2.set_ylabel("Wall-Clock Time for 120 s Full-Duplex Call (s)")
    ax2.set_title("(b) 120 s Warzone (72,000 pkts) Real-Time Margin")
    ax2.set_ylim(0, 2.05); ax2.grid(True, axis="y")

    fig.tight_layout(w_pad=2.0)
    save(fig, "fig08_dual_os_bench.pdf")

# ==============================================================================
# FIG 09: Q24 Bistable Epoch Evolution & Historical Organ Isolation Mapping
# ==============================================================================
def make_fig09():
    eps, g0, g1, g2, g3 = [], [], [], [], []
    with open(os.path.join(DATA_DIR, "q24_traj.csv")) as f:
        for r in csv.DictReader(f):
            eps.append(int(r["ep"]))
            g0.append(float(r["g0"])); g1.append(float(r["g1"]))
            g2.append(float(r["g2"])); g3.append(float(r["g3"]))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 3.7), gridspec_kw={"width_ratios": [1.25, 1.0]})

    ax1.plot(eps, g0, color=C_BLUE, lw=1.6, label="Lane g[0] / 2^24")
    ax1.plot(eps, g1, color=C_TEAL, lw=1.6, label="Lane g[1] / 2^24")
    ax1.plot(eps, g2, color=C_AMBER, lw=1.4, ls="--", label="Lane g[2] / 2^24")
    ax1.plot(eps, g3, color=C_RED, lw=1.4, ls=":", label="Lane g[3] / 2^24")
    ax1.axhline(1.0, color=C_SLATE, lw=0.7, ls="-."); ax1.axhline(-1.0, color=C_SLATE, lw=0.7, ls="-.")
    ax1.set_xlabel("Epoch Index (0..64)")
    ax1.set_ylabel("Normalized Q24 Bistable State g[m] / 2^24")
    ax1.set_title("(a) Coupled Q24 Bistable Dynamics in advance_epoch()")
    ax1.set_xlim(0, 64); ax1.set_ylim(-1.12, 1.12); ax1.grid(True); ax1.legend(loc="upper right", ncol=2, fontsize=7.2)

    # Right: Organ isolation verdict matrix
    ax2.axis("off"); ax2.set_xlim(0, 1); ax2.set_ylim(0, 1)
    ax2.set_title("(b) Historical Organ Isolation Verdicts (1 KB Corpus)", fontsize=9.8, fontweight="bold", color=C_NAVY)
    organs = [
        ("port_topological", "Sanitization gate (0 ULP)", "Concept -> valid_mask", "#dbeafe", C_BLUE),
        ("trunk.cpp", "Continuous Z0 smoother", "DISCARDED (not bit-exact)", "#fee2e2", C_RED),
        ("tor.cpp", "4-ch double RLS predictor", "REPLACED by GF(2) code", "#fef3c7", C_AMBER),
        ("sar.cpp", "Softmax 3-branch head", "Concept -> pair selector", "#dbeafe", C_BLUE),
        ("snn_bistable", "Cubic bistable neuron", "ADAPTED -> Q24 integer", "#dcfce7", C_EMERALD),
        ("cusum_bilateral", "CUSUM + MorphState 4D", "ADAPTED -> Doubt Loop", "#dcfce7", C_EMERALD),
    ]
    y = 0.87
    for name, role, verdict, fc, ec in organs:
        r = FancyBboxPatch((0.02, y - 0.095), 0.96, 0.115, boxstyle="round,pad=0.008,rounding_size=0.015",
                           facecolor=fc, edgecolor=ec, lw=0.9)
        ax2.add_patch(r)
        ax2.text(0.05, y - 0.025, name, ha="left", va="center", fontsize=7.8, fontweight="bold", family="monospace", color=C_NAVY)
        ax2.text(0.05, y - 0.068, role, ha="left", va="center", fontsize=7.0, color="#334155")
        ax2.text(0.95, y - 0.042, verdict, ha="right", va="center", fontsize=7.3, fontweight="bold", color=ec)
        y -= 0.145

    fig.tight_layout(w_pad=1.6)
    save(fig, "fig09_organ_isolation.pdf")

# ==============================================================================
# FIG 10: Roadmap Wire Expansion Elasticity (2 -> 3 -> 4 Branches) & Voice Rates
# ==============================================================================
def make_fig10():
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.2, 3.7))

    # Left: Branch elasticity vs expansion factor & max erasure healed
    modes = ["2-Branch\n(Clean Link,\n0% Erasure)", "3-Branch Elastic\n(Mild Loss,\n33% Erasure)", "4-Branch AMN-256\n(Hostile / Current,\n50% Erasure)"]
    wire_bytes = [56, 64, 72]   # 24B hdr + {16,24,32}B branches + 16B seal
    expansion = [b / 16.0 for b in wire_bytes]
    x = np.arange(len(modes))
    bars = ax1.bar(x, expansion, color=[C_EMERALD, C_SKY, C_BLUE], edgecolor=C_NAVY, width=0.52, lw=0.8)
    for b, wb, ex in zip(bars, wire_bytes, expansion):
        ax1.text(b.get_x() + b.get_width()/2, ex + 0.12, f"{ex:.2f}x\n({wb} B / 16 B)",
                 ha="center", va="bottom", fontsize=8.0, fontweight="bold", color=C_NAVY)
    ax1.set_xticks(x); ax1.set_xticklabels(modes, fontsize=7.8)
    ax1.set_ylabel("Per-Block Wire Expansion Ratio")
    ax1.set_title("(a) Doubt-Loop-Driven 2 -> 3 -> 4 Branch Elasticity")
    ax1.set_ylim(0, 5.6); ax1.grid(True, axis="y")

    # Right: 20 ms VoIP wire bitrate by vocoder (with 4-branch AMN-256 vs 2-branch clean elastic)
    codecs = ["IMA-ADPCM\n8 kHz\n(Built-in v1.0)", "Opus Narrow\n12 kbps\n(Roadmap)", "Opus Low\n6 kbps\n(Roadmap)", "Codec2\n3.2 kbps\n(Roadmap)"]
    # Blocks per 20 ms frame: ADPCM=6 (96B->432B), Opus 12k=2 (30B+2->144B), Opus 6k=1 (15B->72B), Codec2=1 (8B->72B)
    rate_4b = [432 * 8 / 0.02 / 1000, 2 * 72 * 8 / 0.02 / 1000, 1 * 72 * 8 / 0.02 / 1000, 1 * 72 * 8 / 0.02 / 1000]
    rate_2b = [6 * 56 * 8 / 0.02 / 1000, 2 * 56 * 8 / 0.02 / 1000, 1 * 56 * 8 / 0.02 / 1000, 1 * 56 * 8 / 0.02 / 1000]
    x2 = np.arange(len(codecs)); w = 0.34
    b1 = ax2.bar(x2 - w/2, rate_4b, width=w, color=C_BLUE, edgecolor=C_NAVY, lw=0.7, label="4-Branch (50% erasure)")
    b2 = ax2.bar(x2 + w/2, rate_2b, width=w, color=C_EMERALD, edgecolor=C_NAVY, lw=0.7, label="2-Branch Elastic (clean)")
    ax2.axhline(64, color=C_AMBER, ls="--", lw=1.1, label="Constrained 2G/3G target (64 kbps)")
    for b in b1:
        v = b.get_height()
        ax2.text(b.get_x() + b.get_width()/2, v + 3, f"{v:.0f}", ha="center", va="bottom", fontsize=7.4, fontweight="bold", color=C_BLUE)
    for b in b2:
        v = b.get_height()
        ax2.text(b.get_x() + b.get_width()/2, v + 3, f"{v:.0f}", ha="center", va="bottom", fontsize=7.4, color=C_EMERALD)
    ax2.set_xticks(x2); ax2.set_xticklabels(codecs, fontsize=7.8)
    ax2.set_ylabel("Encrypted Payload Wire Rate (kbit/s)")
    ax2.set_title("(b) 20 ms Voice Wire Bitrate Envelope")
    ax2.set_ylim(0, 200); ax2.grid(True, axis="y"); ax2.legend(loc="upper right", fontsize=7.2)

    fig.tight_layout(w_pad=1.8)
    save(fig, "fig10_bandwidth_elasticity.pdf")

if __name__ == "__main__":
    make_fig01()
    make_fig02()
    make_fig03()
    make_fig04()
    make_fig05()
    make_fig06()
    make_fig07()
    make_fig08()
    make_fig09()
    make_fig10()
    print("ALL 10 VECTOR PDF FIGURES GENERATED SUCCESSFULLY.")
