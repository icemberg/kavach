"""Draw docs/assets/benchmark.svg: joint accuracy on Cloud-OpsBench (OnlineBoutique), Kavach against the paper's agents.

    python tools/make_benchmark_chart.py

Kavach's rows are from docs/DETECTION_EVAL.md §30, §33-§37 (tools/cloud_opsbench_eval.py); the other rows are Table 5 of
the benchmark's paper (arXiv 2603.00468, v3). JRA = the right component AND the exact fault type.
"""
from __future__ import annotations

from pathlib import Path

ROWS = [  # (name, JRA, Kavach?)
    ("Kavach, all 120 cases (final setup)", 0.89, True),
    ("Kavach, 40 cases never seen (first run)", 0.85, True),
    ("GLM-5.1 (best agent in the paper)", 0.78, False),
    ("DeepSeek-V4-Flash", 0.73, False),
    ("Qwen3.5-27B", 0.72, False),
    ("GPT-5", 0.68, False),
    ("Gemini-2.5-Pro", 0.67, False),
    ("Claude-Sonnet-4", 0.66, False),
]


def svg() -> str:
    w, top, row, left, bar_w = 960, 92, 44, 360, 520
    h = top + row * len(ROWS) + 56
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" '
           f'aria-label="Joint accuracy on Cloud-OpsBench: Kavach 0.89 on all 120 cases and 0.85 on 40 unseen cases; '
           f'the best agent in the paper 0.78">',
           f'<rect width="{w}" height="{h}" rx="14" fill="#0e1216"/>',
           '<text x="32" y="44" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="22" font-weight="700" '
           'fill="#e8ecf0">Root cause on a public benchmark: right component AND exact fault type</text>',
           '<text x="32" y="70" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="15" fill="#8d98a5">'
           'Cloud-OpsBench, OnlineBoutique, 57 fault types. Joint accuracy (JRA), higher is better.</text>']
    for i, (name, v, ours) in enumerate(ROWS):
        y = top + i * row
        colour = "#3fb68b" if ours else "#55606c"
        weight = "700" if ours else "400"
        out.append(f'<text x="{left - 14}" y="{y + 25}" text-anchor="end" font-family="Segoe UI,Helvetica,Arial,sans-serif" '
                   f'font-size="16" font-weight="{weight}" fill="{"#e8ecf0" if ours else "#bcc5cf"}">{name}</text>')
        out.append(f'<rect x="{left}" y="{y + 8}" width="{bar_w * v:.0f}" height="26" rx="4" fill="{colour}"/>')
        out.append(f'<text x="{left + bar_w * v + 10:.0f}" y="{y + 27}" font-family="Segoe UI,Helvetica,Arial,sans-serif" '
                   f'font-size="17" font-weight="700" fill="{"#3fb68b" if ours else "#bcc5cf"}">{v:.2f}</text>')
    out.append(f'<text x="32" y="{h - 22}" font-family="Segoe UI,Helvetica,Arial,sans-serif" font-size="13" fill="#8d98a5">'
               'Kavach ran 40-case slices; the paper ran its full set, so this is not a strict ranking. '
               'Other rows: the paper\'s Table 5 (arXiv 2603.00468).</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / "docs" / "assets" / "benchmark.svg"
    path.write_text(svg(), encoding="utf-8")
    print(path)
