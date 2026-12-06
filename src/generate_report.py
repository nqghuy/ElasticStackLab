#!/usr/bin/env python3
"""
generate_report.py
--------------------
Generate detection-coverage statistics and charts from the pipeline's
output/results.jsonl file (one JSON object per line, produced by
pipeline/result_store.py).

Each line looks like:
{
  "technique": "T1053.005",
  "test_number": 1,
  "alerts": [{"name": "...", "reason": {...}}, ...],
  "has_rule": true,
  "start_time": "...",
  "end_time": "...",
  "status": "detected" | "undetected" | "no_rule" | "failed",
  "error_message": null
}

Status meaning:
  no_rule    - technique has no detection rule, atomic test was not run
  failed     - atomic test itself failed to run (environment issue),
               excluded from detection-rate calculations
  detected   - atomic test ran and at least 1 alert matched
  undetected - atomic test ran but no alert matched

IMPORTANT - failure detection also reads logs/atomic_stdout.log and
logs/pipeline.log.  An Atomic test can fail while the overall pwsh process
still exits 0, so results.jsonl's "status" field alone is not sufficient.
A test is treated as failed (and excluded from detection-rate statistics)
if its JSONL status is "failed", its Atomic log block reports an error or a
non-zero exit code, or the pipeline log reports execution status "failed".

Technique-level classification uses 4 distinct categories:
  Fully detected      - every (non-failed) test for this technique had alerts
  Partially detected  - some but not all (non-failed) tests had alerts
  Not detected         - technique has a rule, but no test triggered it
  No rule              - technique has no detection rule at all

Charts exclude only failed tests that produced no alert. A test that reported
an execution error but still triggered a detection rule remains a valid
detection and is included in chart counts and heatmaps; charts show no
failure-specific colour or legend.

Output (default ./atomic_report/):
  charts/01_overview_donut.png
  charts/02_technique_status_bar.png
  charts/03_top_rules_bar.png
  charts/04_technique_heatmap.png
  charts/11_default_rules_heatmap_without_failed_tests.png
  charts/12_default_plus_custom_heatmap_without_failed_tests.png
  tables/technique_detail.csv
  tables/technique_detail_without_failed_tests.csv
  tables/tests_without_failed_tests.csv
  tables/rule_frequency.csv
  tables/failed_tests.csv
  tables/all_failed_tests.json
  report_summary.md
  report_without_failed_tests.md

Usage:
  python3 generate_report.py --results output/results.jsonl \
      --atomic-log logs/atomic_stdout.log --pipeline-log logs/pipeline.log \
      --outdir atomic_report
"""

import argparse
import copy
import json
import os
import re
import tomllib
from collections import defaultdict, Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


COLOR_GREEN = "#1baf7a"
COLOR_AMBER = "#eda100"
COLOR_RED = "#e34948"
COLOR_MUTEDGRAY = "#898781"
COLOR_BLUE = "#378ADD"      # detection gained from a custom rule


# ----------------------------------------------------------------------
# 1. Load & compute stats
# ----------------------------------------------------------------------
def load_results(path):
    """Read a JSONL file, skip malformed lines instead of crashing."""
    results = []
    with open(path, encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                print(f"[generate_report] Skipping malformed line {line_no} in {path}")
    return results


# Current atomic_runner output wraps every execution in these markers:
#   __ATOMIC_START__|<Technique>|<TestNumber>|<UTC timestamp>
#   ... Invoke-AtomicTest output, including lines like "Exit code: 1" ...
#   __ATOMIC_END__|<Technique>|<TestNumber>|<UTC timestamp>|<status>
# Keep the older START/END patterns as a compatibility fallback for existing
# archived runs.
_TEST_START_RE = re.compile(
    r"^(?:__ATOMIC_START__\|(?P<new_technique>[^|\s]+)\|"
    r"(?P<new_test_number>\d+)\|[^|\s]+|"
    r"START\s+(?P<old_technique>\S+)\s+Test\s+(?P<old_test_number>\d+))\s*$"
)
_TEST_END_RE = re.compile(
    r"^(?:__ATOMIC_END__\|(?P<new_technique>[^|\s]+)\|"
    r"(?P<new_test_number>\d+)\|[^|\s]+\|(?P<new_status>[^|\s]+)|"
    r"END\s+(?P<old_technique>\S+)\s+Test\s+(?P<old_test_number>\d+))\s*$"
)
_ATOMIC_ERROR_RE = re.compile(
    r"^__ATOMIC_ERROR__\|(?P<technique>[^|\s]+)\|(?P<test_number>\d+)\|(?P<message>.*)$"
)
_EXIT_CODE_RE = re.compile(r"^Exit code:\s*(?P<code>-?\d+)\s*$")
_PIPELINE_TEST_STATUS_RE = re.compile(
    r"\bpipeline:\s+(?P<technique>T\d{4}(?:\.\d{3})?)\s+Test\s+"
    r"(?P<test_number>\d+):\s+start=(?P<start>\S+)\s+end=(?P<end>\S+)\s+"
    r"status=(?P<status>\S+)\s*$"
)
# Invoke-AtomicTest is run with -ErrorAction Continue.  Consequently a
# non-terminating PowerShell error can be written to stdout while the wrapper
# still prints "Exit code: 0".  CategoryInfo/FullyQualifiedErrorId are the
# structured fields PowerShell emits for such an error record; they are much
# less ambiguous than looking for arbitrary words such as "error".
_POWERSHELL_ERROR_RECORD_RE = re.compile(
    r"^\+\s+(?:CategoryInfo|FullyQualifiedErrorId)\s*:", re.IGNORECASE
)
_EXPLICIT_ERROR_RE = re.compile(
    r"^(?:ERROR:|\[SC\].*\bFAILED\b|Exception\s+calling\b|"
    r"Synchronizing\s+password\s+failed\b|"
    r"Found\s+0\s+atomic\s+tests\s+applicable\s+to\s+.+\s+platform\b)",
    re.IGNORECASE,
)
_POWERSHELL_ERROR_MESSAGE_RE = re.compile(
    r"(?:\bException\b|\bis not recognized as the name of a cmdlet\b|"
    r"\bRequested registry access is not allowed\b|\bCannot find path\b|"
    r"\bUnable to find a default server\b)",
    re.IGNORECASE,
)


def parse_atomic_log(path):
    """Scan logs/atomic_stdout.log for the real per-test exit code.

    run_atomic.ps1 uses -ErrorAction Continue, so the overall pwsh
    process can exit 0 even when one specific atomic test's command
    failed internally - results.jsonl's "status" field won't catch that.
    This scans for "Exit code: N" lines inside each test's marker block and
    records any non-zero ones.  It also records __ATOMIC_ERROR__ markers and
    structured PowerShell error records, because -ErrorAction Continue can
    leave an Atomic test with an exit code of zero even though its command
    failed.

    Returns {(technique, test_number): {"exit_code": int | None,
    "error_message": str}} for every test with a non-zero exit code or a
    PowerShell error record.
    The error_message is the last non-empty line seen before "Exit code:",
    which is normally the actual error text printed by the command.
    """
    failures = {}
    if not os.path.exists(path):
        print(f"[generate_report] Log file not found, skipping exit-code check: {path}")
        return failures

    current = None
    last_nonempty = ""
    last_error_message = ""

    with open(path, encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.strip()

            start_match = _TEST_START_RE.match(line)
            if start_match:
                technique = start_match.group("new_technique") or start_match.group("old_technique")
                test_number = start_match.group("new_test_number") or start_match.group("old_test_number")
                current = (technique, int(test_number))
                last_nonempty = ""
                last_error_message = ""
                continue

            end_match = _TEST_END_RE.match(line)
            if end_match:
                if current is not None and (end_match.group("new_status") or "").lower() == "failed":
                    failures.setdefault(current, {
                        "exit_code": None,
                        "error_message": last_error_message or "Atomic execution reported failed",
                    })
                current = None
                last_nonempty = ""
                last_error_message = ""
                continue

            atomic_error_match = _ATOMIC_ERROR_RE.match(line)
            if atomic_error_match:
                key = (
                    atomic_error_match.group("technique"),
                    int(atomic_error_match.group("test_number")),
                )
                failures.setdefault(key, {
                    "exit_code": None,
                    "error_message": atomic_error_match.group("message") or "Atomic execution reported an error",
                })
                continue

            if current is not None and (
                _EXPLICIT_ERROR_RE.search(line)
                or (
                    not _POWERSHELL_ERROR_RECORD_RE.match(line)
                    and _POWERSHELL_ERROR_MESSAGE_RE.search(line)
                )
            ):
                last_error_message = line

            if current is not None and (
                _EXPLICIT_ERROR_RE.search(line)
                or _POWERSHELL_ERROR_RECORD_RE.match(line)
            ):
                # Keep the first error for the test: later PowerShell records
                # are often follow-on failures caused by the same root issue.
                failures.setdefault(current, {
                    "exit_code": None,
                    "error_message": last_error_message or line,
                })

            exit_match = _EXIT_CODE_RE.match(line)
            if exit_match and current is not None:
                code = int(exit_match.group("code"))
                if code != 0:
                    failures[current] = {
                        "exit_code": code,
                        "error_message": last_error_message or last_nonempty,
                    }
                continue

            if line:
                last_nonempty = line

    return failures


def parse_pipeline_log(path):
    """Return tests whose per-test execution status is failed in pipeline.log."""
    failures = {}
    if not os.path.exists(path):
        print(f"[generate_report] Pipeline log not found, skipping status check: {path}")
        return failures

    with open(path, encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            match = _PIPELINE_TEST_STATUS_RE.search(raw_line.strip())
            if not match or match.group("status").lower() != "failed":
                continue
            key = (match.group("technique"), int(match.group("test_number")))
            failures[key] = {
                "exit_code": None,
                "error_message": "Pipeline reported execution status failed",
            }
    return failures


def merge_failures(*failure_sets):
    """Merge failure sources, keeping Atomic-log detail when both mention a test."""
    merged = {}
    for failures in failure_sets:
        for key, info in failures.items():
            merged.setdefault(key, info)
    return merged


def compute_stats(results, log_failures):
    stats = {}

    failed = []              # excluded from stats: failed AND no alerts
    counted_despite_failure = []   # failed but still produced alert(s) - counted, not excluded
    failed_keys = set()      # only the excluded ones (used to color the heatmap)
    all_failure_keys = set() # every failed execution, including ones with alerts
    considered = []
    for r in results:
        key = (r["technique"], r["test_number"])
        log_info = log_failures.get(key)
        # A test is "failed" if either the pipeline itself recorded it as
        # failed (e.g. subprocess-level crash/timeout), OR the atomic log
        # shows a non-zero exit code for it (the case -ErrorAction
        # Continue hides from the pipeline's own status field).
        is_failed = r["status"] == "failed" or log_info is not None
        has_alerts = bool(r.get("alerts"))

        if is_failed:
            all_failure_keys.add(key)

        if is_failed and not has_alerts:
            # Failed AND nothing detected: inconclusive - we can't tell
            # whether it would have been detected if it had run properly,
            # so exclude it from detection-rate stats entirely.
            failed_keys.add(key)
            failed.append({
                "technique": r["technique"],
                "test_number": r["test_number"],
                "exit_code": log_info["exit_code"] if log_info else None,
                "error_message": (
                    (log_info["error_message"] if log_info else None)
                    or r.get("error_message")
                    or ""
                ),
            })
            continue

        if is_failed and has_alerts:
            # Failed but still triggered an alert: the detection clearly
            # worked despite the execution error, so it's still
            # meaningful signal - count it normally instead of excluding.
            counted_despite_failure.append({
                "technique": r["technique"],
                "test_number": r["test_number"],
                "exit_code": log_info["exit_code"] if log_info else None,
                "error_message": (
                    (log_info["error_message"] if log_info else None)
                    or r.get("error_message")
                    or ""
                ),
            })

        considered.append(r)

    stats["total_tests"] = len(results)
    stats["failed_tests"] = failed
    stats["counted_despite_failure"] = counted_despite_failure
    stats["failed_keys"] = failed_keys
    stats["all_failure_keys"] = all_failure_keys
    stats["considered"] = considered
    stats["considered_count"] = len(considered)

    # Build technique stats from ALL results, not just "considered" -
    # otherwise a technique whose every single test happened to fail
    # would disappear entirely from technique_detail.csv / the status
    # chart / total_techniques, instead of showing up with 0 usable
    # tests and a distinct "All tests failed" status.
    techniques = sorted({r["technique"] for r in results})
    stats["techniques"] = techniques
    stats["total_techniques"] = len(techniques)

    detected = [r for r in considered if r["status"] == "detected"]
    undetected = [r for r in considered if r["status"] in ("undetected", "no_rule")]

    stats["detected_count"] = len(detected)
    stats["undetected_count"] = len(undetected)
    stats["detection_rate"] = (
        100 * len(detected) / len(considered) if considered else 0
    )

    tech_stats = defaultdict(lambda: {"total": 0, "detected": 0, "has_rule": True, "failed_count": 0})
    for r in results:
        t = r["technique"]
        if not r["has_rule"]:
            tech_stats[t]["has_rule"] = False
        key = (t, r["test_number"])
        if key in failed_keys:
            tech_stats[t]["failed_count"] += 1
            continue
        tech_stats[t]["total"] += 1
        if r["status"] == "detected":
            tech_stats[t]["detected"] += 1
    stats["tech_stats"] = dict(tech_stats)

    # 5 distinct categories - "All tests failed" covers techniques where
    # every attempt errored out, so there's no usable detection data at
    # all (different from "Not detected", which means the rule genuinely
    # never fired on a successfully-run test).
    def classify(s):
        if not s["has_rule"]:
            return "No rule"
        if s["total"] == 0:
            return "All tests failed"
        if s["detected"] == 0:
            return "Not detected"
        if s["detected"] == s["total"]:
            return "Fully detected"
        return "Partially detected"

    status_count = Counter()
    for t, s in tech_stats.items():
        status_count[classify(s)] += 1
    stats["status_count"] = status_count

    # rule trigger frequency
    rule_freq = Counter()
    for r in considered:
        for a in r.get("alerts", []):
            rule_freq[a["name"]] += 1
    stats["rule_freq"] = rule_freq

    return stats


# ----------------------------------------------------------------------
# 2. Charts
# ----------------------------------------------------------------------
def chart_overview_donut(stats, outpath):
    fig, ax = plt.subplots(figsize=(5, 5))
    sizes = [stats["detected_count"], stats["undetected_count"]]
    labels = [f"Detected ({sizes[0]})", f"Undetected ({sizes[1]})"]
    colors = [COLOR_GREEN, "#e1e0d9"]

    if sum(sizes) == 0:
        # matplotlib cannot render a pie whose every wedge is zero.  This is
        # normal after a fresh run that has not recorded results yet.
        ax.text(0.5, 0.5, "Chưa có kết quả test", ha="center", va="center", fontsize=14)
        ax.set_title("Tỷ lệ phát hiện theo test\nKhông có dữ liệu", fontsize=12)
        ax.set_axis_off()
    else:
        wedges, _ = ax.pie(
            sizes, colors=colors, startangle=90,
            wedgeprops=dict(width=0.4, edgecolor="white")
        )
        ax.legend(wedges, labels, loc="center", frameon=False, fontsize=11)
        ax.set_title(
            f"Tỷ lệ phát hiện theo test\n{stats['detection_rate']:.1f}% được phát hiện "
            f"trong {stats['considered_count']} test",
            fontsize=12
        )
    fig.tight_layout()
    fig.savefig(outpath, dpi=150)
    plt.close(fig)


def chart_technique_status(stats, outpath, title="Phân loại kỹ thuật theo mức độ phát hiện"):
    order = ["Fully detected", "Partially detected", "Not detected", "No rule"]
    labels = {
        "Fully detected": "Phát hiện hoàn toàn",
        "Partially detected": "Phát hiện một phần",
        "Not detected": "Không phát hiện",
        "No rule": "Không có rule",
    }
    colors = {
        "Fully detected": COLOR_GREEN,
        "Partially detected": COLOR_AMBER,
        "Not detected": COLOR_RED,
        "No rule": COLOR_MUTEDGRAY,
    }
    values = [stats["status_count"].get(k, 0) for k in order]

    fig, ax = plt.subplots(figsize=(7, 4.5))
    if stats["total_techniques"] == 0:
        ax.text(0.5, 0.5, "Chưa có kết quả test", ha="center", va="center", fontsize=14)
        ax.set_title(title)
        ax.set_axis_off()
        fig.tight_layout()
        fig.savefig(outpath, dpi=150)
        plt.close(fig)
        return

    bars = ax.barh([labels[k] for k in order], values, color=[colors[k] for k in order])
    ax.invert_yaxis()
    ax.set_xlabel("Số technique")
    ax.set_title(title)
    for bar, v in zip(bars, values):
        ax.text(bar.get_width() + 0.2, bar.get_y() + bar.get_height() / 2,
                str(v), va="center", fontsize=10)
    fig.tight_layout()
    fig.savefig(outpath, dpi=150)
    plt.close(fig)


def chart_top_rules(stats, outpath, top_n=15):
    top = stats["rule_freq"].most_common(top_n)
    if not top:
        return
    names, counts = zip(*top)

    fig, ax = plt.subplots(figsize=(8, max(4, 0.35 * len(names))))
    y_pos = np.arange(len(names))
    ax.barh(y_pos, counts, color="#378ADD")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(names, fontsize=9)
    ax.invert_yaxis()
    ax.set_xlabel("Số lần kích hoạt")
    ax.set_title(f"Top {len(names)} rule được kích hoạt nhiều nhất")
    for i, v in enumerate(counts):
        ax.text(v + 0.1, i, str(v), va="center", fontsize=9)
    fig.tight_layout()
    fig.savefig(outpath, dpi=150)
    plt.close(fig)


# ----------------------------------------------------------------------
# Heatmap: technique x test. Callers provide only successful executions.
# ----------------------------------------------------------------------
def _build_heatmap_matrix(results, custom_only_keys=None, default_only=False):
    per_tech_tests = defaultdict(dict)  # {technique: {test_number: value}}
    custom_only_keys = custom_only_keys or set()

    for r in results:
        t, n = r["technique"], r["test_number"]
        key = (t, n)
        # A technique without a rule in this chart's rule scope must remain
        # gray for every displayed test. Check this before custom-only
        # detections, which belong to the supplemental-rule view only.
        if r["status"] == "no_rule":
            value = 2           # no rule
        elif key in custom_only_keys:
            # A custom-only detection is absent in the default-only view,
            # but receives its own colour in the combined view.
            value = 0 if default_only else 3
        elif r["status"] == "detected":
            value = 1           # detected
        else:
            value = 0           # undetected (rule exists but did not fire)
        per_tech_tests[t][n] = value

    # Keep technique rows in a stable, alphabetical ATT&CK-ID order.  This
    # makes it easy to find the same technique in the heatmap and CSV; the
    # cell colours already communicate the detection status.
    techniques = sorted(per_tech_tests)
    # Columns represent real Atomic test numbers, not the ordinal position
    # within the tests that happened to be selected for a technique.  For
    # example, tests [1, 2, 9, 10] must occupy columns [1, 2, 9, 10], with
    # columns 3--8 left empty; packing them into four consecutive columns
    # incorrectly makes test 9 appear in position 3.
    max_slots = max(
        (max(tests) for tests in per_tech_tests.values() if tests), default=1
    )
    max_slots = max(max_slots, 1)

    matrix = np.full((len(techniques), max_slots), -1, dtype=float)
    real_test_no = np.full((len(techniques), max_slots), -1, dtype=int)

    for i, t in enumerate(techniques):
        for test_no, value in per_tech_tests[t].items():
            pos = test_no - 1
            real_test_no[i, pos] = test_no
            matrix[i, pos] = value

    return techniques, matrix, real_test_no


def _sparse_ticks(n, step=5):
    """Return tick positions (0-indexed) for labels 1, step, 2*step, ...
    instead of labelling every single position - keeps the axis readable
    when there are many test slots."""
    if n <= step:
        return list(range(n))
    ticks = sorted(set([0] + list(range(step - 1, n, step))))
    return ticks


def _render_heatmap(techniques, matrix, real_test_no, outpath, rotated=False,
                    title=None, include_custom_legend=True):
    if matrix.size == 0:
        return

    if rotated:
        matrix = matrix.T
        real_test_no = real_test_no.T

    cmap = matplotlib.colors.ListedColormap(
        ["#f1efe8", COLOR_RED, COLOR_GREEN, COLOR_MUTEDGRAY, COLOR_BLUE]
    )
    display_matrix = matrix + 1
    bounds = [0, 1, 2, 3, 4, 5]
    norm = matplotlib.colors.BoundaryNorm(bounds, cmap.N)

    n_rows, n_cols = matrix.shape
    cell = 0.32
    fig_w = max(6, min(24, n_cols * cell + 3))
    fig_h = max(5, min(24, n_rows * cell + 1.8))
    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    # aspect="auto" (not "equal"): with aspect="equal", matplotlib forces
    # each cell to be a true square in physical inches, so when the data
    # matrix's row/column ratio doesn't match the figure's width/height
    # ratio (e.g. one technique with ~90 tests next to many with <10),
    # it letterboxes - padding the shorter figure dimension with a huge
    # blank gap to preserve that square-cell constraint. "auto" instead
    # stretches cells to fill the whole axes box, eliminating that gap.
    ax.imshow(display_matrix, aspect="auto", cmap=cmap, norm=norm)

    ax.set_xticks(np.arange(-0.5, n_cols, 1), minor=True)
    ax.set_yticks(np.arange(-0.5, n_rows, 1), minor=True)
    ax.grid(which="minor", color="white", linewidth=1.2)
    ax.tick_params(which="minor", bottom=False, left=False)

    if not rotated:
        ax.set_yticks(range(n_rows))
        ax.set_yticklabels(techniques, fontsize=15)
        tick_pos = _sparse_ticks(n_cols)
        ax.set_xticks(tick_pos)
        ax.set_xticklabels([str(i + 1) for i in tick_pos], fontsize=14)
        ax.set_xlabel("Số thứ tự Atomic Test", fontsize=16)
        ax.set_ylabel("Kỹ thuật", fontsize=16)
    else:
        ax.set_xticks(range(n_cols))
        ax.set_xticklabels(techniques, fontsize=15, rotation=90, ha="center")
        tick_pos = _sparse_ticks(n_rows)
        ax.set_yticks(tick_pos)
        ax.set_yticklabels([str(i + 1) for i in tick_pos], fontsize=14)
        ax.set_ylabel("Số thứ tự Atomic Test", fontsize=16)
        ax.set_xlabel("Kỹ thuật", fontsize=16)

    if title is None:
        title = "Kết quả của từng Atomic Test với Prebuilt Rules"
    ax.set_title(title + (" (xoay)" if rotated else ""), fontsize=19, pad=14)

    if n_rows * n_cols <= 800:
        for i in range(n_rows):
            for j in range(n_cols):
                if real_test_no[i, j] >= 0:
                    ax.text(j, i, str(real_test_no[i, j]), ha="center", va="center",
                            fontsize=9, color="white" if matrix[i, j] != -1 else "black")

    for spine in ax.spines.values():
        spine.set_visible(False)

    legend_items = [
        ("Không phát hiện", COLOR_RED),
        ("Đã phát hiện", COLOR_GREEN),
        ("Không có rule", COLOR_MUTEDGRAY),
    ]
    if include_custom_legend:
        legend_items.append(("Phát hiện bởi Custom Rules", COLOR_BLUE))
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for _, c in legend_items]
    # fig.legend (figure-fraction coordinates), NOT ax.legend with a
    # negative bbox_to_anchor in axes-fraction coordinates: axes-fraction
    # offsets scale with the axes' own height/width, which varies a lot
    # with matrix shape (e.g. n_rows=90 in the rotated view) - the same
    # fractional offset can mean a tiny gap for a short axes and a huge
    # one for a tall axes. Figure-fraction placement stays a small,
    # consistent gap below the plot regardless of matrix size.
    # Reserve a fixed slice of the figure's bottom for the legend via
    # tight_layout(rect=...), instead of just nudging the legend down by
    # a small offset (which can overlap the xlabel - as it did before
    # this fix). rect=[left, bottom, right, top] in figure fraction.
    fig.tight_layout(rect=[0, 0.08, 1, 1])
    fig.legend(handles, [l for l, _ in legend_items],
               loc="lower center", ncol=len(legend_items), frameon=False, fontsize=18,
               bbox_to_anchor=(0.5, 0.0))

    fig.savefig(outpath, dpi=150, bbox_inches="tight")
    plt.close(fig)


def chart_technique_heatmap(results, outpath, custom_only_keys=None,
                            default_only=False, title=None,
                            include_custom_legend=True):
    techniques, matrix, real_test_no = _build_heatmap_matrix(
        results, custom_only_keys, default_only
    )
    _render_heatmap(
        techniques, matrix, real_test_no, outpath, rotated=False, title=title,
        include_custom_legend=include_custom_legend,
    )


# ----------------------------------------------------------------------
# 3. Tables + markdown summary
# ----------------------------------------------------------------------
def export_tables(stats, outdir):
    tables_dir = os.path.join(outdir, "tables")
    os.makedirs(tables_dir, exist_ok=True)

    rows = []
    for t, s in sorted(stats["tech_stats"].items()):
        rate = 100 * s["detected"] / s["total"] if s["total"] else 0
        if s["total"] == 0:
            status = "All tests failed"
        elif not s["has_rule"]:
            status = "No rule"
        elif s["detected"] == 0:
            status = "Not detected"
        elif s["detected"] == s["total"]:
            status = "Fully detected"
        else:
            status = "Partially detected"
        rows.append({
            "Technique": t,
            "Tests detected": s["detected"],
            "Tests total": s["total"],
            "Failed tests": s["failed_count"],
            "Detection rate (%)": round(rate, 1),
            "Status": status,
            "Has rule": "Yes" if s["has_rule"] else "No",
        })
    # Present the detail table in the same technique order as the heatmap,
    # rather than grouping it by detection rate.
    tech_columns = [
        "Technique", "Tests detected", "Tests total", "Failed tests",
        "Detection rate (%)", "Status", "Has rule",
    ]
    df_tech = pd.DataFrame(rows, columns=tech_columns)
    if not df_tech.empty:
        df_tech = df_tech.sort_values("Technique")
    df_tech.to_csv(os.path.join(tables_dir, "technique_detail.csv"), index=False)

    rule_rows = [
        {"Rule name": name, "Times triggered": count}
        for name, count in stats["rule_freq"].most_common()
    ]
    pd.DataFrame(rule_rows, columns=["Rule name", "Times triggered"]).to_csv(
        os.path.join(tables_dir, "rule_frequency.csv"), index=False
    )

    failed_rows = [
        {
            "Technique": r["technique"],
            "Test": r["test_number"],
            "Exit code": r.get("exit_code") if r.get("exit_code") is not None else "",
            "Error": r.get("error_message") or "",
        }
        for r in stats["failed_tests"]
    ]
    pd.DataFrame(failed_rows).to_csv(
        os.path.join(tables_dir, "failed_tests.csv"), index=False
    )

    counted_rows = [
        {
            "Technique": r["technique"],
            "Test": r["test_number"],
            "Exit code": r.get("exit_code") if r.get("exit_code") is not None else "",
            "Error": r.get("error_message") or "",
        }
        for r in stats["counted_despite_failure"]
    ]
    pd.DataFrame(counted_rows).to_csv(
        os.path.join(tables_dir, "failed_but_counted.csv"), index=False
    )

    # This is the machine-readable input for main.py --exclude-failed-tests.
    # Keep it aligned with failed_tests.csv: only failures with no alert are
    # excluded from a future run.  A test that produced an alert remains in
    # failed_but_counted.csv and is not automatically skipped.
    all_failed = [
        {
            "technique": r["technique"],
            "test_number": r["test_number"],
            "exit_code": r.get("exit_code"),
            "error_message": r.get("error_message") or "",
        }
        for r in stats["failed_tests"]
    ]
    with open(os.path.join(tables_dir, "all_failed_tests.json"), "w", encoding="utf-8") as f:
        json.dump({"failed_tests": all_failed}, f, indent=2)
        f.write("\n")

    return df_tech


def export_without_failed_tests_tables(results, stats, outdir):
    """Export tables whose input contains no failed execution whatsoever.

    This is intentionally stricter than the main report's detection-rate
    policy: a failed test that happened to produce an alert is useful signal
    in the main report, but is omitted here because this companion report is
    meant to show only cleanly executed Atomic tests.
    """
    tables_dir = os.path.join(outdir, "tables")
    clean_results = [
        r for r in results
        if (r["technique"], r["test_number"]) not in stats["all_failure_keys"]
    ]
    clean_stats = compute_stats(clean_results, {})

    rows = []
    for t, s in sorted(clean_stats["tech_stats"].items()):
        rate = 100 * s["detected"] / s["total"] if s["total"] else 0
        if not s["has_rule"]:
            status = "No rule"
        elif s["detected"] == 0:
            status = "Not detected"
        elif s["detected"] == s["total"]:
            status = "Fully detected"
        else:
            status = "Partially detected"
        rows.append({
            "Technique": t,
            "Tests detected": s["detected"],
            "Tests total": s["total"],
            "Detection rate (%)": round(rate, 1),
            "Status": status,
            "Has rule": "Yes" if s["has_rule"] else "No",
        })
    technique_columns = [
        "Technique", "Tests detected", "Tests total", "Detection rate (%)",
        "Status", "Has rule",
    ]
    df_tech = pd.DataFrame(rows, columns=technique_columns)
    if not df_tech.empty:
        df_tech = df_tech.sort_values("Technique")
    df_tech.to_csv(
        os.path.join(tables_dir, "technique_detail_without_failed_tests.csv"),
        index=False,
    )

    test_rows = []
    for r in clean_results:
        alert_names = sorted({a.get("name", "") for a in r.get("alerts", [])})
        test_rows.append({
            "Technique": r["technique"],
            "Test": r["test_number"],
            "Status": r["status"],
            "Has rule": "Yes" if r.get("has_rule") else "No",
            "Alert count": len(r.get("alerts", [])),
            "Alert names": "; ".join(name for name in alert_names if name),
        })
    test_columns = [
        "Technique", "Test", "Status", "Has rule", "Alert count", "Alert names",
    ]
    pd.DataFrame(test_rows, columns=test_columns).sort_values(
        ["Technique", "Test"]
    ).to_csv(os.path.join(tables_dir, "tests_without_failed_tests.csv"), index=False)

    return clean_results, clean_stats, df_tech


def write_without_failed_tests_summary(stats, clean_stats, df_tech, outdir):
    """Write a standalone summary that contains no failed test rows."""
    excluded = len(stats["all_failure_keys"])
    lines = [
        "# Detection coverage report — successful executions only\n",
        "This companion report removes every failed execution before calculating "
        "statistics, rendering charts, or exporting tables. A test is removed when "
        "its result status is `failed` or its Atomic log block records an execution "
        "failure, even if that test also produced an alert.\n",
        "## Overview\n",
        f"- Total tests recorded: **{stats['total_tests']}**",
        f"- Failed executions removed: **{excluded}**",
        f"- Tests remaining: **{clean_stats['total_tests']}**",
        f"- Detected: **{clean_stats['detected_count']}** "
        f"({clean_stats['detection_rate']:.1f}%)",
        f"- Undetected (including tests with no rule): **{clean_stats['undetected_count']}**",
        f"- Techniques with at least one non-failed test: **{clean_stats['total_techniques']}**\n",
        "## Technique classification\n",
    ]
    for status in ("Fully detected", "Partially detected", "Not detected", "No rule"):
        lines.append(f"- {status}: **{clean_stats['status_count'].get(status, 0)}** technique(s)")
    lines.extend([
        "\n## Technique detail\n",
        df_tech.to_markdown(index=False),
        "\n## Attached files\n",
        "- `tables/technique_detail_without_failed_tests.csv`",
        "- `tables/tests_without_failed_tests.csv`",
    ])
    with open(os.path.join(outdir, "report_without_failed_tests.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def write_summary_md(stats, df_tech, outdir):
    lines = []
    lines.append("# Detection coverage report — Atomic Red Team vs Elastic Rules\n")
    lines.append("## 1. Overview\n")
    lines.append(f"- Total tests recorded: **{stats['total_tests']}**")
    if stats["failed_tests"]:
        lines.append(f"- Tests excluded (execution failed, no alert produced): "
                     f"**{len(stats['failed_tests'])}** (see `tables/failed_tests.csv`)")
    if stats["counted_despite_failure"]:
        lines.append(f"- Tests that failed to run but still produced an alert - "
                     f"**counted, not excluded**: **{len(stats['counted_despite_failure'])}** "
                     f"(see `tables/failed_but_counted.csv`)")
    lines.append(f"- Tests considered for detection stats: **{stats['considered_count']}**")
    lines.append(f"- Techniques tested: **{stats['total_techniques']}**")
    lines.append(f"- Detected: **{stats['detected_count']}** "
                 f"({stats['detection_rate']:.1f}%)")
    lines.append(f"- Undetected (including techniques with no rule): "
                 f"**{stats['undetected_count']}**")
    lines.append(f"- Distinct rules triggered: **{len(stats['rule_freq'])}**\n")

    lines.append("## 2. Technique classification\n")
    for status, count in stats["status_count"].most_common():
        lines.append(f"- {status}: **{count}** technique(s)")
    lines.append("")

    lines.append("## 3. Top triggered rules\n")
    for name, count in stats["rule_freq"].most_common(10):
        lines.append(f"- {name}: {count} time(s)")
    lines.append("")

    lines.append("## 4. Technique detail\n")
    lines.append(df_tech.to_markdown(index=False))
    lines.append("")

    if stats["failed_tests"]:
        lines.append("## 5. Failed tests, excluded (no alert produced)\n")
        for r in stats["failed_tests"]:
            err = r.get("error_message") or "unknown error"
            code = r.get("exit_code")
            code_str = f" (exit code {code})" if code is not None else ""
            lines.append(f"- {r['technique']} test {r['test_number']}{code_str}: {err}")
        lines.append("")

    if stats["counted_despite_failure"]:
        lines.append("## 5b. Failed tests, still counted (alert was produced)\n")
        for r in stats["counted_despite_failure"]:
            err = r.get("error_message") or "unknown error"
            code = r.get("exit_code")
            code_str = f" (exit code {code})" if code is not None else ""
            lines.append(f"- {r['technique']} test {r['test_number']}{code_str}: {err}")
        lines.append("")

    lines.append("## Attached files\n")
    lines.append("- `charts/01_overview_donut.png`")
    lines.append("- `charts/02_technique_status_bar.png`")
    lines.append("- `charts/03_top_rules_bar.png`")
    lines.append("- `charts/04_technique_heatmap.png`")
    lines.append("- `tables/technique_detail.csv`")
    lines.append("- `tables/rule_frequency.csv`")
    lines.append("- `tables/failed_tests.csv`")
    lines.append("- `tables/all_failed_tests.json` (input for `main.py --exclude-failed-tests`)")
    lines.append("- `report_without_failed_tests.md` (companion report with every failed execution removed)")
    lines.append("- `tables/technique_detail_without_failed_tests.csv`")
    lines.append("- `tables/tests_without_failed_tests.csv`")
    if stats["counted_despite_failure"]:
        lines.append("- `tables/failed_but_counted.csv`")

    with open(os.path.join(outdir, "report_summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ----------------------------------------------------------------------
# 4. Default-rule vs custom-rule comparison
# ----------------------------------------------------------------------
def load_custom_rule_names(rules_dir):
    """Return top-level Elastic rule names from TOML files in rules_dir."""
    names = set()
    for root, _, files in os.walk(rules_dir):
        for filename in files:
            if not filename.endswith(".toml"):
                continue
            path = os.path.join(root, filename)
            try:
                with open(path, "rb") as f:
                    rule = tomllib.load(f)
            except (OSError, tomllib.TOMLDecodeError) as exc:
                print(f"[generate_report] Skipping unreadable custom rule {path}: {exc}")
                continue
            # Elastic rule TOMLs store the display name in [rule].  Keep the
            # top-level fallback for simple TOMLs used outside Elastic.
            name = rule.get("name")
            if not isinstance(name, str):
                name = rule.get("rule", {}).get("name")
            if isinstance(name, str) and name:
                names.add(name)
    return names


def load_windows_rule_techniques(rules_dir):
    """Return ATT&CK technique/sub-technique IDs from Windows rule TOMLs.

    Rule availability must be calculated from the selected rule collection,
    rather than from results.jsonl's ``has_rule`` field. That field describes
    the rules enabled during the combined run and cannot answer whether a
    technique had a *default* rule before custom rules were added.
    """
    techniques = set()
    for root, _, files in os.walk(rules_dir):
        for filename in files:
            if not filename.endswith(".toml"):
                continue
            path = os.path.join(root, filename)
            try:
                with open(path, "rb") as f:
                    rule = tomllib.load(f).get("rule", {})
            except (OSError, tomllib.TOMLDecodeError) as exc:
                print(f"[generate_report] Skipping unreadable rule {path}: {exc}")
                continue
            if "OS: Windows" not in rule.get("tags", []):
                continue
            for threat in rule.get("threat", []):
                for technique in threat.get("technique", []):
                    if technique.get("id"):
                        techniques.add(technique["id"])
                    for subtechnique in technique.get("subtechnique", []):
                        if subtechnique.get("id"):
                            techniques.add(subtechnique["id"])
    return techniques


def build_custom_comparison(baseline_results, custom_results, custom_rule_names,
                            custom_failed_keys):
    """Classify custom-run tests without crediting detections baseline had."""
    baseline_by_key = {
        (r["technique"], r["test_number"]): r for r in baseline_results
    }
    rows = []
    for custom in custom_results:
        key = (custom["technique"], custom["test_number"])
        baseline = baseline_by_key.get(key)
        baseline_detected = bool(baseline and baseline.get("alerts"))
        alert_names = sorted({a.get("name", "") for a in custom.get("alerts", [])})
        matching_custom_rules = sorted(set(alert_names) & custom_rule_names)
        custom_detected = bool(custom.get("alerts"))

        if baseline_detected:
            classification = "Detected (already detected by default rules)"
        elif matching_custom_rules:
            classification = "Detected with custom rules"
        elif custom_detected:
            classification = "Detected (not attributed to custom rules)"
        elif key in custom_failed_keys or custom.get("status") == "failed":
            classification = "Failed"
        else:
            classification = "Not detected"

        rows.append({
            "Technique": key[0],
            "Test": key[1],
            "Baseline status": baseline.get("status") if baseline else "Not present",
            "Custom-run status": custom.get("status"),
            "Classification": classification,
            "Custom rules that alerted": "; ".join(matching_custom_rules),
        })
    return rows


def write_custom_comparison(rows, outdir):
    """Add an auditable custom-rule attribution table and report section."""
    columns = [
        "Technique", "Test", "Baseline status", "Custom-run status",
        "Classification", "Custom rules that alerted",
    ]
    df = pd.DataFrame(rows, columns=columns).sort_values(["Technique", "Test"])
    tables_dir = os.path.join(outdir, "tables")
    df.to_csv(os.path.join(tables_dir, "test_detection_comparison.csv"), index=False)

    counts = Counter(row["Classification"] for row in rows)
    summary_path = os.path.join(outdir, "report_summary.md")
    with open(summary_path, "a", encoding="utf-8") as f:
        f.write("\n## 6. Custom-rule impact\n\n")
        f.write("A test is credited to custom rules only when the baseline did not "
                "detect it and a matching custom rule alerted in the custom run.\n\n")
        for label in (
            "Detected with custom rules",
            "Detected (already detected by default rules)",
            "Detected (not attributed to custom rules)",
            "Not detected",
            "Failed",
        ):
            f.write(f"- {label}: **{counts[label]}**\n")
        f.write("\nSee `tables/test_detection_comparison.csv` for every test.\n")


def build_detection_source_rows(results, custom_rule_names, default_rule_names, failed_keys):
    """Classify each current-run result by the rule type that detected it.

    This uses only output/results.jsonl.  If both a default and custom rule
    alert for the same test, the test is labelled as default-detected because
    the custom rule did not add coverage for that test.
    """
    rows = []
    for result in results:
        key = (result["technique"], result["test_number"])
        alert_names = sorted({a.get("name", "") for a in result.get("alerts", [])})
        matching_custom_rules = set(alert_names) & custom_rule_names
        matching_default_rules = set(alert_names) & default_rule_names
        # Alert documents expose a rule name rather than a stable rule ID. If
        # a name occurs in both collections, credit the default rule so it is
        # never falsely reported as coverage gained from a supplemental rule.
        custom_alerts = sorted(matching_custom_rules - matching_default_rules)
        default_alerts = sorted(set(alert_names) - set(custom_alerts))

        if default_alerts:
            classification = "Detected by default rules"
        elif custom_alerts:
            classification = "Detected with custom rules"
        elif key in failed_keys or result.get("status") == "failed":
            classification = "Failed"
        else:
            classification = "Not detected"

        rows.append({
            "Technique": key[0],
            "Test": key[1],
            "Classification": classification,
            "Default rules that alerted": "; ".join(default_alerts),
            "Custom rules that alerted": "; ".join(custom_alerts),
        })
    return rows


def write_detection_source_report(rows, outdir):
    """Write the current-run default-vs-custom attribution table/summary."""
    columns = [
        "Technique", "Test", "Classification", "Default rules that alerted",
        "Custom rules that alerted",
    ]
    df = pd.DataFrame(rows, columns=columns).sort_values(["Technique", "Test"])
    tables_dir = os.path.join(outdir, "tables")
    df.to_csv(os.path.join(tables_dir, "test_detection_source.csv"), index=False)

    counts = Counter(row["Classification"] for row in rows)
    with open(os.path.join(outdir, "report_summary.md"), "a", encoding="utf-8") as f:
        f.write("\n## 6. Detection source\n\n")
        f.write("Classified from alerts in this run. When both default and custom "
                "rules alert, the test is counted as default-detected.\n\n")
        for label in ("Detected by default rules", "Detected with custom rules",
                      "Not detected", "Failed"):
            f.write(f"- {label}: **{counts[label]}**\n")
        f.write("\nSee `tables/test_detection_source.csv` for every test.\n")
        f.write("\nComparison charts: `charts/05_default_rules_coverage.png`, "
                "`charts/06_default_plus_custom_coverage.png`, "
                "`charts/07_default_rules_heatmap.png`, "
                "`charts/08_default_plus_custom_heatmap.png`, "
                "`charts/09_default_rules_technique_status.png`, and "
                "`charts/10_default_plus_custom_technique_status.png`.\n")
        f.write("\nHeatmaps with every failed execution removed: "
                "`charts/11_default_rules_heatmap_without_failed_tests.png` and "
                "`charts/12_default_plus_custom_heatmap_without_failed_tests.png`.\n")


def chart_detection_coverage(detected, undetected, title, outpath):
    """Render a coverage donut that also works when no usable tests exist."""
    fig, ax = plt.subplots(figsize=(5, 5))
    sizes = [detected, undetected]
    if sum(sizes) == 0:
        ax.text(0.5, 0.5, "Chưa có kết quả test", ha="center", va="center", fontsize=14)
        ax.set_title(title + "\nKhông có dữ liệu", fontsize=12)
        ax.set_axis_off()
    else:
        wedges, _ = ax.pie(
            sizes, colors=[COLOR_GREEN, "#e1e0d9"], startangle=90,
            wedgeprops=dict(width=0.4, edgecolor="white"),
        )
        rate = 100 * detected / sum(sizes)
        ax.legend(wedges, [f"Detected ({detected})", f"Undetected ({undetected})"],
                  loc="center", frameon=False, fontsize=11)
        ax.set_title(f"{title}\n{rate:.1f}% được phát hiện trong {sum(sizes)} test", fontsize=12)
    fig.tight_layout()
    fig.savefig(outpath, dpi=150)
    plt.close(fig)


def results_for_rule_scope(results, available_techniques, custom_only_keys=None,
                           default_only=False):
    """Return results reclassified for one rule collection.

    For example, T1546.018 has no Windows default rule but does have a custom
    Windows rule. Its default-only rows must therefore be ``no_rule`` even
    though the combined pipeline recorded ``has_rule=true``.
    """
    scoped = copy.deepcopy(results)
    custom_only_keys = custom_only_keys or set()
    for result in scoped:
        key = (result["technique"], result["test_number"])
        has_rule = result["technique"] in available_techniques
        result["has_rule"] = has_rule
        if not has_rule:
            result["status"] = "no_rule"
            result["alerts"] = []
        elif default_only and key in custom_only_keys:
            result["status"] = "undetected"
            result["alerts"] = []
    return scoped


def write_detection_source_charts(rows, results, stats, outdir,
                                  default_techniques, custom_techniques):
    """Create charts excluding only failed executions without alerts."""
    chart_keys = {
        (result["technique"], result["test_number"])
        for result in results
        if (result["technique"], result["test_number"])
        not in stats["failed_keys"]
    }
    chart_rows = [
        row for row in rows
        if (row["Technique"], row["Test"]) in chart_keys
    ]
    counts = Counter(row["Classification"] for row in chart_rows)
    default_detected = counts["Detected by default rules"]
    custom_detected = counts["Detected with custom rules"]
    default_detected_techniques = {
        row["Technique"] for row in rows
        if row["Classification"] == "Detected by default rules"
    }
    custom_detected_techniques = {
        row["Technique"] for row in rows
        if row["Classification"] == "Detected with custom rules"
    }
    custom_only_keys = {
        (row["Technique"], row["Test"])
        for row in rows
        if row["Classification"] == "Detected with custom rules"
    }
    default_results = results_for_rule_scope(
        results, default_techniques | default_detected_techniques,
        custom_only_keys, default_only=True,
    )
    combined_results = results_for_rule_scope(
        results, default_techniques | custom_techniques |
        default_detected_techniques | custom_detected_techniques
    )
    default_chart_results = [
        result for result in default_results
        if (result["technique"], result["test_number"]) in chart_keys
    ]
    combined_chart_results = [
        result for result in combined_results
        if (result["technique"], result["test_number"]) in chart_keys
    ]
    default_chart_stats = compute_stats(default_chart_results, {})
    combined_chart_stats = compute_stats(combined_chart_results, {})
    default_undetected = max(0, default_chart_stats["considered_count"] - default_detected)
    combined_detected = default_detected + custom_detected
    combined_undetected = max(0, combined_chart_stats["considered_count"] - combined_detected)
    charts_dir = os.path.join(outdir, "charts")
    # Version 1 of the clean heatmap used this ambiguous filename and mixed
    # default/custom detections.  Remove it so a regenerated report cannot
    # leave a stale chart that is mistaken for the new default-only chart 11.
    legacy_clean_heatmap = os.path.join(
        charts_dir, "11_technique_heatmap_without_failed_tests.png"
    )
    if os.path.exists(legacy_clean_heatmap):
        os.remove(legacy_clean_heatmap)
    chart_detection_coverage(
        default_detected, default_undetected, "Tỷ lệ phát hiện với Prebuilt Rules",
        os.path.join(charts_dir, "05_default_rules_coverage.png"),
    )
    chart_detection_coverage(
        combined_detected, combined_undetected,
        "Tỷ lệ phát hiện sau khi bổ sung rule",
        os.path.join(charts_dir, "06_default_plus_custom_coverage.png"),
    )
    chart_technique_heatmap(
        default_chart_results,
        os.path.join(charts_dir, "07_default_rules_heatmap.png"),
        custom_only_keys=custom_only_keys, default_only=True,
        title="Kết quả phát hiện với từng Atomic Test với Prebuilt Rules",
        include_custom_legend=False,
    )
    chart_technique_heatmap(
        combined_chart_results,
        os.path.join(charts_dir, "08_default_plus_custom_heatmap.png"),
        custom_only_keys=custom_only_keys,
        title="Kết quả phát hiện với từng Atomic Test sau khi bổ sung rule",
    )
    # Keep legacy chart filenames for compatibility; every heatmap uses the
    # same input policy (failed tests without alerts are omitted).
    chart_custom_only_keys = custom_only_keys - stats["failed_keys"]
    chart_technique_heatmap(
        default_chart_results,
        os.path.join(charts_dir, "11_default_rules_heatmap_without_failed_tests.png"),
        custom_only_keys=chart_custom_only_keys,
        default_only=True,
        title="Kết quả phát hiện với từng Atomic Test với Prebuilt Rules",
        include_custom_legend=False,
    )
    chart_technique_heatmap(
        combined_chart_results,
        os.path.join(charts_dir, "12_default_plus_custom_heatmap_without_failed_tests.png"),
        custom_only_keys=chart_custom_only_keys,
        title="Kết quả phát hiện với từng Atomic Test sau khi bổ sung rule",
        include_custom_legend=True,
    )
    chart_technique_status(
        default_chart_stats, os.path.join(charts_dir, "09_default_rules_technique_status.png"),
        "Phân loại kết quả phát hiện theo kỹ thuật với Prebuilt Rules",
    )
    chart_technique_status(
        combined_chart_stats, os.path.join(charts_dir, "10_default_plus_custom_technique_status.png"),
        "Phân loại kết quả phát hiện theo kỹ thuật sau khi bổ sung rule",
    )


def generate_one_report(results_path, atomic_log_path, pipeline_log_path, outdir, top_rules=15):
    charts_dir = os.path.join(outdir, "charts")
    os.makedirs(charts_dir, exist_ok=True)
    results = load_results(results_path)
    log_failures = merge_failures(
        parse_atomic_log(atomic_log_path),
        parse_pipeline_log(pipeline_log_path),
    )
    stats = compute_stats(results, log_failures)
    chart_results = [
        result for result in results
        if (result["technique"], result["test_number"])
        not in stats["failed_keys"]
    ]
    chart_stats = compute_stats(chart_results, {})
    chart_overview_donut(chart_stats, os.path.join(charts_dir, "01_overview_donut.png"))
    chart_technique_status(chart_stats, os.path.join(charts_dir, "02_technique_status_bar.png"))
    chart_top_rules(chart_stats, os.path.join(charts_dir, "03_top_rules_bar.png"), top_rules)
    chart_technique_heatmap(
        chart_results, os.path.join(charts_dir, "04_technique_heatmap.png"),
        title="Ma trận phát hiện theo kỹ thuật và Atomic Test",
        include_custom_legend=False,
    )
    df_tech = export_tables(stats, outdir)
    write_summary_md(stats, df_tech, outdir)
    clean_results, clean_stats, clean_df_tech = export_without_failed_tests_tables(
        results, stats, outdir
    )
    write_without_failed_tests_summary(stats, clean_stats, clean_df_tech, outdir)
    return results, stats


# ----------------------------------------------------------------------
# 5. Main
# ----------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", default="output/results.jsonl",
                         help="Path to results.jsonl produced by the pipeline")
    parser.add_argument("--atomic-log", default="logs/atomic_stdout.log",
                        help="Path to atomic_stdout.log, scanned for per-test execution failures")
    parser.add_argument("--pipeline-log", default="logs/pipeline.log",
                        help="Path to pipeline.log, scanned for per-test failed statuses")
    parser.add_argument("--outdir", default="atomic_report",
                         help="Output directory for the report")
    parser.add_argument("--top-rules", type=int, default=15,
                        help="Number of rules to show in the top-rules chart")
    parser.add_argument("--compare-custom", action="store_true",
                        help="Generate baseline and custom-rule reports plus a per-test impact table")
    parser.add_argument("--baseline-results", default="output_original/results.jsonl")
    parser.add_argument("--baseline-atomic-log", default="log_original/atomic_stdout.log")
    parser.add_argument("--baseline-pipeline-log", default="log_original/pipeline.log")
    parser.add_argument("--baseline-outdir", default="atomic_report_original")
    parser.add_argument("--custom-results", default="output_backup/results.jsonl")
    parser.add_argument("--custom-atomic-log", default="logs_backup/atomic_stdout.log")
    parser.add_argument("--custom-pipeline-log", default="logs_backup/pipeline.log")
    parser.add_argument("--custom-outdir", default="atomic_report_custom")
    parser.add_argument("--custom-rules-dir",
                        default="/home/nqghuy/KLTN/detection-rules/custom-rules/rules")
    parser.add_argument("--default-rules-dir",
                        default="/home/nqghuy/KLTN/detection-rules/rules",
                        help="Directory containing the default Windows rule TOMLs")
    args = parser.parse_args()

    if args.compare_custom:
        baseline_results, _ = generate_one_report(
            args.baseline_results, args.baseline_atomic_log, args.baseline_pipeline_log,
            args.baseline_outdir, args.top_rules
        )
        custom_results, custom_stats = generate_one_report(
            args.custom_results, args.custom_atomic_log, args.custom_pipeline_log,
            args.custom_outdir, args.top_rules
        )
        custom_rule_names = load_custom_rule_names(args.custom_rules_dir)
        comparison = build_custom_comparison(
            baseline_results, custom_results, custom_rule_names, custom_stats["failed_keys"]
        )
        write_custom_comparison(comparison, args.custom_outdir)
        print(f"Baseline report generated at: {os.path.abspath(args.baseline_outdir)}")
        print(f"Custom-rule report generated at: {os.path.abspath(args.custom_outdir)}")
        return

    results, stats = generate_one_report(
        args.results, args.atomic_log, args.pipeline_log, args.outdir, args.top_rules
    )
    custom_rule_names = load_custom_rule_names(args.custom_rules_dir)
    default_rule_names = load_custom_rule_names(args.default_rules_dir)
    default_techniques = load_windows_rule_techniques(args.default_rules_dir)
    custom_techniques = load_windows_rule_techniques(args.custom_rules_dir)
    source_rows = build_detection_source_rows(
        results, custom_rule_names, default_rule_names, stats["failed_keys"]
    )
    write_detection_source_report(source_rows, args.outdir)
    write_detection_source_charts(
        source_rows, results, stats, args.outdir,
        default_techniques, custom_techniques,
    )

    print(f"Report generated at: {os.path.abspath(args.outdir)}")
    print(f"  {stats['considered_count']} tests considered "
          f"({len(stats['failed_tests'])} failed excluded) | "
          f"{stats['total_techniques']} techniques | "
          f"detection rate {stats['detection_rate']:.1f}%")


if __name__ == "__main__":
    main()
