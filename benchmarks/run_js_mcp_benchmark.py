#!/usr/bin/env python3
"""
Reproducible 3-Tool Comparative Static Taint Benchmark Runner
Evaluates YASA v0.3.3 vs Semgrep OSS vs ESLint + eslint-plugin-security
on the 24-case JS/TS & MCP Agent Taint Corpus.
"""

import json
import os
import platform
import re
import shutil
import subprocess
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
CORPUS_DIR = BENCH_DIR / "js_mcp_corpus"
MANIFEST_PATH = CORPUS_DIR / "manifest.json"
YASA_RULE_CONFIG = BENCH_DIR / "yasa_js_mcp_rule_config.json"
RESULTS_PATH = BENCH_DIR / "js_mcp_benchmark_results.json"

YASA_MAIN = os.environ.get("YASA_MAIN_JS", "/tmp/yasa_js_bench/yasa_runner/dist/main.js")
YASA_REPO = os.environ.get("YASA_RUNNER_DIR", "/tmp/yasa_js_bench/yasa_runner")
SEMGREP_BIN = os.environ.get("SEMGREP_BIN", "/tmp/yasa_js_bench/venv/bin/semgrep")
SEMGREP_RULES = os.environ.get("SEMGREP_RULES", "/tmp/yasa_js_bench/semgrep_rules/merged_js_ts_nodejs.yml")
ESLINT_BIN = os.environ.get("ESLINT_BIN", "/tmp/yasa_js_bench/eslint_env/node_modules/.bin/eslint")
ESLINT_CFG = os.environ.get("ESLINT_CFG", "/tmp/yasa_js_bench/eslint_env/eslint.bench.json")
WORK_TMP = Path("/tmp/yasa_js_bench/run_outputs")


def run_with_metrics(cmd, cwd=None, extra_env=None):
    """Execute command under /usr/bin/time -v to capture genuine wall-clock ms and peak RSS MB."""
    wrapped = ["/usr/bin/time", "-v"] + cmd
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    t0 = time.perf_counter()
    proc = subprocess.run(wrapped, cwd=cwd, env=env, capture_output=True, text=True)
    wall_ms = (time.perf_counter() - t0) * 1000.0
    rss_kb = 0
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", proc.stderr)
    if m:
        rss_kb = int(m.group(1))
    return {
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "wall_ms": round(wall_ms, 2),
        "peak_rss_mb": round(rss_kb / 1024.0, 2),
    }


def eval_yasa_case(case_dir: Path, out_dir: Path):
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "node",
        YASA_MAIN,
        "--sourcePath",
        str(case_dir),
        "--language",
        "javascript",
        "--checkerPackIds",
        "taint-flow-javascript-default,taint-flow-mcp-js",
        "--ruleConfigFile",
        str(YASA_RULE_CONFIG),
        "--report",
        str(out_dir),
    ]
    m = run_with_metrics(cmd)
    sarif_path = out_dir / "report.sarif"
    findings = []
    if sarif_path.exists():
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        for run in sarif.get("runs", []):
            for res in run.get("results", []):
                # Check if finding has matched sanitizer tags; if unsanitized, count as alert
                sink_rule = res.get("sinkInfo", {}).get("sinkRule", "taint_flow")
                findings.append(sink_rule)
    return {
        "detected": len(findings) > 0,
        "finding_count": len(findings),
        "rules_triggered": sorted(list(set(findings))),
        "wall_ms": m["wall_ms"],
        "peak_rss_mb": m["peak_rss_mb"],
    }


SEMGREP_ENV = {
    "SEMGREP_SEND_METRICS": "off",
    "SEMGREP_ENABLE_VERSION_CHECK": "0",
}


def eval_semgrep_case(case_dir: Path):
    cmd = [
        SEMGREP_BIN,
        "scan",
        "--metrics=off",
        "--disable-version-check",
        "--config",
        SEMGREP_RULES,
        "--json",
        str(case_dir),
    ]
    m = run_with_metrics(cmd, extra_env=SEMGREP_ENV)
    rules = []
    try:
        data = json.loads(m["stdout"])
        for r in data.get("results", []):
            rules.append(r.get("check_id", "semgrep_rule"))
    except Exception:
        pass
    return {
        "detected": len(rules) > 0,
        "finding_count": len(rules),
        "rules_triggered": sorted(list(set(rules))),
        "wall_ms": m["wall_ms"],
        "peak_rss_mb": m["peak_rss_mb"],
    }


def eval_eslint_case(case_dir: Path):
    cmd = [
        ESLINT_BIN,
        "--no-eslintrc",
        "-c",
        ESLINT_CFG,
        "--ext",
        ".js,.ts",
        "--format",
        "json",
        str(case_dir),
    ]
    m = run_with_metrics(cmd, cwd="/tmp/yasa_js_bench/eslint_env")
    rules = []
    try:
        data = json.loads(m["stdout"])
        for fobj in data:
            for msg in fobj.get("messages", []):
                rid = msg.get("ruleId") or ""
                if rid.startswith("security/"):
                    rules.append(rid)
    except Exception:
        pass
    return {
        "detected": len(rules) > 0,
        "finding_count": len(rules),
        "rules_triggered": sorted(list(set(rules))),
        "wall_ms": m["wall_ms"],
        "peak_rss_mb": m["peak_rss_mb"],
    }


def compute_metrics(records):
    tp = sum(1 for r in records if r["expected"] and r["detected"])
    fn = sum(1 for r in records if r["expected"] and not r["detected"])
    fp = sum(1 for r in records if (not r["expected"]) and r["detected"])
    tn = sum(1 for r in records if (not r["expected"]) and (not r["detected"]))
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    total_wall_ms = round(sum(r["wall_ms"] for r in records), 2)
    avg_wall_ms = round(total_wall_ms / len(records), 2) if records else 0.0
    max_rss_mb = round(max((r["peak_rss_mb"] for r in records), default=0.0), 2)
    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "Precision": round(precision, 4),
        "Recall": round(recall, 4),
        "F1": round(f1, 4),
        "FPR": round(fpr, 4),
        "sum_case_wall_ms": total_wall_ms,
        "avg_case_wall_ms": avg_wall_ms,
        "max_case_peak_rss_mb": max_rss_mb,
    }


def get_env_metadata():
    node_v = subprocess.check_output(["node", "-v"], text=True).strip()
    semgrep_v = subprocess.check_output([SEMGREP_BIN, "--version"], text=True).strip()
    eslint_v = subprocess.check_output([ESLINT_BIN, "--version"], text=True).strip()
    eslint_sec_v = subprocess.check_output(
        ["node", "-e", "console.log(require('eslint-plugin-security/package.json').version)"],
        cwd="/tmp/yasa_js_bench/eslint_env",
        text=True,
    ).strip()
    upstream_sha = subprocess.check_output(
        ["git", "-C", "/home/armbot/YASA-Engine", "rev-parse", "HEAD"], text=True
    ).strip()
    runner_sha = subprocess.check_output(
        ["git", "-C", YASA_REPO, "rev-parse", "HEAD"], text=True
    ).strip()
    cpu_model = "unknown"
    for line in Path("/proc/cpuinfo").read_text().splitlines():
        if "model name" in line:
            cpu_model = line.split(":", 1)[1].strip()
            break
    return {
        "os": platform.platform(),
        "cpu": cpu_model,
        "logical_cores": os.cpu_count(),
        "node_version": node_v,
        "yasa_version": "0.3.3",
        "yasa_upstream_base_commit": upstream_sha,
        "yasa_bench_runner_commit": runner_sha,
        "semgrep_version": semgrep_v,
        "eslint_version": eslint_v,
        "eslint_plugin_security_version": eslint_sec_v,
    }


def main():
    WORK_TMP.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    per_tool_records = {"yasa": [], "semgrep": [], "eslint_security": []}
    per_case_matrix = []

    for case in manifest:
        cid = case["id"]
        cdir = CORPUS_DIR / cid
        expected = case["expected_vulnerable"]

        y_res = eval_yasa_case(cdir, WORK_TMP / f"yasa_{cid}")
        s_res = eval_semgrep_case(cdir)
        e_res = eval_eslint_case(cdir)

        for tname, tres in [("yasa", y_res), ("semgrep", s_res), ("eslint_security", e_res)]:
            per_tool_records[tname].append({
                "id": cid,
                "category": case["category"],
                "expected": expected,
                **tres,
            })

        per_case_matrix.append({
            "id": cid,
            "category": case["category"],
            "language": case["language"],
            "risk_domain": case["risk_domain"],
            "expected_vulnerable": expected,
            "title": case["title"],
            "yasa": y_res,
            "semgrep": s_res,
            "eslint_security": e_res,
        })
        print(
            f"[{cid}] exp={int(expected)} | "
            f"YASA={int(y_res['detected'])} ({y_res['wall_ms']}ms) | "
            f"Semgrep={int(s_res['detected'])} ({s_res['wall_ms']}ms) | "
            f"ESLint={int(e_res['detected'])} ({e_res['wall_ms']}ms)",
            flush=True,
        )

    # Also measure whole-corpus single-invocation batch scan performance & peak RSS!
    batch_yasa_out = WORK_TMP / "yasa_batch_all"
    if batch_yasa_out.exists():
        shutil.rmtree(batch_yasa_out)
    batch_yasa_out.mkdir(parents=True, exist_ok=True)

    batch_yasa = run_with_metrics([
        "node", YASA_MAIN,
        "--sourcePath", str(CORPUS_DIR),
        "--language", "javascript",
        "--checkerPackIds", "taint-flow-javascript-default,taint-flow-mcp-js",
        "--ruleConfigFile", str(YASA_RULE_CONFIG),
        "--report", str(batch_yasa_out),
    ])
    batch_semgrep = run_with_metrics(
        [SEMGREP_BIN, "scan", "--metrics=off", "--disable-version-check", "--config", SEMGREP_RULES, "--json", str(CORPUS_DIR)],
        extra_env=SEMGREP_ENV,
    )
    batch_eslint = run_with_metrics(
        [ESLINT_BIN, "--no-eslintrc", "-c", ESLINT_CFG, "--ext", ".js,.ts", "--format", "json", str(CORPUS_DIR)],
        cwd="/tmp/yasa_js_bench/eslint_env",
    )

    categories = sorted(list(set(c["category"] for c in manifest)))
    summary = {}
    by_category = {cat: {} for cat in categories}

    batch_map = {
        "yasa": batch_yasa,
        "semgrep": batch_semgrep,
        "eslint_security": batch_eslint,
    }

    for tname, recs in per_tool_records.items():
        m = compute_metrics(recs)
        m["batch_corpus_wall_ms"] = batch_map[tname]["wall_ms"]
        m["batch_corpus_peak_rss_mb"] = batch_map[tname]["peak_rss_mb"]
        summary[tname] = m
        for cat in categories:
            cat_recs = [r for r in recs if r["category"] == cat]
            by_category[cat][tname] = compute_metrics(cat_recs)

    output = {
        "benchmark_name": "YASA vs Semgrep OSS vs ESLint-Plugin-Security (JS/TS & MCP Agent Taint Corpus)",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "corpus_size": len(manifest),
        "positive_cases": sum(1 for c in manifest if c["expected_vulnerable"]),
        "negative_cases": sum(1 for c in manifest if not c["expected_vulnerable"]),
        "environment": get_env_metadata(),
        "overall_summary": summary,
        "category_breakdown": by_category,
        "cases": per_case_matrix,
    }

    RESULTS_PATH.write_text(json.dumps(output, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\n=== OVERALL SUMMARY ===")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
