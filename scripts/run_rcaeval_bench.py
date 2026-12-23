#!/usr/bin/env python3
"""Reproducible RCAEval benchmark harness: OpsPG Procedural Graph vs BARO & NSigma (0 LLM calls)."""
from __future__ import annotations

import argparse
import glob
import json
import os
import time
from pathlib import Path

from RCAEval.benchmark.evaluation import Evaluator
from RCAEval.benchmark.scoring import service_ranks, to_service
from RCAEval.classes.graph import Node as RcaNode
from RCAEval.e2e import baro, nsigma
from RCAEval.utility import read_data

from opspg.benchmarks.rcaeval_solver import OpsPGRCAEvalRunner


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark OpsPG Procedural Graph against RCAEval baselines")
    parser.add_argument(
        "--data-dir",
        default=os.path.expanduser("~/sregym-bench/rcaeval/data"),
        help="Path to downloaded RCAEval data/ directory containing RE1/ and/or RE2/",
    )
    parser.add_argument("--out-json", default=None, help="Optional JSON report output path")
    args = parser.parse_args()

    base = args.data_dir.rstrip("/")
    datasets = [
        ("RE1-OB", f"{base}/RE1/RE1-OB/*/*", "re1-ob"),
        ("RE1-SS", f"{base}/RE1/RE1-SS/*/*", "re1-ss"),
        ("RE1-TT", f"{base}/RE1/RE1-TT/*/*", "re1-tt"),
        ("RE2-OB", f"{base}/RE2/RE2-OB/*/*", "re2-ob"),
    ]

    runner = OpsPGRCAEvalRunner()
    methods = ("NSigma", "BARO", "OpsPG-Graph")
    overall = {m: Evaluator(max_k=5) for m in methods}
    overall_time = {m: 0.0 for m in methods}
    overall_cases = 0
    summary = {"datasets": {}, "overall": {}}

    print(f"{'Dataset':8s} | {'Cases':5s} | {'Method':14s} | {'AC@1':7s} | {'AC@3':7s} | {'AC@5':7s} | {'Avg@5':7s} | {'ms/case':8s} | {'LLM':4s}")
    print("-" * 92)

    for label, pattern, ds_key in datasets:
        cases = sorted(glob.glob(pattern))
        if not cases:
            continue
        evs = {m: Evaluator(max_k=5) for m in methods}
        times = {m: 0.0 for m in methods}
        n_valid = 0

        for idx, cdir in enumerate(cases):
            parent = os.path.basename(os.path.dirname(cdir))
            if "_" not in parent:
                continue
            inj_path = os.path.join(cdir, "inject_time.txt")
            mfile = os.path.join(cdir, "simple_metrics.csv")
            if not os.path.exists(mfile):
                mfile = os.path.join(cdir, "data.csv")
            if not (os.path.exists(inj_path) and os.path.exists(mfile)):
                continue

            gt_service, _ = parent.rsplit("_", 1)
            gt_node = RcaNode(to_service(gt_service), "unknown")
            inject_time = float(Path(inj_path).read_text(encoding="utf-8").strip())
            df = read_data(mfile)
            t_lat = read_data(os.path.join(cdir, "tracets_lat.csv")) if os.path.exists(os.path.join(cdir, "tracets_lat.csv")) else None
            t_err = read_data(os.path.join(cdir, "tracets_err.csv")) if os.path.exists(os.path.join(cdir, "tracets_err.csv")) else None
            l_ts = read_data(os.path.join(cdir, "logts.csv")) if os.path.exists(os.path.join(cdir, "logts.csv")) else None

            n_valid += 1
            overall_cases += 1

            for m_name, fn in (
                ("NSigma", lambda: nsigma(df, inject_time=inject_time, dataset=ds_key)["ranks"]),
                ("BARO", lambda: baro(df, inject_time=inject_time, dataset=ds_key)["ranks"]),
                (
                    "OpsPG-Graph",
                    lambda: runner.localize(
                        f"{label}-{idx}",
                        df,
                        inject_time,
                        tracets_lat_df=t_lat,
                        tracets_err_df=t_err,
                        logts_df=l_ts,
                    )["ranks"],
                ),
            ):
                t0 = time.perf_counter()
                try:
                    ranks = fn()
                except Exception:
                    ranks = []
                dt = (time.perf_counter() - t0) * 1000.0
                times[m_name] += dt
                overall_time[m_name] += dt
                sr = service_ranks(ranks)
                evs[m_name].add_case(sr, gt_node)
                overall[m_name].add_case(sr, gt_node)

        ds_report = {}
        for m in methods:
            ev = evs[m]
            rec = {
                "cases": n_valid,
                "ac1": round(ev.accuracy(1) * 100, 2),
                "ac3": round(ev.accuracy(3) * 100, 2),
                "ac5": round(ev.accuracy(5) * 100, 2),
                "avg5": round(ev.average(5) * 100, 2),
                "ms_per_case": round(times[m] / max(1, n_valid), 2),
                "llm_calls": 0,
            }
            ds_report[m] = rec
            print(
                f"{label:8s} | {n_valid:5d} | {m:14s} | {rec['ac1']:6.1f}% | {rec['ac3']:6.1f}% | "
                f"{rec['ac5']:6.1f}% | {rec['avg5']:6.1f}% | {rec['ms_per_case']:7.1f}ms |    0"
            )
        summary["datasets"][label] = ds_report
        print("-" * 92)

    print("=== OVERALL ===")
    for m in methods:
        ev = overall[m]
        rec = {
            "cases": overall_cases,
            "ac1": round(ev.accuracy(1) * 100, 2),
            "ac3": round(ev.accuracy(3) * 100, 2),
            "ac5": round(ev.accuracy(5) * 100, 2),
            "avg5": round(ev.average(5) * 100, 2),
            "ms_per_case": round(overall_time[m] / max(1, overall_cases), 2),
            "llm_calls": 0,
        }
        summary["overall"][m] = rec
        print(
            f"{'ALL':8s} | {overall_cases:5d} | {m:14s} | {rec['ac1']:6.1f}% | {rec['ac3']:6.1f}% | "
            f"{rec['ac5']:6.1f}% | {rec['avg5']:6.1f}% | {rec['ms_per_case']:7.1f}ms |    0"
        )

    if args.out_json:
        Path(args.out_json).write_text(json.dumps(summary, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
