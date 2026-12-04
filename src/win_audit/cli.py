"""CLI entrypoint for Windows System Audit, INF Verifier & Safe UAC Update Orchestrator."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from win_audit.dataset import build_demo_windows_audit
from win_audit.orchestrator import evaluate_and_plan_updates, generate_safe_uac_scripts
from win_audit.plotting import render_win_audit_dashboard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Windows hardware/drivers, verify safety gates & generate UAC installer.")
    parser.add_argument("--out-dir", type=Path, default=Path("outputs"), help="Directory for JSON/CSV reports & generated UAC scripts.")
    parser.add_argument(
        "--chart",
        type=Path,
        default=Path("assets/win_audit_overview.png"),
        help="Path for the 4-panel executive PNG dashboard.",
    )
    args = parser.parse_args(argv)

    audit_date, model, os_build, ram_cfg, security, storage, records = build_demo_windows_audit()
    report = evaluate_and_plan_updates(audit_date, model, os_build, ram_cfg, security, storage, records)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "system_audit_report.json").write_text(json.dumps(report.model_dump(), indent=2), encoding="utf-8")

    with (args.out_dir / "before_after_table.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(report.before_after[0].model_dump().keys()))
        writer.writeheader()
        for row in report.before_after:
            writer.writerow(row.model_dump())

    ps1_path, bat_path = generate_safe_uac_scripts(report, records, args.out_dir / "uac_bundle")
    render_win_audit_dashboard(report, args.chart)

    print(f"Windows System Audit Complete | {report.system_model} | {report.os_build}")
    print(
        f"  Approved Safe Updates: {report.approved_updates_count} | Already Current: {report.already_current_count} | "
        f"Blocked Unsafe Traps: {report.blocked_unsafe_packages_count} | Manual BIOS USB: {report.manual_bios_usb_count}"
    )
    print(
        f"  Honest Measurable Age Reduction: {report.avg_driver_age_before_days:.1f}d -> {report.avg_driver_age_after_days:.1f}d "
        f"(-{report.driver_age_reduction_pct:.1f}%) | BitLocker BIOS Warning: {report.bitlocker_bios_warning}"
    )
    print(f"  Generated UAC Bundle: {ps1_path} & {bat_path}")
    print(f"Artifacts written to: {args.out_dir} and {args.chart}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
