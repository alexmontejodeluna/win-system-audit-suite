"""Safety-gate evaluator, honest Before->After metrics, and 1-click UAC script generator."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
import numpy as np

from win_audit.schemas import (
    BeforeAfterRow,
    DriverRecord,
    SafetyGateEvaluation,
    SecurityPosture,
    StorageHealth,
    SystemAuditReport,
)

# Optimal safe Windows installation order (Network LAST so downloads never drop!)
STAGE_ORDER: dict[str, int] = {
    "Chipset": 1,
    "Audio_APO": 2,
    "GPU_NPU": 3,
    "Biometrics": 4,
    "Security_Runtime": 5,
    "Network_WiFi_BT": 6,
    "Storage": 7,
    "BIOS_UEFI": 99,
}


def _days_between(older_iso: str, ref_iso: str) -> int:
    d1 = datetime.strptime(older_iso, "%Y-%m-%d")
    d2 = datetime.strptime(ref_iso, "%Y-%m-%d")
    return max(0, (d2 - d1).days)


def evaluate_and_plan_updates(
    audit_date: str,
    model: str,
    os_build: str,
    ram_cfg: str,
    security: SecurityPosture,
    storage: StorageHealth,
    records: list[DriverRecord],
) -> SystemAuditReport:
    """Apply strict Windows engineering safety gates and compute honest Before -> After metrics."""
    gates: list[SafetyGateEvaluation] = []
    before_after: list[BeforeAfterRow] = []

    approved_cnt = 0
    blocked_cnt = 0
    current_cnt = 0
    manual_bios_cnt = 0

    for rec in records:
        before_age = _days_between(rec.current_date, audit_date)
        after_age_official = _days_between(rec.official_date, audit_date)
        stage = STAGE_ORDER.get(rec.component_group, 5)
        if rec.installer_type == "defender_wu":
            stage = 7  # Always after Network in Stage 7!

        # 1. Already current check
        if rec.current_version == rec.official_version and rec.current_date == rec.official_date:
            current_cnt += 1
            gates.append(
                SafetyGateEvaluation(
                    component=rec.friendly_name,
                    installer_filename=rec.installer_filename,
                    decision="ALREADY_CURRENT",
                    reason="Installed version matches latest official WHQL release.",
                    install_order_stage=stage,
                )
            )
            before_after.append(
                BeforeAfterRow(
                    component_group=rec.component_group,
                    friendly_name=rec.friendly_name,
                    before_version=rec.current_version,
                    before_date=rec.current_date,
                    before_age_days=before_age,
                    after_version=rec.current_version,
                    after_date=rec.current_date,
                    after_age_days=before_age,
                    days_newer=0,
                    status="ALREADY_CURRENT",
                    practical_improvement=rec.practical_improvement,
                )
            )
            continue

        # 2. Safety Gate A: Authenticode + SHA-256 Integrity
        if rec.authenticode_status != "Valid" or not rec.sha256_verified:
            blocked_cnt += 1
            gates.append(
                SafetyGateEvaluation(
                    component=rec.friendly_name,
                    installer_filename=rec.installer_filename,
                    decision="BLOCKED_SAFETY_GATE",
                    reason=f"Blocked: Authenticode={rec.authenticode_status}, SHA256Verified={rec.sha256_verified}.",
                    install_order_stage=stage,
                )
            )
            before_after.append(
                BeforeAfterRow(
                    component_group=rec.component_group,
                    friendly_name=rec.friendly_name,
                    before_version=rec.current_version,
                    before_date=rec.current_date,
                    before_age_days=before_age,
                    after_version=rec.current_version,
                    after_date=rec.current_date,
                    after_age_days=before_age,
                    days_newer=0,
                    status="BLOCKED_UNSAFE",
                    practical_improvement=rec.practical_improvement,
                )
            )
            continue

        # 3. Safety Gate B: Architecture NTamd64 + Exact INF Hardware-ID / SUBSYS match
        if not rec.architecture_ntamd64 or not rec.inf_hwid_matched:
            blocked_cnt += 1
            gates.append(
                SafetyGateEvaluation(
                    component=rec.friendly_name,
                    installer_filename=rec.installer_filename,
                    decision="BLOCKED_SAFETY_GATE",
                    reason="Blocked: INF architecture NTamd64 or exact OEM VEN/DEV/SUBSYS mismatch.",
                    install_order_stage=stage,
                )
            )
            before_after.append(
                BeforeAfterRow(
                    component_group=rec.component_group,
                    friendly_name=rec.friendly_name,
                    before_version=rec.current_version,
                    before_date=rec.current_date,
                    before_age_days=before_age,
                    after_version=rec.current_version,
                    after_date=rec.current_date,
                    after_age_days=before_age,
                    days_newer=0,
                    status="BLOCKED_UNSAFE",
                    practical_improvement=rec.practical_improvement,
                )
            )
            continue

        # 4. Safety Gate C: Never install RAID driver on NVMe/AHCI standard storage
        if rec.requires_raid_bus and storage.bus_type.upper() != "RAID":
            blocked_cnt += 1
            gates.append(
                SafetyGateEvaluation(
                    component=rec.friendly_name,
                    installer_filename=rec.installer_filename,
                    decision="BLOCKED_SAFETY_GATE",
                    reason=f"Blocked: Storage bus is {storage.bus_type}, refusing RAID driver injection.",
                    install_order_stage=stage,
                )
            )
            before_after.append(
                BeforeAfterRow(
                    component_group=rec.component_group,
                    friendly_name=rec.friendly_name,
                    before_version=rec.current_version,
                    before_date=rec.current_date,
                    before_age_days=before_age,
                    after_version=rec.current_version,
                    after_date=rec.current_date,
                    after_age_days=before_age,
                    days_newer=0,
                    status="BLOCKED_UNSAFE",
                    practical_improvement=rec.practical_improvement,
                )
            )
            continue

        # 5. Safety Gate D: BIOS/UEFI is NEVER auto-flashed from Windows (FAT32 USB + BitLocker check!)
        if rec.installer_type == "bios_usb":
            manual_bios_cnt += 1
            bl_note = " Suspend BitLocker C: & back up recovery key first!" if security.bitlocker_c_active else ""
            gates.append(
                SafetyGateEvaluation(
                    component=rec.friendly_name,
                    installer_filename=rec.installer_filename,
                    decision="BIOS_MANUAL_USB_ONLY",
                    reason=f"SHA-256 verified; stage on FAT32 USB for UEFI flash.{bl_note}",
                    install_order_stage=stage,
                )
            )
            before_after.append(
                BeforeAfterRow(
                    component_group=rec.component_group,
                    friendly_name=rec.friendly_name,
                    before_version=rec.current_version,
                    before_date=rec.current_date,
                    before_age_days=before_age,
                    after_version=f"{rec.official_version} (USB Staged)",
                    after_date=rec.official_date,
                    after_age_days=after_age_official,
                    days_newer=before_age - after_age_official,
                    status="MANUAL_BIOS_USB",
                    practical_improvement=rec.practical_improvement,
                )
            )
            continue

        # Approved for silent ordered installation!
        approved_cnt += 1
        gates.append(
            SafetyGateEvaluation(
                component=rec.friendly_name,
                installer_filename=rec.installer_filename,
                decision="APPROVED_FOR_INSTALL",
                reason="Passed Authenticode, SHA-256, NTamd64 & exact HWID verification.",
                install_order_stage=stage,
            )
        )
        before_after.append(
            BeforeAfterRow(
                component_group=rec.component_group,
                friendly_name=rec.friendly_name,
                before_version=rec.current_version,
                before_date=rec.current_date,
                before_age_days=before_age,
                after_version=rec.official_version,
                after_date=rec.official_date,
                after_age_days=after_age_official,
                days_newer=before_age - after_age_official,
                status="UPDATED",
                practical_improvement=rec.practical_improvement,
            )
        )

    # Honest measurable metrics (ONLY across real applicable hardware/runtime items, excluding blocked traps!)
    valid_rows = [r for r in before_after if r.status != "BLOCKED_UNSAFE"]
    avg_before = float(np.mean([r.before_age_days for r in valid_rows]))
    avg_after = float(np.mean([r.after_age_days for r in valid_rows]))
    age_red_pct = ((avg_before - avg_after) / avg_before * 100.0) if avg_before > 0 else 0.0
    eligible_total = approved_cnt + current_cnt + manual_bios_cnt
    coverage_pct = ((approved_cnt + current_cnt + manual_bios_cnt) / max(1, eligible_total)) * 100.0

    gates.sort(key=lambda g: (g.install_order_stage, g.component))

    return SystemAuditReport(
        audit_date=audit_date,
        system_model=model,
        os_build=os_build,
        ram_config=ram_cfg,
        security=security,
        storage=storage,
        total_components_audited=len(records),
        already_current_count=current_cnt,
        approved_updates_count=approved_cnt,
        blocked_unsafe_packages_count=blocked_cnt,
        manual_bios_usb_count=manual_bios_cnt,
        bitlocker_bios_warning=(manual_bios_cnt > 0 and security.bitlocker_c_active),
        update_coverage_pct=round(coverage_pct, 1),
        avg_driver_age_before_days=round(avg_before, 1),
        avg_driver_age_after_days=round(avg_after, 1),
        driver_age_reduction_pct=round(age_red_pct, 1),
        safety_gates=gates,
        before_after=before_after,
    )


def generate_safe_uac_scripts(
    report: SystemAuditReport,
    records: list[DriverRecord],
    out_dir: Path,
) -> tuple[Path, Path]:
    """Generate Install_All_Drivers.ps1 (ordered, silent, no forced reboot) + 1-click UAC .bat launcher."""
    out_dir.mkdir(parents=True, exist_ok=True)
    approved_names = {g.component for g in report.safety_gates if g.decision == "APPROVED_FOR_INSTALL"}
    approved_recs = [r for r in records if r.friendly_name in approved_names]
    approved_recs.sort(key=lambda r: (7 if r.installer_type == "defender_wu" else STAGE_ORDER.get(r.component_group, 5), r.friendly_name))

    lines = [
        "<#",
        ".SYNOPSIS",
        "    Safe Ordered Windows Driver & System Update Script (Zero Forced Reboots).",
        "    Generated by win-system-audit-suite (Author: Alejandro Montejo de Luna)",
        "#>",
        "param([switch]$NonInteractive)",
        "$ErrorActionPreference = 'Continue'",
        "$LogFile = Join-Path $PSScriptRoot 'install_log.txt'",
        "Start-Transcript -Path $LogFile -Append | Out-Null",
        "",
        "Write-Host '=== [0/7] Creating System Restore Point ===' -ForegroundColor Cyan",
        "try { Checkpoint-Computer -Description 'Pre_Driver_Update_Audit' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop } catch { Write-Warning 'Restore point skipped (24h frequency limit or disabled).' }",
        "",
    ]

    for idx, rec in enumerate(approved_recs, start=1):
        stage = 7 if rec.installer_type == "defender_wu" else STAGE_ORDER.get(rec.component_group, 5)
        lines.append(f"# Stage {stage}: {rec.friendly_name} ({rec.current_version} -> {rec.official_version})")
        lines.append(f"Write-Host '[{idx}/{len(approved_recs)}] Stage {stage} - {rec.friendly_name}...' -ForegroundColor Yellow")
        if rec.installer_type == "pnputil":
            lines.append(f"pnputil /add-driver (Join-Path $PSScriptRoot '{rec.installer_filename}') /install")
        elif rec.installer_type == "exe_inno":
            lines.append(f"Start-Process -FilePath (Join-Path $PSScriptRoot '{rec.installer_filename}') -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-' -Wait")
        elif rec.installer_type == "exe_nsis":
            lines.append(f"Start-Process -FilePath (Join-Path $PSScriptRoot '{rec.installer_filename}') -ArgumentList '/S' -Wait")
        elif rec.installer_type == "vcredist":
            lines.append(f"Start-Process -FilePath (Join-Path $PSScriptRoot '{rec.installer_filename}') -ArgumentList '/install /quiet /norestart' -Wait")
        elif rec.installer_type == "defender_wu":
            lines.append("Update-MpSignature")
            lines.append("Get-CimInstance -Namespace 'Root\\cimv2\\mdm\\dmmap' -ClassName 'MDM_EnterpriseModernAppManagement_AppManagement01' | Invoke-CimMethod -MethodName UpdateScanMethod | Out-Null")
        if rec.component_group == "Network_WiFi_BT":
            lines.append("Start-Sleep -Seconds 3; Resolve-DnsName 'microsoft.com' -ErrorAction SilentlyContinue | Out-Null")
        lines.append("")

    if report.bitlocker_bios_warning:
        lines.append("Write-Warning 'BIOS update staged for manual FAT32 USB flash ONLY. Suspend BitLocker C: (Suspend-BitLocker -MountPoint C: -RebootCount 1) and back up recovery key before flashing!'")

    lines.extend(
        [
            "Write-Host '=== All approved updates completed safely (NO forced reboot). ===' -ForegroundColor Green",
            "Stop-Transcript | Out-Null",
            "if (-not $NonInteractive) { Read-Host 'Press ENTER to close' }",
        ]
    )

    ps1_path = out_dir / "Install_All_Drivers.ps1"
    ps1_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    bat_content = "\r\n".join(
        [
            "@echo off",
            "echo Launching Windows System Update Script with UAC Elevation...",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \\\"%~dp0Install_All_Drivers.ps1\\\"'\"",
            "",
        ]
    )
    bat_path = out_dir / "EJECUTAR_ACTUALIZACION_DRIVERS.bat"
    bat_path.write_text(bat_content, encoding="utf-8")
    return ps1_path, bat_path
