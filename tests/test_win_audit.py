"""Automated pytest suite verifying INF HWID/NTamd64 checks, safety gates, UAC script order & CLI."""

from __future__ import annotations

from pathlib import Path

from win_audit.cli import main as cli_main
from win_audit.dataset import build_demo_windows_audit
from win_audit.inf_verifier import verify_inf_compatibility
from win_audit.orchestrator import evaluate_and_plan_updates, generate_safe_uac_scripts


SAMPLE_INF_VALID = """
[Manufacturer]
%Realtek% = Realtek,NTamd64.10.0

[Realtek.NTamd64.10.0]
%CodecDesc% = IntcAzAudModel, HDAUDIO\\FUNC_01&VEN_10EC&DEV_0298&SUBSYS_14021028
"""

SAMPLE_INF_WRONG_OEM = """
[Manufacturer]
%Realtek% = Realtek,NTamd64.10.0

[Realtek.NTamd64.10.0]
%CodecDesc% = IntcAzAudModel, HDAUDIO\\FUNC_01&VEN_10EC&DEV_0298&SUBSYS_999917AA
"""


def test_inf_verifier_enforces_ntamd64_and_exact_subsys() -> None:
    target = "HDAUDIO\\FUNC_01&VEN_10EC&DEV_0298&SUBSYS_14021028"
    arch_ok, matched, _ = verify_inf_compatibility(SAMPLE_INF_VALID, target, require_exact_subsys=True)
    assert arch_ok is True and matched is True

    # Cross-OEM SUBSYS mismatch MUST be rejected when require_exact_subsys=True!
    arch_ok2, matched2, reason2 = verify_inf_compatibility(SAMPLE_INF_WRONG_OEM, target, require_exact_subsys=True)
    assert arch_ok2 is True and matched2 is False
    assert "SUBSYS" in reason2


def test_safety_gates_block_all_3_traps_and_order_network_last(tmp_path: Path) -> None:
    args = build_demo_windows_audit()
    report = evaluate_and_plan_updates(*args)

    assert report.blocked_unsafe_packages_count == 3
    assert report.approved_updates_count == 9
    assert report.already_current_count == 1
    assert report.manual_bios_usb_count == 1
    assert report.bitlocker_bios_warning is True
    assert report.driver_age_reduction_pct > 80.0

    ps1_path, bat_path = generate_safe_uac_scripts(report, args[-1], tmp_path)
    ps1_text = ps1_path.read_text(encoding="utf-8")
    assert bat_path.exists()
    assert "Checkpoint-Computer" in ps1_text
    assert "Suspend-BitLocker" in ps1_text
    # Chipset (Stage 1) must appear BEFORE Wi-Fi (Stage 6), which must appear BEFORE Defender (Stage 7)
    assert ps1_text.index("Stage 1") < ps1_text.index("Stage 2") < ps1_text.index("Stage 6") < ps1_text.index("Stage 7")
    # Blocked traps must NEVER appear in the install script
    assert "OtherOEM_Realtek" not in ps1_text
    assert "RST_RAID" not in ps1_text
    assert "DriverBooster" not in ps1_text


def test_cli_end_to_end(tmp_path: Path) -> None:
    out_dir = tmp_path / "outputs"
    chart_path = tmp_path / "win_audit.png"
    code = cli_main(["--out-dir", str(out_dir), "--chart", str(chart_path)])
    assert code == 0
    assert (out_dir / "system_audit_report.json").exists()
    assert (out_dir / "before_after_table.csv").exists()
    assert (out_dir / "uac_bundle" / "Install_All_Drivers.ps1").exists()
    assert (out_dir / "uac_bundle" / "EJECUTAR_ACTUALIZACION_DRIVERS.bat").exists()
    assert chart_path.exists() and chart_path.stat().st_size > 20_000
