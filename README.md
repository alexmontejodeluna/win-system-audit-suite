# Windows System Audit & Safe Driver Update Suite (`win-system-audit-suite`)

![Windows System Audit & Safe Update Dashboard](assets/win_audit_overview.png)

## Why This Project Exists

Most third-party "driver booster" utilities inject unverified, cross-OEM, or mismatched drivers onto Windows machines—breaking audio APOs (DTS/Nahimic), injecting RAID drivers onto NVMe/AHCI storage buses, cutting Wi-Fi mid-download, or triggering BitLocker recovery loops after careless BIOS flashes.

**`win-system-audit-suite`** implements a rigorous, 100% offline-capable Windows Systems Engineering audit and safe update orchestration workflow combining:

1. **Read-Only Live PowerShell 5.1+ Collector (`scripts/collect_windows_audit.ps1`)**:
   - Checks elevation (`IsAdmin`) first without modifying the host.
   - Audits Windows build, baseboard/BIOS, CPU, configured RAM speed, SSD SMART health & bus type (`NVMe`/`AHCI` vs `RAID`), TPM 2.0, Secure Boot + **UEFI CA 2023** status, **BitLocker C:** (via `manage-bde` if Admin, or Shell `System.Volume.BitLockerProtection` if standard user), and Microsoft Defender status.
   - Queries **live PnP device properties** (`Get-PnpDeviceProperty` using `DEVPKEY_Device_DriverVersion`, `DriverDate`, `DriverInfPath`, `HardwareIds`, `ProblemCode`, and `DN_NEED_RESTART`) instead of stale WMI `Win32_PnPSignedDriver` cache.
   - Inventories installed apps via Registry `Uninstall` hives—**never** calling `Win32_Product`.
2. **Pre-Install Safety Gates & `.inf` Hardware-ID Verifier (`src/win_audit/inf_verifier.py` & `orchestrator.py`)**:
   - Parses real `.inf` files to enforce **`NTamd64`** architecture compatibility and exact **`VEN/DEV/SUBSYS`** OEM Hardware-ID matching for audio/APO/OEM-specific packages.
   - Enforces **Authenticode `Valid`** + **SHA-256** verification on every package (blocking unsigned third-party utilities).
   - Blocks RAID controller driver injection when the storage bus is standard `NVMe` or `AHCI`.
   - Stages BIOS/UEFI updates exclusively for **manual FAT32 USB flashing** (never blind in-OS flashing) with an explicit **BitLocker suspension + recovery key warning** when C: protection is active.
3. **Deterministic 1-Click UAC Installer Bundle Generator (`Install_All_Drivers.ps1` + `EJECUTAR_ACTUALIZACION_DRIVERS.bat`)**:
   - Creates a Windows System Restore Point (`Checkpoint-Computer`) first.
   - Orders silent, zero-forced-reboot installations strictly: **Stage 1 Chipset → Stage 2 Audio/APOs → Stage 3 GPU & AI NPU → Stage 4 Biometrics → Stage 5 Runtimes (VC++) → Stage 6 Paired Wi-Fi + Bluetooth (LAST + DNS check) → Stage 7 Defender (`Update-MpSignature`) + official MDM Microsoft Store scan**.
4. **Honest Measurable Reporting**:
   - Reports exact **Before → After** version tables, update coverage, and measurable driver-age reduction in days—without fabricating unmeasured FPS or synthetic speedup claims.

---

## Verified Benchmark Results (Synthetic Windows 11 24H2 Audit)

Executed cleanly from `python -m win_audit.cli --out-dir outputs --chart assets/win_audit_overview.png`:

| Metric | Verified Result |
| --- | --- |
| Audited Components | `14` total packages (`Contoso-Book 14 Pro`, Windows 11 Pro 24H2) |
| Approved Safe Updates (Ordered Stages 1–7) | `9` packages |
| Already Current (Skipped Cleanly) | `1` package (IR Camera & Precision Touchpad) |
| **Unsafe Traps Blocked by Safety Gates** | **`3 / 3` (100% caught)** |
| Manual BIOS / UEFI USB Staged | `1` (`1.12.0 → 1.18.0`, BitLocker Warning Active) |
| **Honest Measurable Avg Driver Age Reduction** | **`841.6 days → 43.9 days` (`-94.8%`)** |
| Applicable Official Update Coverage | `100.0%` |
| Automated Verification | `3/3 pytest` passed (`0.65s`) + `0` PowerShell 5.1 parse errors |

### Safety-Gate Traps Blocked (Never Written to `Install_All_Drivers.ps1`)

| Candidate Package | Safety Gate Decision | Exact Reason |
| --- | --- | --- |
| `OtherOEM_Realtek_6.0.9799.inf` | `BLOCKED_SAFETY_GATE` | Cross-OEM `SUBSYS` mismatch in `.inf` (would break internal speakers / OEM APOs) |
| `RST_RAID_20.1.inf` | `BLOCKED_SAFETY_GATE` | Storage bus is standard `NVMe` — refusing RAID controller driver injection |
| `DriverBooster_Unofficial.exe` | `BLOCKED_SAFETY_GATE` | Failed Authenticode signature (`Unsigned`) and SHA-256 verification |
| `Contoso14P_BIOS_1.18.0.bin` | `BIOS_MANUAL_USB_ONLY` | Staged for FAT32 USB flash ONLY; warns to run `Suspend-BitLocker -MountPoint C: -RebootCount 1` first |

### Before → After Audit Table (Applicable Components)

| Stage / Group | Component | Before | After | Age Delta | Practical Improvement |
| --- | --- | --- | --- | --- | --- |
| Stage 1 · Chipset | Platform Chipset INF & Power Management | `10.1.19600.8418` (`991d`) | `10.1.20115.8620` (`81d`) | `-910d` | Modern Standby S0ix power states & PCIe ASPM stability |
| Stage 2 · Audio APO | Realtek Audio Codec + OEM APO | `6.0.9582.1` (`1128d`) | `6.0.9768.1` (`57d`) | `-1071d` | Fixes sleep-resume pops & preserves OEM APO vs generic HD Audio |
| Stage 3 · GPU / NPU | Integrated GPU Graphics Driver (WHQL) | `31.0.101.5333` (`1017d`) | `32.0.101.6651` (`16d`) | `-1001d` | DirectX 12/Vulkan security fixes, AV1 decode, WDDM 3.2 |
| Stage 3 · GPU / NPU | On-Device AI NPU Accelerator Driver | `32.0.100.2540` (`906d`) | `32.0.100.3812` (`36d`) | `-870d` | Windows Studio Effects & ONNX DirectML NPU stability |
| Stage 4 · Biometrics | Fingerprint Biometric Sensor | `3.4.512.110` (`1176d`) | `3.4.820.410` (`104d`) | `-1072d` | Faster Windows Hello resume-from-sleep recognition |
| Stage 4 · Biometrics | IR Camera & Precision Touchpad | `10.0.26100.2152` (`50d`) | `10.0.26100.2152` (`50d`) | `0d` | Already on latest WHQL release (no redundant reinstall) |
| Stage 5 · Runtime | Visual C++ 2015-2022 Redistributable (x64) | `14.38.33135.0` (`1050d`) | `14.42.34438.0` (`55d`) | `-995d` | Clean in-place update with zero duplicate Uninstall entries |
| Stage 6 · Network | Wi-Fi 7 Wireless Adapter (Branch `23.110`) | `23.40.0.4` (`1005d`) | `23.110.0.5` (`22d`) | `-983d` | WPA3/6GHz roaming fixes, CVE patches, installed LAST |
| Stage 6 · Network | Wireless Bluetooth Adapter (Branch `23.110`) | `23.40.0.2` (`1005d`) | `23.110.0.3` (`22d`) | `-983d` | Paired with Wi-Fi `23.110` to prevent LE Audio coexistence drops |
| Stage 7 · Security | Microsoft Defender Signatures & Platform | `1.421.110.0` (`2d`) | `1.421.245.0` (`0d`) | `-2d` | Fresh signatures + WU & official MDM Microsoft Store scan |
| Manual USB · BIOS | System BIOS / UEFI (`UEFI CA 2023` Ready) | `1.12.0` (`928d`) | `1.18.0 (USB Staged)` (`40d`) | `-888d` | CPU microcode & SMM fixes; FAT32 USB only after BitLocker suspend |

---

## Quickstart

### 1. Run a Live Read-Only Audit on Your Own Windows PC (PowerShell 5.1+)

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\collect_windows_audit.ps1 -OutputJson .\live_audit_snapshot.json
```

> **100% Read-Only:** Does not install drivers, modify Registry keys, flash firmware, or transmit telemetry. Runs cleanly in both Standard User and Administrator shells.

### 2. Run the Python Safety-Gate Verifier, UAC Bundle Generator & Dashboard

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m win_audit.cli --out-dir outputs --chart assets/win_audit_overview.png
.venv\Scripts\python.exe -m pytest -v
```

Generated artifacts:
- `outputs/system_audit_report.json` — full Pydantic-validated JSON report
- `outputs/before_after_table.csv` — structured Before → After CSV table
- `outputs/uac_bundle/Install_All_Drivers.ps1` — ordered silent update script (with Restore Point, `-NonInteractive`, transcript log, DNS check after Wi-Fi, and BitLocker BIOS reminder)
- `outputs/uac_bundle/EJECUTAR_ACTUALIZACION_DRIVERS.bat` — 1-click UAC elevation wrapper
- `assets/win_audit_overview.png` — 4-panel executive dashboard

---

## Repository Structure

```text
win-system-audit-suite/
├── scripts/
│   └── collect_windows_audit.ps1    # Live read-only Windows 10/11 PowerShell collector
├── src/win_audit/
│   ├── schemas.py                   # Pydantic v2 models for posture, SMART, gates & tables
│   ├── inf_verifier.py              # Real .inf parser for NTamd64 & VEN/DEV/SUBSYS matching
│   ├── dataset.py                   # Anonymous Windows 11 24H2 audit scenario with 3 safety traps
│   ├── orchestrator.py              # Safety gates, honest metrics & UAC bundle generator
│   ├── plotting.py                  # 4-panel executive Matplotlib dashboard
│   └── cli.py                       # Reproducible CLI entrypoint
├── tests/
│   └── test_win_audit.py            # Automated tests for INF parsing, safety gates & CLI
├── assets/
│   └── win_audit_overview.png       # Generated 4-panel dashboard
└── pyproject.toml
```

---

## Author

**Alejandro Montejo de Luna** — AI Specialist | Data Analytics | Cybersecurity  
MIT License — see [LICENSE](LICENSE).
