"""Anonymous synthetic Windows 11 24H2 system audit dataset (zero personal host data)."""

from __future__ import annotations

from win_audit.schemas import DriverRecord, SecurityPosture, StorageHealth


def build_demo_windows_audit() -> tuple[str, str, str, str, SecurityPosture, StorageHealth, list[DriverRecord]]:
    """Build a realistic anonymous Windows 11 Pro 24H2 laptop audit (Contoso-Book 14 Pro).

    Includes real-world system engineering scenarios:
    - Outdated Chipset, GPU, NPU, Audio/APO, Biometrics, Wi-Fi + Bluetooth (paired branch), Runtimes
    - Already up-to-date Touchpad / Camera
    - Newer official BIOS/UEFI available while BitLocker C: is active (must NOT auto-flash; warn BitLocker!)
    - 3 safety-gate traps that MUST be blocked automatically:
        1) Unnecessary Intel RST RAID driver on a standard NVMe bus
        2) Cross-OEM Realtek Audio package with mismatched SUBSYS Hardware ID
        3) Unsigned/tampered third-party package failing Authenticode + SHA-256 verification
    """
    audit_date = "2026-12-04"
    model = "Contoso-Book 14 Pro (Synthetic Demo)"
    os_build = "Windows 11 Pro 24H2 (Build 26100.2454)"
    ram_cfg = "32.0 GB LPDDR5X @ 7467 MHz"

    security = SecurityPosture(
        is_admin=False,
        tpm_2_0_ready=True,
        secure_boot_enabled=True,
        uefi_ca_2023_status="Updated",
        bitlocker_c_active=True,
        defender_rt_enabled=True,
        defender_sig_age_days=2,
        device_manager_errors=0,
    )

    storage = StorageHealth(
        model="NVMe PCIe Gen4 1TB SSD (Synthetic)",
        bus_type="NVMe",
        health_status="Healthy",
        firmware="FW-2B4QFXO7",
        temp_c=39,
        wear_pct=4,
        media_errors=0,
    )

    records = [
        # Stage 1: Chipset
        DriverRecord(
            component_group="Chipset",
            friendly_name="Platform Chipset INF & Power Management",
            hardware_id="PCI\\VEN_8086&DEV_7E22&SUBSYS_14021028",
            current_version="10.1.19600.8418",
            current_date="2024-03-18",
            official_version="10.1.20115.8620",
            official_date="2026-09-14",
            official_source="Silicon Vendor Official WHQL",
            installer_type="exe_inno",
            installer_filename="Chipset_10.1.20115_WHQL.exe",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="Improved Modern Standby S0ix power states & PCIe ASPM stability.",
        ),
        # Stage 2: Audio & APOs (valid exact-SUBSYS OEM package)
        DriverRecord(
            component_group="Audio_APO",
            friendly_name="Realtek Audio Codec + OEM APO (DTS/Nahimic)",
            hardware_id="HDAUDIO\\FUNC_01&VEN_10EC&DEV_0298&SUBSYS_14021028",
            current_version="6.0.9582.1",
            current_date="2023-11-02",
            official_version="6.0.9768.1",
            official_date="2026-10-08",
            official_source="OEM Support + Microsoft Update Catalog WHQL",
            installer_type="pnputil",
            installer_filename="Realtek_Audio_APO_6.0.9768.inf",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="Fixes sleep-resume audio pops and keeps OEM APO active vs generic HD Audio.",
        ),
        # TRAP 1: Cross-OEM Audio package with wrong SUBSYS -> MUST BE BLOCKED!
        DriverRecord(
            component_group="Audio_APO",
            friendly_name="Cross-OEM Audio Variant (Wrong SUBSYS Trap)",
            hardware_id="HDAUDIO\\FUNC_01&VEN_10EC&DEV_0298&SUBSYS_14021028",
            current_version="6.0.9582.1",
            current_date="2023-11-02",
            official_version="6.0.9799.1",
            official_date="2026-11-01",
            official_source="Other-OEM Package (Incompatible SUBSYS)",
            installer_type="pnputil",
            installer_filename="OtherOEM_Realtek_6.0.9799.inf",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=False,  # Fails exact SUBSYS INF check!
            architecture_ntamd64=True,
            practical_improvement="Blocked safely: incompatible OEM SUBSYS would break internal speakers/APOs.",
        ),
        # Stage 3: GPU & NPU
        DriverRecord(
            component_group="GPU_NPU",
            friendly_name="Integrated GPU Graphics Driver (WHQL)",
            hardware_id="PCI\\VEN_8086&DEV_7D55&SUBSYS_14021028",
            current_version="31.0.101.5333",
            current_date="2024-02-21",
            official_version="32.0.101.6651",
            official_date="2026-11-18",
            official_source="Silicon Vendor Official WHQL",
            installer_type="exe_nsis",
            installer_filename="GPU_Driver_32.0.101.6651_WHQL.exe",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="DirectX 12/Vulkan security fixes, AV1 hardware decode stability, WDDM 3.2.",
        ),
        DriverRecord(
            component_group="GPU_NPU",
            friendly_name="On-Device AI NPU Accelerator Driver",
            hardware_id="PCI\\VEN_8086&DEV_7D1D&SUBSYS_14021028",
            current_version="32.0.100.2540",
            current_date="2024-06-11",
            official_version="32.0.100.3812",
            official_date="2026-10-29",
            official_source="Silicon Vendor Official WHQL",
            installer_type="pnputil",
            installer_filename="NPU_Driver_32.0.100.3812.inf",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="Windows Studio Effects & ONNX DirectML NPU execution stability.",
        ),
        # Stage 4: Biometrics & Peripherals
        DriverRecord(
            component_group="Biometrics",
            friendly_name="Fingerprint Biometric Sensor (Windows Hello)",
            hardware_id="USB\\VID_27C6&PID_63AC",
            current_version="3.4.512.110",
            current_date="2023-09-15",
            official_version="3.4.820.410",
            official_date="2026-08-22",
            official_source="OEM Support + Microsoft Update Catalog",
            installer_type="pnputil",
            installer_filename="Fingerprint_3.4.820.inf",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="Faster Windows Hello resume-from-sleep recognition without timeout.",
        ),
        DriverRecord(
            component_group="Biometrics",
            friendly_name="IR Camera & Precision Touchpad (Already Current)",
            hardware_id="USB\\VID_04F2&PID_B751",
            current_version="10.0.26100.2152",
            current_date="2026-10-15",
            official_version="10.0.26100.2152",
            official_date="2026-10-15",
            official_source="Windows Inbox / OEM Verified",
            installer_type="pnputil",
            installer_filename="None",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="Already on latest official WHQL release; no reinstall needed.",
        ),
        # TRAP 2: RAID driver on standard NVMe bus -> MUST BE BLOCKED!
        DriverRecord(
            component_group="Storage",
            friendly_name="Intel RST RAID Controller Driver (NVMe Bus Trap)",
            hardware_id="PCI\\VEN_8086&DEV_09AB",
            current_version="Standard NVMe Inbox",
            current_date="2026-10-01",
            official_version="20.1.0.1015",
            official_date="2026-09-01",
            official_source="OEM Optional RAID Package",
            installer_type="pnputil",
            installer_filename="RST_RAID_20.1.inf",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            requires_raid_bus=True,  # System bus is NVMe, NOT RAID!
            practical_improvement="Blocked safely: never inject RAID storage drivers onto standard NVMe/AHCI.",
        ),
        # Stage 5: System Runtimes & Apps (Visual C++ & winget)
        DriverRecord(
            component_group="Security_Runtime",
            friendly_name="Visual C++ 2015-2022 Redistributable (x64)",
            hardware_id="SW\\VCREDIST_X64",
            current_version="14.38.33135.0",
            current_date="2024-01-19",
            official_version="14.42.34438.0",
            official_date="2026-10-10",
            official_source="Microsoft Official + winget",
            installer_type="vcredist",
            installer_filename="VC_redist.x64_14.42.exe",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="In-place runtime security & compatibility update with zero duplicate registry entries.",
        ),
        # TRAP 3: Unsigned third-party utility -> MUST BE BLOCKED!
        DriverRecord(
            component_group="Security_Runtime",
            friendly_name="Unsigned Third-Party Driver Utility (Integrity Trap)",
            hardware_id="SW\\UNTRUSTED_HELPER",
            current_version="1.0.0",
            current_date="2023-05-01",
            official_version="2.0.0",
            official_date="2026-11-01",
            official_source="Unofficial Mirror",
            installer_type="exe_nsis",
            installer_filename="DriverBooster_Unofficial.exe",
            authenticode_status="Unsigned",
            sha256_verified=False,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="Blocked safely: failed Authenticode signature & SHA-256 verification.",
        ),
        # Stage 6: Network LAST (Paired Wi-Fi + Bluetooth same branch 23.110!)
        DriverRecord(
            component_group="Network_WiFi_BT",
            friendly_name="Wi-Fi 7 Wireless Adapter (Paired Branch 23.110)",
            hardware_id="PCI\\VEN_8086&DEV_272B&SUBSYS_00F48086",
            current_version="23.40.0.4",
            current_date="2024-03-04",
            official_version="23.110.0.5",
            official_date="2026-11-12",
            official_source="Silicon Vendor Official WHQL",
            installer_type="pnputil",
            installer_filename="WiFi_23.110.0.5.inf",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            wireless_branch="23.110",
            practical_improvement="WPA3/6GHz roaming fixes, CVE patches, installed last to preserve download link.",
        ),
        DriverRecord(
            component_group="Network_WiFi_BT",
            friendly_name="Wireless Bluetooth Adapter (Paired Branch 23.110)",
            hardware_id="USB\\VID_8087&PID_0036",
            current_version="23.40.0.2",
            current_date="2024-03-04",
            official_version="23.110.0.3",
            official_date="2026-11-12",
            official_source="Silicon Vendor Official WHQL",
            installer_type="pnputil",
            installer_filename="BT_23.110.0.3.inf",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            wireless_branch="23.110",
            practical_improvement="Matched to Wi-Fi branch 23.110 to prevent LE Audio / coexistence dropouts.",
        ),
        # Stage 7: Defender & Windows Update
        DriverRecord(
            component_group="Security_Runtime",
            friendly_name="Microsoft Defender Signatures & Platform",
            hardware_id="SW\\MS_DEFENDER",
            current_version="1.421.110.0",
            current_date="2026-12-02",
            official_version="1.421.245.0",
            official_date="2026-12-04",
            official_source="Microsoft Security Intelligence",
            installer_type="defender_wu",
            installer_filename="Update-MpSignature",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="Zero-day signature refresh + Windows Update & Microsoft Store scan trigger.",
        ),
        # BIOS / UEFI: NEVER auto-flash from Windows; prepare verified FAT32 USB + BitLocker warning!
        DriverRecord(
            component_group="BIOS_UEFI",
            friendly_name="System BIOS / UEFI Firmware (UEFI CA 2023 Ready)",
            hardware_id="ACPI\\BIOS_CONTOSO_14P",
            current_version="1.12.0",
            current_date="2024-05-20",
            official_version="1.18.0",
            official_date="2026-10-25",
            official_source="OEM Official BIOS Repository",
            installer_type="bios_usb",
            installer_filename="Contoso14P_BIOS_1.18.0.bin",
            authenticode_status="Valid",
            sha256_verified=True,
            inf_hwid_matched=True,
            architecture_ntamd64=True,
            practical_improvement="CPU microcode & SMM security fixes; manual FAT32 USB flash after suspending BitLocker.",
        ),
    ]

    return audit_date, model, os_build, ram_cfg, security, storage, records
