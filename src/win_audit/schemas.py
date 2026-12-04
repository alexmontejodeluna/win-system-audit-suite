"""Pydantic v2 contracts for Windows hardware/driver auditing, INF verification, and safe updates."""

from __future__ import annotations

from pydantic import BaseModel, Field


class DriverRecord(BaseModel):
    component_group: str  # Chipset | Audio_APO | GPU_NPU | Biometrics | Network_WiFi_BT | Storage | BIOS_UEFI | Security_Runtime
    friendly_name: str
    hardware_id: str
    current_version: str
    current_date: str  # YYYY-MM-DD
    official_version: str
    official_date: str  # YYYY-MM-DD
    official_source: str
    installer_type: str  # pnputil | exe_inno | exe_nsis | msi | vcredist | winget | bios_usb | defender_wu
    installer_filename: str
    authenticode_status: str  # Valid | Unsigned | HashMismatch
    sha256_verified: bool
    inf_hwid_matched: bool
    architecture_ntamd64: bool
    requires_raid_bus: bool = False
    wireless_branch: str | None = None
    practical_improvement: str


class SecurityPosture(BaseModel):
    is_admin: bool
    tpm_2_0_ready: bool
    secure_boot_enabled: bool
    uefi_ca_2023_status: str  # Updated | Pending | Unknown
    bitlocker_c_active: bool
    defender_rt_enabled: bool
    defender_sig_age_days: int
    device_manager_errors: int


class StorageHealth(BaseModel):
    model: str
    bus_type: str  # NVMe | SATA | RAID
    health_status: str
    firmware: str
    temp_c: int
    wear_pct: int
    media_errors: int


class SafetyGateEvaluation(BaseModel):
    component: str
    installer_filename: str
    decision: str  # APPROVED_FOR_INSTALL | BLOCKED_SAFETY_GATE | ALREADY_CURRENT | BIOS_MANUAL_USB_ONLY
    reason: str
    install_order_stage: int


class BeforeAfterRow(BaseModel):
    component_group: str
    friendly_name: str
    before_version: str
    before_date: str
    before_age_days: int
    after_version: str
    after_date: str
    after_age_days: int
    days_newer: int
    status: str  # UPDATED | ALREADY_CURRENT | BLOCKED_UNSAFE | MANUAL_BIOS_USB
    practical_improvement: str


class SystemAuditReport(BaseModel):
    audit_date: str
    system_model: str
    os_build: str
    ram_config: str
    security: SecurityPosture
    storage: StorageHealth
    total_components_audited: int
    already_current_count: int
    approved_updates_count: int
    blocked_unsafe_packages_count: int
    manual_bios_usb_count: int
    bitlocker_bios_warning: bool
    update_coverage_pct: float
    avg_driver_age_before_days: float
    avg_driver_age_after_days: float
    driver_age_reduction_pct: float
    safety_gates: list[SafetyGateEvaluation]
    before_after: list[BeforeAfterRow]
