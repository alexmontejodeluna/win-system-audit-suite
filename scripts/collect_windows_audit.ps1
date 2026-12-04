<#
.SYNOPSIS
    Read-only Windows 10/11 System, Hardware, Live PnP Driver, SMART, and Security Posture Auditor.
    Author: Alejandro Montejo de Luna (MIT License)
.DESCRIPTION
    Collects live system telemetry WITHOUT calling Win32_Product and WITHOUT modifying system state.
    Uses Get-PnpDeviceProperty (DEVPKEY_Device_*) to avoid stale Win32_PnPSignedDriver WMI cache.
.PARAMETER OutputJson
    Destination path for the JSON audit snapshot.
#>
[CmdletBinding()]
param(
    [string]$OutputJson = ".\live_audit_snapshot.json"
)

$ErrorActionPreference = "SilentlyContinue"

# 0. Mandatory Admin check
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# 1. OS & Hardware Inventory
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$board = Get-CimInstance Win32_BaseBoard
$bios = Get-CimInstance Win32_BIOS
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramModules = @(Get-CimInstance Win32_PhysicalMemory)
$ramTotalGB = [math]::Round((($ramModules | Measure-Object -Property Capacity -Sum).Sum / 1GB), 1)
$ramSpeedMHz = ($ramModules | Select-Object -First 1).ConfiguredClockSpeed
$regCV = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"

# 2. Security Posture: TPM, Secure Boot, UEFI CA 2023, BitLocker, Defender
$tpm = Get-CimInstance -Namespace "root\cimv2\Security\MicrosoftTpm" -ClassName Win32_Tpm
$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI } catch { $secureBoot = "Unknown (Needs Admin or Legacy BIOS)" }

$uefiCa2023 = "Unknown"
try {
    $sbKey = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing"
    if ($sbKey.UEFICA2023Status) { $uefiCa2023 = [string]$sbKey.UEFICA2023Status }
} catch {}

$bitlockerStatus = "Unknown"
if ($isAdmin) {
    $bde = (manage-bde -status C: 2>$null | Out-String)
    if ($bde -match "Protection On|Protecci.n activada") { $bitlockerStatus = "ProtectionOn" }
    elseif ($bde -match "Protection Off|Protecci.n desactivada") { $bitlockerStatus = "ProtectionOff" }
} else {
    try {
        $shell = New-Object -ComObject Shell.Application
        $driveItem = $shell.NameSpace("C:\").Self
        $prot = $driveItem.ExtendedProperty("System.Volume.BitLockerProtection")
        $bitlockerStatus = if ($prot -in @(1, 3, 5)) { "ProtectionOn" } elseif ($prot -in @(0, 2, 6)) { "ProtectionOff" } else { "Code_$prot" }
    } catch {}
}

$defender = Get-MpComputerStatus

# 3. Storage & SMART Health + Bus Detection (NVMe / AHCI vs RAID)
$disks = @(Get-PhysicalDisk | ForEach-Object {
    $rel = $_ | Get-StorageReliabilityCounter
    [ordered]@{
        friendly_name = $_.FriendlyName
        bus_type      = [string]$_.BusType
        media_type    = [string]$_.MediaType
        health_status = [string]$_.HealthStatus
        firmware      = $_.FirmwareVersion
        temp_c        = $rel.Temperature
        wear_pct      = $rel.Wear
        read_errors   = $rel.ReadErrorsTotal
        write_errors  = $rel.WriteErrorsTotal
    }
})

# 4. Live PnP Drivers (using Get-PnpDeviceProperty, NOT stale WMI cache)
$targetClasses = @("Display", "Net", "Bluetooth", "MEDIA", "AudioProcessingObject", "Biometric", "SCSIAdapter", "System", "Camera", "ComputeAccelerator")
$pnpDrivers = @(Get-PnpDevice -PresentOnly | Where-Object { $_.Class -in $targetClasses -and $_.Status -ne $null } | Select-Object -First 80 | ForEach-Object {
    $id = $_.InstanceId
    $ver = (Get-PnpDeviceProperty -InstanceId $id -KeyName "DEVPKEY_Device_DriverVersion").Data
    $dt = (Get-PnpDeviceProperty -InstanceId $id -KeyName "DEVPKEY_Device_DriverDate").Data
    $inf = (Get-PnpDeviceProperty -InstanceId $id -KeyName "DEVPKEY_Device_DriverInfPath").Data
    $hw = @(Get-PnpDeviceProperty -InstanceId $id -KeyName "DEVPKEY_Device_HardwareIds").Data
    $prob = (Get-PnpDeviceProperty -InstanceId $id -KeyName "DEVPKEY_Device_ProblemCode").Data
    $devNode = (Get-PnpDeviceProperty -InstanceId $id -KeyName "DEVPKEY_Device_DevNodeStatus").Data
    $needsRestart = $false
    if ($devNode -is [uint32] -or $devNode -is [int]) {
        $needsRestart = (($devNode -band 0x00000100) -ne 0) # DN_NEED_RESTART
    }
    [ordered]@{
        friendly_name = $_.FriendlyName
        pnp_class     = $_.Class
        status        = $_.Status
        driver_version = [string]$ver
        driver_date   = if ($dt) { ([datetime]$dt).ToString("yyyy-MM-dd") } else { "" }
        inf_path      = [string]$inf
        hardware_ids  = $hw
        problem_code  = if ($null -ne $prob) { [int]$prob } else { 0 }
        needs_restart = $needsRestart
    }
})

# 5. Fast Registry Uninstall Scan (NEVER Win32_Product!)
$uninstallPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
$installedAppsCount = @(Get-ItemProperty $uninstallPaths | Where-Object { $_.DisplayName }).Count
$deviceErrorsCount = @(Get-PnpDevice -PresentOnly | Where-Object { $_.Problem -ne 0 }).Count

$snapshot = [ordered]@{
    collected_at_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    is_admin         = $isAdmin
    os               = [ordered]@{
        caption         = $os.Caption
        display_version = [string]$regCV.DisplayVersion
        build           = "$($regCV.CurrentBuild).$($regCV.UBR)"
    }
    hardware         = [ordered]@{
        manufacturer   = $cs.Manufacturer
        model          = $cs.Model
        baseboard      = "$($board.Manufacturer) $($board.Product)"
        bios_version   = $bios.SMBIOSBIOSVersion
        bios_date      = if ($bios.ReleaseDate) { ([datetime]$bios.ReleaseDate).ToString("yyyy-MM-dd") } else { "" }
        cpu            = $cpu.Name
        ram_total_gb   = $ramTotalGB
        ram_speed_mhz  = $ramSpeedMHz
    }
    security         = [ordered]@{
        tpm_ready          = [bool]$tpm.IsActivated_InitialValue
        secure_boot        = [string]$secureBoot
        uefi_ca_2023       = $uefiCa2023
        bitlocker_c        = $bitlockerStatus
        defender_rt_on     = [bool]$defender.RealTimeProtectionEnabled
        defender_sig_age_d = [int]$defender.AntivirusSignatureAge
    }
    storage          = $disks
    device_errors    = $deviceErrorsCount
    installed_apps   = $installedAppsCount
    drivers          = $pnpDrivers
}

$snapshot | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputJson -Encoding UTF8
Write-Host "Read-only Windows system audit saved to $OutputJson (IsAdmin=$isAdmin, DeviceErrors=$deviceErrorsCount, Apps=$installedAppsCount)"
