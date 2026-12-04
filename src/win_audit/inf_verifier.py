"""Real Windows .INF parser verifying NTamd64 architecture & exact VEN/DEV/SUBSYS Hardware-ID match."""

from __future__ import annotations

import re

HWID_TOKEN_RE = re.compile(
    r"(?:PCI\\VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4}(?:&SUBSYS_[0-9A-F]{8})?(?:&REV_[0-9A-F]{2})?|"
    r"HDAUDIO\\FUNC_[0-9A-F]{2}&VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4}(?:&SUBSYS_[0-9A-F]{8})?|"
    r"USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4})",
    flags=re.IGNORECASE,
)


def verify_inf_compatibility(
    inf_text: str,
    target_hwid: str,
    require_exact_subsys: bool = True,
) -> tuple[bool, bool, str]:
    """Verify that a Windows driver .inf explicitly declares NTamd64 AND matches target Hardware ID.

    Returns (is_ntamd64, hwid_matched, diagnostic_reason).
    Prevents installing OEM-mismatched audio/APO/SD-reader drivers or x86/ARM64 packages!
    """
    has_ntamd64 = bool(re.search(r"\.NTamd64(?:\.\d+(?:\.\d+)?)?", inf_text, flags=re.IGNORECASE))
    if not has_ntamd64:
        return False, False, "REJECTED: INF does not target NTamd64 (64-bit Windows) architecture."

    target_norm = target_hwid.upper().strip()
    found_hwids = {m.group(0).upper() for m in HWID_TOKEN_RE.finditer(inf_text)}
    if not found_hwids:
        return True, False, "REJECTED: No valid PCI/HDAUDIO/USB Hardware IDs found in INF."

    if target_norm in found_hwids:
        return True, True, f"MATCHED: Exact NTamd64 + Hardware ID {target_norm} verified in INF."

    # Check if base VEN/DEV matches while SUBSYS differs (classic OEM audio mismatch trap!)
    base_target = target_norm.split("&SUBSYS_")[0]
    has_subsys = "&SUBSYS_" in target_norm
    if has_subsys and require_exact_subsys:
        if any(h.startswith(base_target) for h in found_hwids):
            return True, False, (
                f"REJECTED: Base {base_target} found, but exact OEM SUBSYS in {target_norm} "
                f"is missing (refusing cross-OEM driver mix)."
            )
    elif not require_exact_subsys:
        if any(h.startswith(base_target) for h in found_hwids):
            return True, True, f"MATCHED: Generic silicon NTamd64 + {base_target} verified in INF."

    return True, False, f"REJECTED: Target Hardware ID {target_norm} not present in INF."
