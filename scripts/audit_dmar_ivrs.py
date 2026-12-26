"""
Tier 1 Bare-Metal Read-Only ACPI DMAR (Intel VT-d) & IVRS (AMD-Vi) Hardware Auditor.
Reads authentic host firmware tables directly via:
  - Windows: kernel32.GetSystemFirmwareTable(b'ACPI', b'DMAR' / b'IVRS')
  - Linux:   /sys/firmware/acpi/tables/DMAR or /sys/firmware/acpi/tables/IVRS
Never performs any privileged write and NEVER fabricates hardware addresses.
Saves sanitized JSON report to results\tier1_dmar_ivrs_audit.json.
"""
import ctypes
import json
import os
import platform
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"

def _verify_acpi_checksum(raw: bytes) -> bool:
    return len(raw) >= 36 and (sum(raw) & 0xFF) == 0

def _read_acpi_table_windows(sig: bytes) -> Optional[bytes]:
    if platform.system() != "Windows":
        return None
    kernel32 = ctypes.windll.kernel32
    provider_acpi = 0x41435049  # 'ACPI' big-endian dword
    table_id = int.from_bytes(sig, "little")
    # First call queries required buffer size
    size = kernel32.GetSystemFirmwareTable(provider_acpi, table_id, None, 0)
    if size == 0:
        return None
    buf = ctypes.create_string_buffer(size)
    ret = kernel32.GetSystemFirmwareTable(provider_acpi, table_id, buf, size)
    if ret == 0:
        return None
    return buf.raw[:ret]

def _read_acpi_table_linux(sig: bytes) -> Optional[bytes]:
    p = Path("/sys/firmware/acpi/tables") / sig.decode("ascii")
    if not p.exists():
        return None
    try:
        return p.read_bytes()
    except PermissionError:
        return None

def read_acpi_table(sig: bytes) -> Tuple[Optional[bytes], str]:
    sys_name = platform.system()
    if sys_name == "Windows":
        data = _read_acpi_table_windows(sig)
        return data, "Windows GetSystemFirmwareTable('ACPI')"
    if sys_name == "Linux":
        data = _read_acpi_table_linux(sig)
        return data, "Linux /sys/firmware/acpi/tables"
    return None, f"Unsupported OS ({sys_name})"

def parse_acpi_header(raw: bytes) -> Dict:
    sig, length, rev, csum, oem_id, oem_tid, oem_rev, cid, crev = struct.unpack_from("<4sIBB6s8sI4sI", raw, 0)
    return {
        "signature": sig.decode("ascii", errors="replace"),
        "length_bytes": length,
        "revision": rev,
        "checksum_valid": _verify_acpi_checksum(raw[:length]),
        "oem_id": oem_id.decode("ascii", errors="replace").strip(),
        "oem_table_id": oem_tid.decode("ascii", errors="replace").strip(),
        "oem_revision": hex(oem_rev),
        "creator_id": cid.decode("ascii", errors="replace").strip(),
    }

def parse_intel_dmar(raw: bytes) -> Dict:
    hdr = parse_acpi_header(raw)
    haw = raw[36] + 1  # Host Address Width = byte[36] + 1
    flags = raw[37]
    drhd_units: List[Dict] = []
    rmrr_count = 0
    atsr_count = 0
    other_count = 0
    pos = 48
    total_len = min(len(raw), hdr["length_bytes"])
    while pos + 4 <= total_len:
        stype, slen = struct.unpack_from("<HH", raw, pos)
        if slen < 4 or pos + slen > total_len:
            break
        if stype == 0 and slen >= 16:  # DRHD (DMA Remapping Hardware Unit Definition)
            dflags, _res, seg, reg_base = struct.unpack_from("<BBHQ", raw, pos + 4)
            drhd_units.append({
                "drhd_index": len(drhd_units),
                "flags": hex(dflags),
                "include_pci_all": bool(dflags & 0x01),
                "pci_segment": seg,
                "mmio_register_base_hex": hex(reg_base),
                "ecap_reg_addr_hex": hex(reg_base + 0x10),
                "rtaddr_reg_addr_hex": hex(reg_base + 0x20),
                "gcmd_reg_addr_hex": hex(reg_base + 0x18),
                "iqt_reg_addr_hex": hex(reg_base + 0x88),
                "iqa_reg_addr_hex": hex(reg_base + 0x90),
                "irta_reg_addr_hex": hex(reg_base + 0xB8),
                "iotlb_offset_formula": "ECAP_REG.IRO * 16 + 0x08 (Eq. 1 in main.tex)",
            })
        elif stype == 1:
            rmrr_count += 1
        elif stype == 2:
            atsr_count += 1
        else:
            other_count += 1
        pos += slen
    return {
        "iommu_vendor": "Intel VT-d (DMAR)",
        "header": hdr,
        "host_address_width_bits": haw,
        "intr_remap_supported": bool(flags & 0x01),
        "x2apic_opt_out": bool(flags & 0x02),
        "drhd_unit_count": len(drhd_units),
        "rmrr_count": rmrr_count,
        "atsr_count": atsr_count,
        "other_remapping_structs": other_count,
        "drhd_units": drhd_units,
    }

def parse_amd_ivrs(raw: bytes) -> Dict:
    hdr = parse_acpi_header(raw)
    iv_info = struct.unpack_from("<I", raw, 36)[0]
    ivhd_units: List[Dict] = []
    pos = 48
    total_len = min(len(raw), hdr["length_bytes"])
    while pos + 4 <= total_len:
        itype, iflags, ilen = struct.unpack_from("<BBH", raw, pos)
        if ilen < 4 or pos + ilen > total_len:
            break
        if itype in (0x10, 0x11, 0x40) and ilen >= 24:  # IVHD variants
            dev_id, cap_off, base_addr, pci_seg, iommu_info = struct.unpack_from("<HHQHH", raw, pos + 4)
            ivhd_units.append({
                "ivhd_index": len(ivhd_units),
                "ivhd_type": hex(itype),
                "flags": hex(iflags),
                "iommu_device_id": hex(dev_id),
                "pci_segment": pci_seg,
                "mmio_register_base_hex": hex(base_addr),
                "devtab_base_reg_hex": hex(base_addr + 0x0000),
                "cmdbuf_base_reg_hex": hex(base_addr + 0x0008),
                "eventlog_base_reg_hex": hex(base_addr + 0x0010),
                "mmio_ctrl_reg_hex": hex(base_addr + 0x0018),
            })
        pos += ilen
    return {
        "iommu_vendor": "AMD-Vi (IVRS)",
        "header": hdr,
        "iv_info_hex": hex(iv_info),
        "ivhd_unit_count": len(ivhd_units),
        "ivhd_units": ivhd_units,
    }

def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    print("=== AegisDMA Tier 1: Real Bare-Metal ACPI DMAR / IVRS Audit ===")
    print(f"Host OS       : {platform.platform()}")
    print(f"Architecture  : {platform.machine()}")
    print(f"Python        : {platform.python_version()}")

    report: Dict = {
        "os": platform.platform(),
        "machine": platform.machine(),
        "mode": "READ_ONLY_FIRMWARE_AUDIT",
        "dmar_found": False,
        "ivrs_found": False,
        "tables": [],
    }

    dmar_raw, src = read_acpi_table(b"DMAR")
    if dmar_raw:
        parsed = parse_intel_dmar(dmar_raw)
        report["dmar_found"] = True
        report["source_api"] = src
        report["tables"].append(parsed)
        print(f"\n[FOUND] Intel VT-d DMAR table ({len(dmar_raw)} bytes) via {src}")
        print(f"  OEM ID / Table ID   : {parsed['header']['oem_id']} / {parsed['header']['oem_table_id']}")
        print(f"  Checksum Valid      : {parsed['header']['checksum_valid']}")
        print(f"  Host Address Width  : {parsed['host_address_width_bits']}-bit")
        print(f"  Interrupt Remapping : {parsed['intr_remap_supported']}")
        print(f"  DRHD Units Found    : {parsed['drhd_unit_count']}")
        for u in parsed["drhd_units"]:
            print(f"    - DRHD[{u['drhd_index']}] seg={u['pci_segment']} MMIO={u['mmio_register_base_hex']} (include_all={u['include_pci_all']})")

    ivrs_raw, src2 = read_acpi_table(b"IVRS")
    if ivrs_raw:
        parsed = parse_amd_ivrs(ivrs_raw)
        report["ivrs_found"] = True
        report["source_api"] = src2
        report["tables"].append(parsed)
        print(f"\n[FOUND] AMD-Vi IVRS table ({len(ivrs_raw)} bytes) via {src2}")
        print(f"  OEM ID / Table ID   : {parsed['header']['oem_id']} / {parsed['header']['oem_table_id']}")
        print(f"  Checksum Valid      : {parsed['header']['checksum_valid']}")
        print(f"  IVHD Units Found    : {parsed['ivhd_unit_count']}")
        for u in parsed["ivhd_units"]:
            print(f"    - IVHD[{u['ivhd_index']}] type={u['ivhd_type']} MMIO={u['mmio_register_base_hex']}")

    if not report["dmar_found"] and not report["ivrs_found"]:
        print("\n[INFO] Neither ACPI DMAR nor IVRS table was returned by this host/VM.")
        print("       Common reasons: VT-d / AMD-Vi disabled in BIOS, running inside a VM without vIOMMU,")
        print("       or missing Administrator/root privilege on Linux. (No fake data generated.)")
        report["note"] = "Host firmware did not expose DMAR/IVRS (enable VT-d/AMD-Vi in BIOS or run elevated)."

    out_path = RESULTS_DIR / "tier1_dmar_ivrs_audit.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n[DONE] Saved real firmware audit profile to {out_path}")

if __name__ == "__main__":
    main()
