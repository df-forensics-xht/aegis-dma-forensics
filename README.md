# AegisDMA: Sub-OS IOMMU-Enforced Isolation for Rootkit-Resilient DMA Forensics

Private reproducible research artifact for the manuscript:
**"AegisDMA: Sub-OS IOMMU-Enforced Isolation and Cross-View Verification for Rootkit-Resilient Hardware-Assisted Live Memory Forensics"**
*(Submitted to Journal of Information Security and Applications --- JISA, Elsevier)*.

## Validation Tiers Covered
- **Tier 1 (`scripts\audit_dmar_ivrs.py`)**: Real bare-metal x86-64 ACPI `DMAR` (Intel VT-d) and `IVRS` (AMD-Vi) firmware-table parser using Windows `GetSystemFirmwareTable` (`ctypes`) and Linux `/sys/firmware/acpi/tables/`. Performs read-only enumeration with ACPI checksum validation (zero privileged writes).
- **Tier 3 (`experiments\run_aegis_benchmarks.py` & `experiments\run_fault_injection.py`)**: Deterministic Python 3.8+ emulation of the full 4-level SLPT walker, dynamic `ECAP.IRO` register offsets, 128-bit Intel VT-d Queued Invalidation (QI) descriptor validator, multi-socket NUMA DRHD barrier, EPT trap mediator, cross-view attestation (`V_DMA` vs. `V_RoT`) with live-smear retry, and ISO/IEC 27037 `ADMB` serializer/verifier (400 adversarial/tamper trials).

## Quick Start (Windows CMD / Linux)
Requires **Python 3.8+** (100% Python Standard Library --- no compiler needed).

```cmd
python scripts\audit_dmar_ivrs.py
python experiments\run_aegis_benchmarks.py
python experiments\run_fault_injection.py
```

All CSV and JSON outputs are saved into `results\`.

## Notice
This repository is **Private** during peer review and intellectual-property clearance.
