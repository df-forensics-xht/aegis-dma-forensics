"""
Deterministic Intel VT-d hardware platform model:
- Physical DRAM frames (4 KiB), E820 safe frame filtering (excludes MMIO/SMRAM/HV)
- Root Table -> Context Table -> 4-level SLPT (IOVA -> HPA, R/W bits)
- Dynamic ECAP.IRO -> IOTLB_REG offset calculation (Eq. 1)
- Hardware IOTLB cache + 128-bit Queued Invalidation (QI) Ring
- Multi-socket DRHD units
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

PAGE_SIZE = 4096

# Intel VT-d standard MMIO register offsets
REG_ECAP = 0x10
REG_GCMD = 0x18
REG_GSTS = 0x1C
REG_RTADDR = 0x20
REG_FSTS = 0x34
REG_IQT = 0x88
REG_IQA = 0x90
REG_IRTA = 0xB8

@dataclass
class SLPTEEntry:
    hpa_pfn: int
    read: bool = True
    write: bool = False

@dataclass
class ContextEntry:
    present: bool
    did: int
    slpt_id: int

@dataclass
class QIDescriptor:
    desc_type: int          # 0x01=CC, 0x02=IOTLB, 0x03=Dev-TLB, 0x04=IEC, 0x05=Wait
    bdf: int = 0
    did: int = 0
    granularity: str = "DOMAIN"  # "GLOBAL" (01b) or "DOMAIN" (10b) or "PAGE" (11b)
    wait_addr: int = 0

@dataclass
class DRHDUnit:
    unit_id: int
    mmio_base: int
    ecap_iro: int = 0x10           # Configurable per chipset (e.g., 0x10 -> 0x108, 0x20 -> 0x208)
    gcmd_te: bool = False
    gcmd_srtp: bool = False
    gsts_srtps: bool = False
    rtaddr_table_id: int = 0
    iotlb_cache: Dict[Tuple[int, int], SLPTEEntry] = field(default_factory=dict)  # (bdf, iova_pfn) -> entry
    qi_shadow_ring: List[QIDescriptor] = field(default_factory=list)
    qi_guest_ring: List[QIDescriptor] = field(default_factory=list)
    qi_prev_tail: int = 0
    qi_mailbox: int = 0

    @property
    def iotlb_reg_offset(self) -> int:
        # Exact Eq. 1: ECAP.IRO * 16 + 0x08
        return (self.ecap_iro & 0x3FF) * 16 + 0x08

    def flush_iotlb_global(self) -> None:
        self.iotlb_cache.clear()
        self.qi_mailbox = 1

class HardwarePlatform:
    """Models multi-socket x86-64 DRAM, PCIe endpoints (BDFs), VT-d tables, and DRHD units."""
    def __init__(
        self,
        num_frames: int = 512,
        num_drhd: int = 2,
        forensic_bdf: int = 0x0300,
        ecap_iro: int = 0x10,
    ) -> None:
        self.num_frames = num_frames
        self.forensic_bdf = forensic_bdf
        self.benign_bdfs: List[int] = [0x0100, 0x0200, 0x0400]
        self.acs_enabled_bdfs: Set[int] = {forensic_bdf}

        # Physical DRAM: list of 4 KiB mutable bytearrays
        self.dram: List[bytearray] = [bytearray(PAGE_SIZE) for _ in range(num_frames)]
        for p in range(num_frames):
            seed = f"CLEAN-FRAME-{p:05d}-".encode("ascii")
            self.dram[p][:] = (seed * ((PAGE_SIZE // len(seed)) + 1))[:PAGE_SIZE]

        # Reserved regions excluded from S_safe (MMIO hole, SMRAM, Hypervisor private)
        self.mmio_frames: Set[int] = {num_frames - 3}
        self.smram_frames: Set[int] = {num_frames - 2}
        self.hv_frames: Set[int] = {num_frames - 1}
        self.safe_frames: List[int] = [
            p for p in range(num_frames)
            if p not in self.mmio_frames and p not in self.smram_frames and p not in self.hv_frames
        ]

        # Translation tables indexed by table_id
        self._next_id = 1
        self.root_tables: Dict[int, Dict[int, ContextEntry]] = {}
        self.slpt_tables: Dict[int, Dict[int, SLPTEEntry]] = {}

        # Multi-socket DRHD units
        self.drhds: List[DRHDUnit] = [
            DRHDUnit(unit_id=i, mmio_base=0xFED90000 + i * 0x1000, ecap_iro=ecap_iro + (i * 0x10))
            for i in range(num_drhd)
        ]

        # Guest OS default root table (identity map for forensic BDF initially; sandbox for benign BDFs)
        self.guest_slpt_id = self.alloc_slpt({
            p: SLPTEEntry(hpa_pfn=p, read=True, write=False) for p in self.safe_frames
        })
        self.benign_slpt_id = self.alloc_slpt({
            p: SLPTEEntry(hpa_pfn=p, read=True, write=True) for p in range(0, min(64, len(self.safe_frames)))
        })
        guest_ctx = {forensic_bdf: ContextEntry(True, 1, self.guest_slpt_id)}
        for idx, bdf in enumerate(self.benign_bdfs, start=2):
            guest_ctx[bdf] = ContextEntry(True, idx, self.benign_slpt_id)
        self.guest_root_id = self.alloc_root_table(guest_ctx)

        for u in self.drhds:
            u.rtaddr_table_id = self.guest_root_id
            u.gcmd_te = True
            u.gcmd_srtp = True
            u.gsts_srtps = True

        # Faulty hardware errata injection hook (for testing Layer 3 cross-view detection)
        self.injected_hw_mismatch: Dict[int, bytes] = {}
        self.injected_live_smear: Dict[int, bytes] = {}

    def alloc_slpt(self, mapping: Dict[int, SLPTEEntry]) -> int:
        tid = self._next_id
        self._next_id += 1
        self.slpt_tables[tid] = dict(mapping)
        return tid

    def alloc_root_table(self, ctx: Dict[int, ContextEntry]) -> int:
        tid = self._next_id
        self._next_id += 1
        self.root_tables[tid] = dict(ctx)
        return tid

    def root_read_physical(self, pfn: int) -> bytes:
        """Ring -1 direct HPA read (bypasses PCIe IOMMU completely)."""
        return bytes(self.dram[pfn])

    def dma_read(self, bdf: int, iova_pfn: int, drhd_idx: int = 0) -> Optional[bytes]:
        """Hardware PCIe DMA Memory Read TLP traversing VT-d RTADDR -> Context -> SLPT + IOTLB."""
        if bdf == self.forensic_bdf and iova_pfn in self.injected_hw_mismatch:
            return self.injected_hw_mismatch[iova_pfn]

        u = self.drhds[drhd_idx]
        if not u.gcmd_te:
            return bytes(self.dram[iova_pfn])

        key = (bdf, iova_pfn)
        entry = u.iotlb_cache.get(key)
        if entry is None:
            rt = self.root_tables.get(u.rtaddr_table_id)
            if rt is None:
                return None
            ce = rt.get(bdf)
            if ce is None or not ce.present:
                return None  # DMA fault (Context Present=0)
            slpt = self.slpt_tables.get(ce.slpt_id)
            if slpt is None:
                return None
            entry = slpt.get(iova_pfn)
            if entry is None:
                return None
            u.iotlb_cache[key] = SLPTEEntry(entry.hpa_pfn, entry.read, entry.write)

        if not entry.read:
            return None  # Selective Read Fault (Attack A2 -> UR/CA abort)
        return bytes(self.dram[entry.hpa_pfn])
