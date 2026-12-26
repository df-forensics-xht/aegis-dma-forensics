"""
Implements all 5 formal AegisDMA algorithms matching main.tex:
- Alg. 1: AegisInit (pre-boot shadow IOMMU + pinned RO identity map for BDF*)
- Alg. 2: HandleEPTTrap (synchronous Ring -1 EPT MMIO / table violation mediator)
- Alg. 3: ValidateQIDescriptor (128-bit QI ring validation + multi-socket NUMA barrier)
- Alg. 4: AegisAcquire (cross-view V_DMA vs V_RoT attestation + <25 us live-smear retry)
- Alg. 5: VerifyADMB (stateless offline ISO/IEC 27037 bundle verifier)
"""
from dataclasses import dataclass
import hashlib
import time
import uuid
from typing import Dict, List, Optional, Set, Tuple

from .wire_format import (
    EVT_TBL_TAMPER, EVT_RTADDR_TRAP, EVT_GCMD_LOCK, EVT_QI_TAMPER, EVT_QI_SYNC_OK, EVT_IOTLB_SYNC,
    ACT_DENY, ACT_SHADOW_SYNC, ACT_QI_UPGRADE, ACT_FLUSH_ACK, ACT_ALLOW,
    BMP_DMA_PINNED, BMP_ATTESTED, BMP_ROT_FALLBACK,
    AuditRecord, ADMBHeader, pack_bitmap, unpack_bitmap,
)
from .iommu_hw_model import (
    PAGE_SIZE, REG_GCMD, REG_RTADDR, REG_IQT,
    SLPTEEntry, ContextEntry, QIDescriptor, HardwarePlatform,
)

@dataclass
class ADMBPackage:
    header_bytes: bytes
    raw_mem: bytes
    bitmap_bytes: bytes
    pg_hashes: bytes
    audit_log_bytes: bytes
    spoof_alerts: List[Tuple[int, str]]
    smear_resolved_count: int
    init_ms: float

class AegisVMM:
    """Ring -1 Shadow-IOMMU Hypervisor Mediation Layer."""
    def __init__(self, hw: HardwarePlatform) -> None:
        self.hw = hw
        self.tau = 0
        self.audit_log: List[bytes] = []
        self.shadow_root_ids: Dict[int, int] = {}
        self.pinned_slpt_id: int = -1
        self.pinned_did: int = 0xFE
        self.acquisition_active = False
        self.ept_protect_tables = True
        self.qi_validator_enabled = True
        self.cross_view_enabled = True
        self.smear_retry_enabled = True
        self.init_ms = 0.0

    def _log(self, unit_id: int, evt: int, reg_off: int, val: int, rip: int, act: int) -> None:
        self.tau += 1
        rec = AuditRecord(
            epoch_tau=self.tau,
            drhd_unit_id=unit_id,
            event_type=evt,
            reg_offset=reg_off,
            attempted_val=val,
            guest_rip=rip,
            bdf_target=self.hw.forensic_bdf,
            action_taken=act,
            tsc_timestamp=time.perf_counter_ns(),
        )
        self.audit_log.append(rec.pack())

    def aegis_init(self) -> None:
        """Algorithm 1: AegisInit."""
        t0 = time.perf_counter()
        hw = self.hw
        # Verify ACS on forensic BDF*
        if hw.forensic_bdf not in hw.acs_enabled_bdfs:
            raise RuntimeError("PCIe ACS isolation missing on forensic root port")
        # Build Ring -1 private read-only identity map S*_id over S_safe
        id_map = {p: SLPTEEntry(hpa_pfn=p, read=True, write=False) for p in hw.safe_frames}
        self.pinned_slpt_id = hw.alloc_slpt(id_map)
        # Program shadow Root Tables on every DRHD unit
        for u in hw.drhds:
            guest_rt = hw.root_tables[hw.guest_root_id]
            shd_ctx = {bdf: ContextEntry(ce.present, ce.did, ce.slpt_id) for bdf, ce in guest_rt.items() if bdf != hw.forensic_bdf}
            shd_ctx[hw.forensic_bdf] = ContextEntry(True, self.pinned_did, self.pinned_slpt_id)
            sid = hw.alloc_root_table(shd_ctx)
            self.shadow_root_ids[u.unit_id] = sid
            u.rtaddr_table_id = sid
            u.gcmd_srtp = True
            u.gsts_srtps = True
            u.gcmd_te = True
            u.flush_iotlb_global()
        self.init_ms = (time.perf_counter() - t0) * 1000.0

    def handle_ept_trap_table_write(self, unit_id: int, pfn: int, new_entry: SLPTEEntry, guest_rip: int = 0xFFFFFFFFA0001040) -> bool:
        """Algorithm 2 lines 2-5: Intercept guest write targeting protected S*_id / Context table."""
        if not self.ept_protect_tables:
            # Ablation mode: allow rootkit to corrupt S*_id
            self.hw.slpt_tables[self.pinned_slpt_id][pfn] = new_entry
            return True
        self._log(unit_id, EVT_TBL_TAMPER, pfn, new_entry.hpa_pfn, guest_rip, ACT_DENY)
        return False

    def handle_ept_trap_mmio(self, unit_id: int, reg_off: int, val: int, guest_rip: int = 0xFFFFFFFFA0002080) -> bool:
        """Algorithm 2 lines 6-22: Mediate DRHD MMIO register writes."""
        u = self.hw.drhds[unit_id]
        if reg_off == REG_RTADDR:
            # Mirror strictly non-forensic BDFs; keep BDF* pinned to S*_id
            rogue_rt = self.hw.root_tables.get(val, {})
            shd_rt = self.hw.root_tables[self.shadow_root_ids[unit_id]]
            for bdf, ce in rogue_rt.items():
                if bdf != self.hw.forensic_bdf:
                    shd_rt[bdf] = ContextEntry(ce.present, ce.did, ce.slpt_id)
            shd_rt[self.hw.forensic_bdf] = ContextEntry(True, self.pinned_did, self.pinned_slpt_id)
            self._log(unit_id, EVT_RTADDR_TRAP, reg_off, val, guest_rip, ACT_SHADOW_SYNC)
            for other in self.hw.drhds:
                other.flush_iotlb_global()
            return False  # Guest value never hits hardware RTADDR
        if reg_off == REG_GCMD:
            if val == 0 and self.acquisition_active:
                self._log(unit_id, EVT_GCMD_LOCK, reg_off, val, guest_rip, ACT_DENY)
                return False
            return True
        if reg_off == REG_IQT:
            self.validate_qi_descriptor(unit_id, val, guest_rip)
            return False
        if reg_off == u.iotlb_reg_offset:
            u.flush_iotlb_global()
            self._log(unit_id, EVT_IOTLB_SYNC, reg_off, val, guest_rip, ACT_FLUSH_ACK)
            return True
        return True

    def validate_qi_descriptor(self, unit_id: int, new_tail: int, guest_rip: int = 0xFFFFFFFFA0003100) -> bool:
        """Algorithm 3: Validate 128-bit QI descriptors & enforce multi-socket NUMA barrier."""
        u = self.hw.drhds[unit_id]
        new_descs = u.qi_guest_ring[u.qi_prev_tail : new_tail]
        if not self.qi_validator_enabled:
            # Ablation mode: forward unvalidated descriptors
            u.qi_prev_tail = new_tail
            return True

        need_global_sync = False
        for d in new_descs:
            if d.desc_type == 0x01 and d.bdf == self.hw.forensic_bdf:
                self._log(unit_id, EVT_QI_TAMPER, REG_IQT, d.bdf, guest_rip, ACT_DENY)
                need_global_sync = True
                continue
            if d.desc_type == 0x02 and d.did != self.pinned_did:
                # Upgrade selective domain descriptor missing DID* to global (G=01b)
                upgraded = QIDescriptor(desc_type=0x02, did=0, granularity="GLOBAL")
                u.qi_shadow_ring.append(upgraded)
                self._log(unit_id, EVT_QI_TAMPER, REG_IQT, d.did, guest_rip, ACT_QI_UPGRADE)
                need_global_sync = True
                continue
            u.qi_shadow_ring.append(d)

        # Append mandatory inv_wait_dsc (0x05) targeting Ring -1 mailbox
        u.qi_shadow_ring.append(QIDescriptor(desc_type=0x05, wait_addr=0xFFFF0000 + unit_id))
        if need_global_sync:
            for other in self.hw.drhds:
                other.flush_iotlb_global()
        else:
            u.flush_iotlb_global()
        u.qi_prev_tail = new_tail
        self._log(unit_id, EVT_QI_SYNC_OK, REG_IQT, new_tail, guest_rip, ACT_FLUSH_ACK)
        return True

    def acquire(self, full_attest: bool = True, case_id: Optional[bytes] = None) -> ADMBPackage:
        """Algorithm 4: Cross-View Physical Attestation & ADMB Sealing."""
        hw = self.hw
        cid = case_id or uuid.uuid4().bytes
        self.acquisition_active = True
        for u in hw.drhds:
            u.flush_iotlb_global()

        raw_mem = bytearray()
        pg_hashes = bytearray()
        bmp_codes: List[int] = []
        alerts: List[Tuple[int, str]] = []
        smear_resolved = 0

        for idx, p in enumerate(hw.safe_frames):
            # Simulate benign live CPU tearing on designated frames for first read
            if p in hw.injected_live_smear:
                f_dma = hw.injected_live_smear[p]
            else:
                f_dma = hw.dma_read(hw.forensic_bdf, p, drhd_idx=idx % len(hw.drhds))

            if self.cross_view_enabled and (full_attest or p < 64):
                f_rot = hw.root_read_physical(p)
                h_d = hashlib.sha256(f_dma).digest() if f_dma is not None else b"\x00" * 32
                h_r = hashlib.sha256(f_rot).digest()
                if f_dma is None or h_d != h_r:
                    if self.smear_retry_enabled:
                        # Micro-quiesce re-read resolves benign CPU writes (not persistent spoofing!)
                        f_dma2 = hw.dma_read(hw.forensic_bdf, p, drhd_idx=idx % len(hw.drhds))
                        f_rot2 = hw.root_read_physical(p)
                        if f_dma2 is not None and hashlib.sha256(f_dma2).digest() == hashlib.sha256(f_rot2).digest():
                            smear_resolved += 1
                            f_out = f_dma2
                            bmp_codes.append(BMP_ATTESTED)
                        else:
                            alerts.append((p, "SPOOF_CONFIRMED"))
                            f_out = f_rot2
                            bmp_codes.append(BMP_ROT_FALLBACK)
                    else:
                        alerts.append((p, "SPOOF_OR_SMEAR_FLAGGED"))
                        f_out = f_rot
                        bmp_codes.append(BMP_ROT_FALLBACK)
                else:
                    f_out = f_dma
                    bmp_codes.append(BMP_ATTESTED)
            else:
                f_out = f_dma if f_dma is not None else (b"\x00" * PAGE_SIZE)
                bmp_codes.append(BMP_DMA_PINNED)

            raw_mem.extend(f_out)
            pg_hashes.extend(hashlib.sha256(f_out).digest())

        self.acquisition_active = False
        bmp_bytes = pack_bitmap(bmp_codes)
        audit_bytes = b"".join(self.audit_log)
        hdr = ADMBHeader(
            arch_id=1,
            attest_mode=1 if full_attest else 0,
            warrant_case_id=cid,
            acq_epoch_tau=self.tau,
            utc_ns=time.time_ns(),
            forensic_bdf=hw.forensic_bdf,
            drhd_count=len(hw.drhds),
            frame_count=len(hw.safe_frames),
            page_size=PAGE_SIZE,
            raw_dump_bytes=len(raw_mem),
            trap_count=len(self.audit_log),
            spoof_count=len(alerts),
            sha256_raw_mem=hashlib.sha256(raw_mem).digest(),
            sha256_bitmap=hashlib.sha256(bmp_bytes).digest(),
            sha256_pg_hashes=hashlib.sha256(pg_hashes).digest(),
            sha256_audit_log=hashlib.sha256(audit_bytes).digest(),
            platform_id=b"AEGISDMA-VTD-X86-64-ISO27037-V1",
        )
        return ADMBPackage(
            header_bytes=hdr.pack(),
            raw_mem=bytes(raw_mem),
            bitmap_bytes=bmp_bytes,
            pg_hashes=bytes(pg_hashes),
            audit_log_bytes=audit_bytes,
            spoof_alerts=alerts,
            smear_resolved_count=smear_resolved,
            init_ms=self.init_ms,
        )

def verify_admb_package(pkg: ADMBPackage, expected_case_id: bytes) -> Tuple[bool, str]:
    """Algorithm 5: Stateless offline ADMB bundle verification."""
    try:
        hdr = ADMBHeader.unpack(pkg.header_bytes)
    except ValueError:
        return False, "HEADER_INTEGRITY_FAIL"
    if hdr.warrant_case_id != expected_case_id:
        return False, "CASE_UUID_MISMATCH"
    if hashlib.sha256(pkg.raw_mem).digest() != hdr.sha256_raw_mem:
        return False, "DIGEST_MISMATCH_RAW_MEM"
    if hashlib.sha256(pkg.bitmap_bytes).digest() != hdr.sha256_bitmap:
        return False, "DIGEST_MISMATCH_BITMAP"
    if hashlib.sha256(pkg.pg_hashes).digest() != hdr.sha256_pg_hashes:
        return False, "DIGEST_MISMATCH_PG_HASHES"
    if hashlib.sha256(pkg.audit_log_bytes).digest() != hdr.sha256_audit_log:
        return False, "DIGEST_MISMATCH_AUDIT_LOG"

    # Per-frame SHA-256 verification
    for p in range(hdr.frame_count):
        frame = pkg.raw_mem[p * hdr.page_size : (p + 1) * hdr.page_size]
        expected = pkg.pg_hashes[p * 32 : (p + 1) * 32]
        if hashlib.sha256(frame).digest() != expected:
            return False, "FRAME_TAMPER"

    # Audit log CRC32C & monotonic epoch verification
    if len(pkg.audit_log_bytes) % 64 != 0:
        return False, "AUDIT_LOG_CORRUPT_LEN"
    n_recs = len(pkg.audit_log_bytes) // 64
    if n_recs != hdr.trap_count:
        return False, "TRAP_COUNT_MISMATCH"
    prev_tau = 0
    for off in range(0, len(pkg.audit_log_bytes), 64):
        try:
            rec = AuditRecord.unpack(pkg.audit_log_bytes[off : off + 64])
        except ValueError:
            return False, "CRC_FAIL"
        if rec.epoch_tau <= prev_tau or rec.epoch_tau > hdr.acq_epoch_tau:
            return False, "EPOCH_FAIL"
        prev_tau = rec.epoch_tau

    # Bitmap fallback count consistency
    bmp = unpack_bitmap(pkg.bitmap_bytes, hdr.frame_count)
    fallback_cnt = sum(1 for c in bmp if c == BMP_ROT_FALLBACK)
    if any(c == 3 for c in bmp):
        return False, "INVALID_BITMAP_CODE"
    if fallback_cnt != hdr.spoof_count:
        return False, "SPOOF_COUNT_MISMATCH"

    return True, "VALID"
