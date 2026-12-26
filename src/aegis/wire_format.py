"""
Exact canonical big-endian binary wire formats matching Tables 4 & 5 of main.tex:
- 64-byte AuditRecord (CRC32C Castagnoli)
- 2-bit/frame packed attestation bitmap B
- 320-byte ADMBHeader (standard ISO/IEC 27037 SHA-256 digests)
"""
from dataclasses import dataclass
import hashlib
import struct
from typing import List

# Event types (Table 4)
EVT_TBL_TAMPER = 1
EVT_RTADDR_TRAP = 2
EVT_GCMD_LOCK = 3
EVT_QI_TAMPER = 4
EVT_QI_SYNC_OK = 5
EVT_IOTLB_SYNC = 6

# Actions taken
ACT_DENY = 1
ACT_SHADOW_SYNC = 2
ACT_QI_UPGRADE = 3
ACT_FLUSH_ACK = 4
ACT_ALLOW = 5

# 2-bit Attestation Bitmap codes (Section S2.2)
BMP_DMA_PINNED = 0
BMP_ATTESTED = 1
BMP_ROT_FALLBACK = 2

# Structs (big-endian, zero implicit padding)
AUDIT_BODY = struct.Struct(">QHHIQQIIQ12s")     # 8+2+2+4+8+8+4+4+8+12 = 60 B
AUDIT_FULL = struct.Struct(">60sI")              # 60 + 4 = 64 B

ADMB_BODY = struct.Struct(">8s16sQQIIQQQII32s32s32s32s80s")  # 288 B
ADMB_FULL = struct.Struct(">288s32s")                         # 320 B

assert AUDIT_BODY.size == 60 and AUDIT_FULL.size == 64
assert ADMB_BODY.size == 288 and ADMB_FULL.size == 320

# Castagnoli CRC32C table
_CRC32C_TBL = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0x82F63B78 if (_c & 1) else (_c >> 1)
    _CRC32C_TBL.append(_c)

def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc = _CRC32C_TBL[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF

@dataclass(frozen=True)
class AuditRecord:
    epoch_tau: int
    drhd_unit_id: int
    event_type: int
    reg_offset: int
    attempted_val: int
    guest_rip: int
    bdf_target: int
    action_taken: int
    tsc_timestamp: int

    def pack(self) -> bytes:
        body = AUDIT_BODY.pack(
            self.epoch_tau,
            self.drhd_unit_id & 0xFFFF,
            self.event_type & 0xFFFF,
            self.reg_offset & 0xFFFFFFFF,
            self.attempted_val & 0xFFFFFFFFFFFFFFFF,
            self.guest_rip & 0xFFFFFFFFFFFFFFFF,
            self.bdf_target & 0xFFFFFFFF,
            self.action_taken & 0xFFFFFFFF,
            self.tsc_timestamp & 0xFFFFFFFFFFFFFFFF,
            b"\x00" * 12,
        )
        return AUDIT_FULL.pack(body, crc32c(body))

    @classmethod
    def unpack(cls, raw: bytes) -> "AuditRecord":
        if len(raw) != 64:
            raise ValueError(f"Invalid AuditRecord length: {len(raw)} != 64")
        body, csum = AUDIT_FULL.unpack(raw)
        if crc32c(body) != csum:
            raise ValueError("AuditRecord CRC32C mismatch")
        f = AUDIT_BODY.unpack(body)
        return cls(
            epoch_tau=f[0],
            drhd_unit_id=f[1],
            event_type=f[2],
            reg_offset=f[3],
            attempted_val=f[4],
            guest_rip=f[5],
            bdf_target=f[6],
            action_taken=f[7],
            tsc_timestamp=f[8],
        )

@dataclass
class ADMBHeader:
    arch_id: int           # 1 = Intel VT-d, 2 = AMD-Vi
    attest_mode: int       # 1 = full, 0 = sampled
    warrant_case_id: bytes # 16 B
    acq_epoch_tau: int
    utc_ns: int
    forensic_bdf: int
    drhd_count: int
    frame_count: int
    page_size: int
    raw_dump_bytes: int
    trap_count: int
    spoof_count: int
    sha256_raw_mem: bytes
    sha256_bitmap: bytes
    sha256_pg_hashes: bytes
    sha256_audit_log: bytes
    platform_id: bytes     # 80 B

    def pack(self) -> bytes:
        magic = b"AEGIS1" + bytes([self.arch_id & 0xFF, self.attest_mode & 0xFF])
        body = ADMB_BODY.pack(
            magic,
            self.warrant_case_id,
            self.acq_epoch_tau,
            self.utc_ns,
            self.forensic_bdf,
            self.drhd_count,
            self.frame_count,
            self.page_size,
            self.raw_dump_bytes,
            self.trap_count,
            self.spoof_count,
            self.sha256_raw_mem,
            self.sha256_bitmap,
            self.sha256_pg_hashes,
            self.sha256_audit_log,
            self.platform_id.ljust(80, b"\x00")[:80],
        )
        return ADMB_FULL.pack(body, hashlib.sha256(body).digest())

    @classmethod
    def unpack(cls, raw: bytes) -> "ADMBHeader":
        if len(raw) != 320:
            raise ValueError(f"Invalid ADMBHeader length: {len(raw)} != 320")
        body, self_hash = ADMB_FULL.unpack(raw)
        if hashlib.sha256(body).digest() != self_hash:
            raise ValueError("ADMBHeader self-digest mismatch")
        f = ADMB_BODY.unpack(body)
        if f[0][:6] != b"AEGIS1":
            raise ValueError("Invalid ADMB magic bytes")
        return cls(
            arch_id=f[0][6],
            attest_mode=f[0][7],
            warrant_case_id=f[1],
            acq_epoch_tau=f[2],
            utc_ns=f[3],
            forensic_bdf=f[4],
            drhd_count=f[5],
            frame_count=f[6],
            page_size=f[7],
            raw_dump_bytes=f[8],
            trap_count=f[9],
            spoof_count=f[10],
            sha256_raw_mem=f[11],
            sha256_bitmap=f[12],
            sha256_pg_hashes=f[13],
            sha256_audit_log=f[14],
            platform_id=f[15],
        )

def pack_bitmap(codes: List[int]) -> bytes:
    out = bytearray((len(codes) + 3) // 4)
    for i, c in enumerate(codes):
        out[i >> 2] |= (c & 0x03) << (6 - 2 * (i & 3))
    return bytes(out)

def unpack_bitmap(raw: bytes, num_frames: int) -> List[int]:
    return [(raw[i >> 2] >> (6 - 2 * (i & 3))) & 0x03 for i in range(num_frames)]
