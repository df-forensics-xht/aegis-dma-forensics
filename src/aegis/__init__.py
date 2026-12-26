"""AegisDMA Core Package: Ring -1 Shadow-IOMMU, QI Validator, Cross-View Attestation & ADMB."""
from .wire_format import (
    EVT_TBL_TAMPER, EVT_RTADDR_TRAP, EVT_GCMD_LOCK, EVT_QI_TAMPER, EVT_QI_SYNC_OK, EVT_IOTLB_SYNC,
    ACT_DENY, ACT_SHADOW_SYNC, ACT_QI_UPGRADE, ACT_FLUSH_ACK, ACT_ALLOW,
    BMP_DMA_PINNED, BMP_ATTESTED, BMP_ROT_FALLBACK,
    AuditRecord, ADMBHeader, crc32c, pack_bitmap, unpack_bitmap,
)
from .iommu_hw_model import (
    PAGE_SIZE, REG_ECAP, REG_GCMD, REG_GSTS, REG_RTADDR, REG_IQT, REG_IQA, REG_IRTA,
    QIDescriptor, DRHDUnit, HardwarePlatform,
)
from .aegis_vmm import AegisVMM, ADMBPackage, verify_admb_package
