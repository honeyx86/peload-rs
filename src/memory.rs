use bitflags::bitflags;
use num_enum::TryFromPrimitive;

pub enum MemoryProtect {
    Read,
    ReadWrite,
    Execute,
    ReadExecute,
    ExecuteReadWrite,
}




bitflags! {
    pub struct SectionCharacteristic: u32 {
        const IMAGE_SCN_RESERVED_0 = 0x00000000;
        const IMAGE_SCN_RESERVED_1 = 0x00000001;
        const IMAGE_SCN_RESERVED_2 = 0x00000002;
        const IMAGE_SCN_RESERVED_3 = 0x00000004;
        const IMAGE_SCN_TYPE_NO_PAD = 0x00000008;
        const IMAGE_SCN_RESERVED_4 = 0x00000010;
        const IMAGE_SCN_CNT_CODE = 0x00000020;
        const IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040;
        const IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080;
        const IMAGE_SCN_LNK_OTHER = 0x00000100;
        const IMAGE_SCN_LNK_INFO = 0x00000200;
        const IMAGE_SCN_RESERVED_5 = 0x00000400;
        const IMAGE_SCN_LNK_REMOVE = 0x00000800;
        const IMAGE_SCN_LNK_COMDAT = 0x00001000;
        const IMAGE_SCN_RESERVED_6 = 0x00002000;
        const IMAGE_SCN_NO_DEFER_SPEC_EXC = 0x00004000;
        const IMAGE_SCN_GPREL = 0x00008000;
        const IMAGE_SCN_RESERVED_7 = 0x00010000;
        const IMAGE_SCN_MEM_PURGEABLE = 0x00020000;
        const IMAGE_SCN_MEM_LOCKED = 0x00040000;
        const IMAGE_SCN_MEM_PRELOAD = 0x00080000;
        const IMAGE_SCN_ALIGN_1BYTES = 0x00100000;
        const IMAGE_SCN_ALIGN_2BYTES = 0x00200000;
        const IMAGE_SCN_ALIGN_4BYTES = 0x00400000;
        const IMAGE_SCN_ALIGN_8BYTES = 0x00800000;
        const IMAGE_SCN_ALIGN_16BYTES = 0x00500000;
        const IMAGE_SCN_ALIGN_32BYTES = 0x00600000;
        const IMAGE_SCN_ALIGN_64BYTES = 0x00700000;
        const IMAGE_SCN_ALIGN_128BYTES = 0x00800000;
        const IMAGE_SCN_ALIGN_256BYTES = 0x00900000;
        const IMAGE_SCN_ALIGN_512BYTES = 0x00a00000;
        const IMAGE_SCN_ALIGN_1024BYTES = 0x00b00000;
        const IMAGE_SCN_ALIGN_2048BYTES = 0x00c00000;
        const IMAGE_SCN_ALIGN_4096BYTES = 0x00d00000;
        const IMAGE_SCN_ALIGN_8192BYTES = 0x00e00000;
        const IMAGE_SCN_LNK_NRELOC_OVFL = 0x01000000;
        const IMAGE_SCN_MEM_DISCARDABLE = 0x02000000;
        const IMAGE_SCN_MEM_NOT_CACHED = 0x04000000;
        const IMAGE_SCN_MEM_NOT_PAGED = 0x08000000;
        const IMAGE_SCN_MEM_SHARED = 0x10000000;
        const IMAGE_SCN_MEM_EXECUTE = 0x20000000;
        const IMAGE_SCN_MEM_READ = 0x40000000;
        const IMAGE_SCN_MEM_WRITE = 0x80000000;
    }
}


#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, TryFromPrimitive)]
pub enum ImageRelocationType {
    Absolute = 0,
    High = 1,
    Low = 2,
    HighLow = 3,
    HighAdj = 4,
    MipsJmpAddrArmMov32RiscvHigh20 = 5,
    ThumbMov32RiscvLow12i = 7,
    RiscvLow12sLoongArch32markLaLoongArch64markLa = 8,
    MipsJmpAddr16 = 9,
    Dir64 = 10,
}