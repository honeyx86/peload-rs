use alloc::string::String;

pub enum LdrError<T> {
    GoblinError(goblin::error::Error),
    NotOptHeader,
    NotPeData,
    CaracteristicInvalid,
    InvalidReloc,
    AllocError(T),
    VirtualProtectError(T),
    ReadMemoryError(T),
    WriteMemoryError(T),
    GetLoadedSystemModuleError(T),
    GetProcAddressError(T),
    ResolveSysPathError(T),
    ReadFileError(T),
    ExecError(T),
    VirtualFreeError(T),
    LoadLibraryError(T),
    MapUnwindError(T),
    NotImportDllFinded {dllname: String, function: String},
}

impl<T: core::fmt::Debug> core::fmt::Debug for LdrError<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::GoblinError(e) => f.debug_tuple("GoblinError").field(e).finish(),
            Self::NotOptHeader => f.write_str("NotOptHeader"),
            Self::NotPeData => f.write_str("NotPeData"),
            Self::CaracteristicInvalid => f.write_str("CaracteristicInvalid"),
            Self::InvalidReloc => f.write_str("InvalidReloc"),
            Self::AllocError(e) => f.debug_tuple("AllocError").field(e).finish(),
            Self::VirtualProtectError(e) => f.debug_tuple("VirtualProtectError").field(e).finish(),
            Self::ReadMemoryError(e) => f.debug_tuple("ReadMemoryError").field(e).finish(),
            Self::WriteMemoryError(e) => f.debug_tuple("WriteMemoryError").field(e).finish(),
            Self::GetLoadedSystemModuleError(e) => {
                f.debug_tuple("GetLoadedSystemModuleError").field(e).finish()
            }
            Self::GetProcAddressError(e) => {
                f.debug_tuple("GetProcAddressError").field(e).finish()
            }
            Self::ResolveSysPathError(e) => {
                f.debug_tuple("ResolveSysPathError").field(e).finish()
            }
            Self::ReadFileError(e) => f.debug_tuple("ReadFileError").field(e).finish(),
            Self::ExecError(e) => f.debug_tuple("ExecError").field(e).finish(),
            Self::VirtualFreeError(e) => f.debug_tuple("VirtualFreeError").field(e).finish(),
            Self::NotImportDllFinded { dllname, function } => {
                write!(f, "NotImportDllFinded: DLL `{dllname}`, function `{function}`")
            }
            Self::LoadLibraryError(e) => f.debug_tuple("LoadLibraryError").field(e).finish(),
            Self::MapUnwindError(e) => f.debug_tuple("MapUnwindError").field(e).finish(),
        }
    }
}

impl<T> From<goblin::error::Error> for LdrError<T> {
    fn from(e: goblin::error::Error) -> Self {
        LdrError::GoblinError(e)
    }
}