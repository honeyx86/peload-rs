use crate::memory::MemoryProtect;

#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Debug)]
pub enum UseLoadedModule {
    GetProdAddr,
    ParseExport,
}


#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Debug)]
pub struct TlsOption {
    pub store_tls_data: bool,
    pub execute_callback: bool,
}

#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Debug)]
pub enum LoadModuleMethod {
    Manually,
    CustomLoad,
}
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Debug)]
pub enum SectionProtectOption {
    AllSame(MemoryProtect),
    NotXw,
}

impl SectionProtectOption {
    pub const fn get_same_protect(&self) -> Option<MemoryProtect> {
        match self {
            Self::AllSame(protect) => Some(*protect),
            _ => None,
        }
    }
    
    pub const fn not_xw(&self) -> bool {
        matches!(self, Self::NotXw)
    }
}

#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Debug, Default)]
pub struct LdrOption {
    pub section_protection: Option<SectionProtectOption>,
    pub use_loaded_module: Option<UseLoadedModule>,
    pub load_module: Option<LoadModuleMethod>,
    pub tls_option: Option<TlsOption>,
    pub map_unwind: bool,
}