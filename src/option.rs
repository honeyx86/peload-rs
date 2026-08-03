use crate::backend::LoaderBackend;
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



/// describes how to protect distributed memory
#[derive(Copy, Clone)]
pub enum SectionProtectOption<'a, T: LoaderBackend> {
    ApplyProtect {
        virtual_protect: &'a dyn Fn(&mut T, u64, usize, MemoryProtect) -> Result<(), T::E>,
        not_xw: bool
    },
    AllSame(MemoryProtect),
}


impl<'a, T: LoaderBackend> Default for SectionProtectOption<'a, T> {
    fn default() -> SectionProtectOption<'a, T> {
        Self::AllSame(MemoryProtect::ExecuteReadWrite)
    }
}

impl<T: LoaderBackend> SectionProtectOption<'_, T> {
    pub const fn get_same_protect(&self) -> Option<MemoryProtect> {
        match self {
            Self::AllSame(protect) => Some(*protect),
            _ => None,
        }
    }

    pub const fn not_xw(&self) -> bool {
        matches!(self, Self::ApplyProtect {not_xw: true, ..})
    }
}


pub struct LdrOption<'a, T: LoaderBackend> {
    pub section_protection: SectionProtectOption<'a, T>,
    pub use_loaded_module: Option<UseLoadedModule>,
    pub load_module: Option<LoadModuleMethod>,
    pub tls_option: Option<TlsOption>,
    pub map_unwind: bool,
}


impl<'a, T: LoaderBackend> Default for LdrOption<'a, T> {
    fn default() -> Self {
        Self {
            section_protection: Default::default(),
            use_loaded_module: None,
            load_module: None,
            tls_option: None,
            map_unwind: false,
        }
    }
}


