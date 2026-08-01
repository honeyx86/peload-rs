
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

#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Debug, Default)]
pub struct LdrOption {
    pub not_xw_section: bool,
    pub use_loaded_module: Option<UseLoadedModule>,
    pub load_module: Option<LoadModuleMethod>,
    pub tls_option: Option<TlsOption>,
    pub map_unwind: bool,
}