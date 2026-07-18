
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Debug)]
pub enum UseLoadedModule {
    GetProdAddr,
    ParseExport,
}

#[derive(Copy, Clone)]
pub struct LdrOption {
    pub not_rw_section: bool,
    pub use_loaded_module: Option<UseLoadedModule>,
    pub manual_load_module: bool,
}