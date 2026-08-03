extern crate alloc;
use alloc::string::String;

#[derive(Debug)]
pub struct ModuleLoaded {
    /// just file name (kernel32.dll)
    pub module_name: String,
    /// full path here
    pub full_name: String,
    pub base_addr: u64,
    pub size: usize,
}