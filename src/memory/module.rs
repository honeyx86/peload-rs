extern crate alloc;
use alloc::string::String;

/// Describes a module loaded in a custom loading environment.
#[derive(Debug, Clone, Default)]
pub struct ModuleLoaded {
    /// Module file name (for example `kernel32.dll`).
    pub module_name: String,
    /// Full path to the module on disk (or useable for [`crate::LoaderBackend::read_file`].
    pub full_name: String,
    /// Base address where the module is mapped.
    pub base_addr: u64,
    /// Size of the mapped image, in bytes.
    pub size: usize,
}