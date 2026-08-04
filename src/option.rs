use alloc::vec::Vec;
pub use goblin::pe::exception::RuntimeFunction;
use crate::backend::LoaderBackend;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use crate::ut::FuncType;

pub type PgetSystemLoadedModuleFn<'a, T> = &'a dyn Fn(&mut T) -> Result<Vec<ModuleLoaded>, <T as LoaderBackend>::E>;


pub struct UseLoadedModule<'a, T: LoaderBackend> {
    pub only_same_path: bool,
    pub case_insensitive: bool,
    pub get_system_loaded_module: PgetSystemLoadedModuleFn<'a, T>,
    pub get_export_method: GetExportMethod<'a, T>,
}


impl<'a, T: LoaderBackend> UseLoadedModule<'a, T> {
    pub const fn new(only_same_path: bool, case_insensitive: bool, get_system_loaded_module: PgetSystemLoadedModuleFn<'a, T>, get_export_method: GetExportMethod<'a, T>) -> Self {
        Self { only_same_path, case_insensitive, get_export_method, get_system_loaded_module }
    }
}

pub type PgetProcAddrFn<'a, T> = &'a dyn Fn(&mut T, &ModuleLoaded, FuncType) -> Result<u64, <T as LoaderBackend>::E>;

pub enum GetExportMethod<'a, T: LoaderBackend> {
    /// Resolves exported functions using a user-provided callback.
    ///
    /// The callback is invoked for each requested export and is expected to
    /// return its address within the loaded module. It has the following
    /// signature:
    ///
    /// ```ignore
    /// fn get_proc_addr(
    ///     backend: &mut T,
    ///     module: &ModuleLoaded,
    ///     func: FuncType,
    /// ) -> Result<u64, T::E>
    /// ```
    ///
    /// This variant is useful when the backend already provides a native way
    /// to resolve exports (for example, by calling the platform's
    /// `GetProcAddress` equivalent).
    GetProdAddr(PgetProcAddrFn<'a, T>),

    /// Resolves exported functions by parsing the module's export directory.
    ///
    /// The loader first obtains the module's file path using
    /// [`LoaderBackend::resolve_sys_path`], then reads the image from disk using
    /// [`LoaderBackend::read_file`], and finally parses its export table to
    /// locate the requested symbols.
    ///
    /// This variant does not rely on any platform-specific export resolution
    /// routine.
    ParseExport,
}


pub type PloadLibrary<'a, T> = &'a dyn Fn(&mut T, &str) -> Result<Option<u64>, <T as LoaderBackend>::E>;

/// Controls how dependent modules are loaded when the loader is allowed to
/// load missing dependencies.
///
/// This option determines how imported modules that are not already present
/// in the target process are loaded.
pub enum LoadModuleMethod<'a, T: LoaderBackend> {
    /// Loads missing modules by manually mapping them.
    ///
    /// Each dependency is mapped using the same [`LdrOption`] instance that
    /// was originally provided to the loader. As a result, the same mapping options
    /// are applied recursively to every dependency.
    Manually,

    /// Delegates module loading to a user-provided callback.
    ///
    /// The callback is invoked with the DLL name exactly as it appears in the
    /// PE import table. The name is **not** resolved beforehand using
    /// `LoaderBackend::resolve_dll_name`. If the backend targets a custom
    /// environment, it is the callback's responsibility to resolve the module
    /// name to the appropriate file or image.
    ///
    /// The callback has the following signature:
    ///
    /// ```ignore
    /// fn load_module(
    ///     backend: &mut T,
    ///     dll_name: &str,
    /// ) -> Result<Option<u64>, T::E>
    /// ```
    ///
    /// If the callback returns:
    ///
    /// - `Ok(Some(base))`, the module is assumed to have been successfully
    ///   loaded and is used as-is. The loaded module **must** be discoverable
    ///   through [`LoaderBackend::get_system_loaded_module`], as the loader will
    ///   subsequently query it to resolve its exported symbols.
    ///
    ///
    ///
    /// - `Ok(None)`, the callback declines to load the module and the loader
    ///   falls back to [`LoadModuleMethod::Manually`], manually mapping the
    ///   dependency instead.
    ///
    /// The lifetime and unloading of modules loaded by this callback are
    /// entirely the responsibility of the caller.
    CustomLoad(PloadLibrary<'a, T>),
}



/// Controls how memory protection is applied to mapped PE sections.
#[derive(Copy, Clone)]
pub enum SectionProtectOption<'a, T: LoaderBackend> {
    /// Applies memory protection individually to each mapped section.
    ///
    /// `virtual_protect` is invoked once per section after its contents have
    /// been written into memory. It must have the following signature:
    ///
    /// ```ignore
    /// fn virtual_protect(
    ///     backend: &mut T,
    ///     address: u64,
    ///     size: usize,
    ///     protection: MemoryProtect,
    /// ) -> Result<(), T::E>
    /// ```
    ///
    /// If `not_xw` is `true`, writable and executable permissions are never
    /// combined. Instead, executable sections become read-execute and writable
    /// sections become read-write.
    ///
    /// If `not_xw` is `false`, executable sections that require write access
    /// may be mapped as execute-read-write (or execute-write if permitted).
    ApplyProtect {
        /// Callback used to change the protection of a mapped memory region.
        virtual_protect: &'a dyn Fn(&mut T, u64, usize, MemoryProtect) -> Result<(), T::E>,

        /// Whether writable and executable permissions may coexist.
        not_xw: bool,
    },

    /// Applies the same protection to the entire mapped image.
    ///
    /// This is the default mode (`MemoryProtect::ExecuteReadWrite`).
    /// No per-section protection changes are performed.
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
    pub use_loaded_module: Option<UseLoadedModule<'a, T>>,
    pub load_module: Option<LoadModuleMethod<'a, T>>,
    pub execute_tls_callback: bool,
    pub map_unwind: Option<&'a dyn Fn(&mut T, Vec<RuntimeFunction>) -> Result<(), T::E>>,
}


impl<'a, T: LoaderBackend> Default for LdrOption<'a, T> {
    fn default() -> Self {
        Self {
            section_protection: Default::default(),
            use_loaded_module: None,
            load_module: None,
            execute_tls_callback: true,
            map_unwind: None,
        }
    }
}


