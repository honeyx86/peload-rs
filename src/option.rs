use alloc::vec::Vec;
pub use goblin::pe::exception::RuntimeFunction;
use crate::backend::LoaderBackend;
use crate::LdrModule;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use crate::ut::FuncType;

pub type PgetSystemLoadedModuleFn<'a, T> = &'a dyn Fn(&mut T) -> Result<Vec<ModuleLoaded>, <T as LoaderBackend>::E>;


/// Configuration used to resolve a module from the list of modules already
/// loaded in the target process.
///
/// This can be used to avoid loading a module multiple times by reusing an
/// existing one.
pub struct UseLoadedModule<'a, T: LoaderBackend> {
    /// If `true`, only the normalized module paths are compared.
    ///
    /// This means that two modules are considered identical only if they
    /// resolve to the same path (e.g. `C:\Windows\System32\kernel32.dll`),
    /// regardless of the filename alone.
    ///
    /// If `false`, the backend is free to compare module names instead.
    pub only_same_path: bool,
    /// Whether path or name comparisons should be performed in a
    /// case-insensitive manner.
    ///
    /// On Windows this is generally recommended, as the filesystem is usually
    /// case-insensitive.
    pub case_insensitive: bool,
    /// Callback used to retrieve the list of modules currently loaded by the
    /// target process.
    ///
    /// `Fn(&mut T) -> Result<Vec<ModuleLoaded>, T::E>`
    ///
    /// where:
    /// - `&mut T` is the loader backend instance.
    /// - `Vec<ModuleLoaded>` is the list of currently loaded modules.
    /// - `T::E` is the backend-specific error type.
    pub get_system_loaded_module: PgetSystemLoadedModuleFn<'a, T>,
    /// Method used to retrieve exports from an already loaded module.
    pub get_export_method: GetExportMethod<'a, T>,
}

impl<'a, T: LoaderBackend> UseLoadedModule<'a, T> {

    /// Creates a new [`UseLoadedModule`] configuration.
    ///
    /// * `only_same_path` controls whether modules are matched using their
    ///   normalized path rather than their filename.
    /// * `case_insensitive` controls whether comparisons ignore character
    ///   casing.
    /// * `get_system_loaded_module` is the callback used to enumerate the
    ///   modules already loaded by the target process.
    /// * `get_export_method` specifies how exports should be resolved from a
    ///   reused module.
    pub const fn new(only_same_path: bool, case_insensitive: bool, get_system_loaded_module: PgetSystemLoadedModuleFn<'a, T>, get_export_method: GetExportMethod<'a, T>) -> Self {
        Self {
            only_same_path,
            case_insensitive,
            get_export_method,
            get_system_loaded_module,
        }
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



pub type PvirtualProtect<'a, T> = &'a dyn Fn(&mut T, u64, usize, MemoryProtect) -> Result<(), <T as LoaderBackend>::E>;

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


/// Options controlling how a PE image is mapped.
pub struct LdrOption<'a, T: LoaderBackend> {
    /// Controls how memory protections are applied after the image has been
    /// mapped.
    ///
    /// This determines whether the original PE section protections are
    /// restored or whether a custom protection is applied to the mapped image.
    pub section_protection: SectionProtectOption<'a, T>,

    /// Controls whether modules already loaded in the target environment may
    /// be reused to satisfy imports.
    ///
    /// When set to `Some`, this option also defines how loaded modules are
    /// matched (for example by path or name) and how their exports are
    /// resolved.
    ///
    /// When set to `None`, every imported module is treated as not loaded.
    pub use_loaded_module: Option<UseLoadedModule<'a, T>>,

    /// Specifies how a dependency should be loaded when it cannot be resolved
    /// from the modules already present in the target environment.
    ///
    /// When set to `None`, missing dependencies are not loaded and the mapping
    /// fails if an import cannot be resolved.
    pub load_module: Option<LoadModuleMethod<'a, T>>,

    /// Whether TLS callbacks should be executed after the image has been
    /// mapped.
    pub execute_tls_callback: bool,

    /// Callback used to register the image's unwind information.
    ///
    /// This is mainly required on x64 so that exceptions can correctly unwind
    /// through functions belonging to the mapped image.
    ///
    /// Signature:
    ///
    /// ```ignore
    /// fn(
    ///     &mut T,
    ///     &LdrModule,
    ///     Vec<RuntimeFunction>,
    /// ) -> Result<(), T::E>
    /// ```
    pub map_unwind: Option<&'a dyn Fn(&mut T, &LdrModule, Vec<RuntimeFunction>) -> Result<(), T::E>>,
    /// Whether the PE headers should be mapped.
    ///
    /// When enabled, the PE headers are not written to the target memory. Only the
    /// image sections are mapped.
    pub erase_pe_header: bool,
    /// to free the memory of all modules loaded manually at drop
    pub free_on_drop: bool,
}


impl<'a, T: LoaderBackend> Default for LdrOption<'a, T> {
    fn default() -> Self {
        Self {
            section_protection: Default::default(),
            use_loaded_module: None,
            load_module: None,
            execute_tls_callback: true,
            map_unwind: None,
            erase_pe_header: false,
            free_on_drop: true,
        }
    }
}