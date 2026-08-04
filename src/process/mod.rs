extern crate std;
use std::path::Path;
use alloc::ffi::CString;
use alloc::{format, vec};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::{mem};
use std::io::ErrorKind;
use goblin::pe::exception::RuntimeFunction;
use hashbrown::HashMap;
use winproc_rs::memory::{AllocationType, PageFlags, PageProtect, PageProtection, VirtualFreeFlags};
use winproc_rs::Process;
use winproc_rs::thread::{ThreadCreationFlags};
use winproc_rs::windows_sys::Win32::Foundation::FreeLibrary;
use winproc_rs::windows_sys::Win32::System::Diagnostics::Debug::{IMAGE_RUNTIME_FUNCTION_ENTRY, IMAGE_RUNTIME_FUNCTION_ENTRY_0};
use winproc_rs::windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExA, DONT_RESOLVE_DLL_REFERENCES, GetModuleFileNameA, GetModuleHandleA};
use crate::backend::LoaderBackend;
use crate::err::LdrError;
use crate::execute::MfsRegister;
use crate::{Ldr, LdrModule};
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use crate::option::{LdrOption, GetExportMethod, UseLoadedModule, SectionProtectOption, LoadModuleMethod};

fn memory_protect_to_page_protection(protect: MemoryProtect) -> PageProtection {
    match protect {
        MemoryProtect::ReadWrite => PageProtection::new(PageProtect::PageReadwrite, PageFlags::empty()),
        MemoryProtect::ReadExecute => PageProtection::new(PageProtect::PageExecuteRead, PageFlags::empty()),
        MemoryProtect::ExecuteReadWrite => PageProtection::new(PageProtect::PageExecuteReadwrite, PageFlags::empty()),
        MemoryProtect::Read => PageProtection::new(PageProtect::PageReadonly, PageFlags::empty()),
        _ => panic!("not protect only (execute, write) possible for page protection (x86 impossibility)"),
    }
}


pub struct ProcessMapper(Process, bool /* not_xw */);


/// Controls how page protections are applied after the image has been mapped.
pub enum MapProtectMethod {
    /// Applies the same protection to every mapped section.
    ///
    /// This ignores the original section characteristics from the PE image.
    AllSame(MemoryProtect),

    /// Applies protections according to the original PE section
    /// characteristics.
    ///
    /// When `not_xw` is `true`, writable and executable permissions are never
    /// combined. Sections that would normally be mapped as RWX are instead
    /// split into a writable phase followed by their final protection.
    Normally {
        /// Prevent writable and executable permissions from being applied
        /// simultaneously.
        not_xw: bool,
    },
}

impl Default for MapProtectMethod {
    fn default() -> Self {
        Self::Normally { not_xw: false }
    }
}

/// Controls how imported modules required by the mapped image are resolved.
pub enum LoadModuleBy {
    /// Loads missing modules using `LoadLibraryA`.
    ///
    /// This behaves like the Windows loader and lets the operating system
    /// resolve and initialize the module.
    LoadLibraryA,

    /// Loads missing modules using the library's custom PE loader.
    ///
    /// Dependencies are mapped manually instead of relying on the Windows
    /// loader.
    CustomLoad,
}


/// Options used by [`ProcessMapper::map_process`].
#[derive(Default)]
pub struct ProcessMapOption {
    /// Whether already loaded modules may be reused instead of loading them
    /// again.
    ///
    /// When enabled, the mapper first searches the target process for a module
    /// matching the requested dependency before attempting to load it.
    pub use_loaded_module: bool,

    /// Whether the image's unwind information should be registered.
    ///
    /// This is mainly useful on x64 so that exceptions can correctly unwind
    /// through the mapped image.
    pub map_unwid: bool,

    /// Controls how memory protections are applied to mapped sections.
    pub map_protect: MapProtectMethod,

    /// Whether TLS callbacks should be executed after the image has been
    /// mapped.
    pub execute_tls_callback: bool,

    /// Controls how imported modules are loaded when they cannot be found
    /// among the modules already present in the target process.
    ///
    /// Before attempting to load a dependency, the mapper first checks whether
    /// it is already available in the target process (for example through
    /// `GetModuleHandle` or an equivalent lookup).
    ///
    /// If this field is:
    ///
    /// - `Some(LoadModuleBy::LoadLibraryA)`, missing modules are loaded through
    ///   `LoadLibraryA`.
    /// - `Some(LoadModuleBy::CustomLoad)`, missing modules are mapped using the
    ///   library's manual PE loader.
    /// - `None`, missing modules are never loaded. Only modules that are
    ///   already present in the target process can be used, causing the mapping
    ///   to fail if an import cannot be resolved.
    pub load_module: Option<LoadModuleBy>,
}

impl ProcessMapper {
    pub const fn new(process: Process) -> Self {
        Self(process, false)
    }

    /// Executes a function in the target process using the Microsoft x64 calling
    /// convention.
    ///
    /// The function is called in a newly created remote thread with its first four
    /// integer or pointer arguments passed through the appropriate registers:
    ///
    /// - [`MfsRegister::Rcx`] → `RCX`
    /// - [`MfsRegister::Rdx`] → `RDX`
    /// - [`MfsRegister::R8`]  → `R8`
    /// - [`MfsRegister::R9`]  → `R9`
    ///
    /// Registers not present in `arg` are initialized to `0`.
    ///
    /// This helper is intended for calling exported functions or manually mapped
    /// code that follows the Microsoft x64 calling convention.
    ///
    /// Returns the remote thread exit code.
    pub fn execute_with_register(&self, addr: u64, arg: HashMap<MfsRegister, u64>) -> Result<i32, <Self as LoaderBackend>::E> {
        #[repr(C)]
        #[derive(Default)]
        pub struct ArgStub {
            rcx: u64,
            rdx: u64,
            r8: u64,
            r9: u64,
            target: u64,
        }
        let alloc_type = AllocationType::MEM_COMMIT | AllocationType::MEM_RESERVE;
        let page_protect = PageProtection::new(PageProtect::PageReadwrite, PageFlags::empty());
        let flag_free = VirtualFreeFlags::MEM_RELEASE | VirtualFreeFlags::MEM_DECOMMIT;
        let arg_mem = self.0.virtual_alloc(None, size_of::<ArgStub>(), alloc_type, page_protect, flag_free)?;
        let mut arg_stub = ArgStub {
            target: addr,
            ..ArgStub::default()
        };
        for (reg, val) in arg {
            match reg {
                MfsRegister::Rcx => arg_stub.rcx = val,
                MfsRegister::Rdx => arg_stub.rdx = val,
                MfsRegister::R8 => arg_stub.r8 = val,
                MfsRegister::R9 => arg_stub.r9 = val,
            }
        }
        arg_mem.write_t(arg_stub)?;

        let shellcode = b"\x49\x89\xCA\x49\x8B\x0A\x49\x8B\x52\x08\x4D\x8B\x42\x10\x4D\x8B\x4A\x18\x41\xFF\x62\x20";
        let shellmem = {
            match self.1 {
                true => {
                    let shellmem = self.0.virtual_alloc(None, shellcode.len(), alloc_type, page_protect, flag_free)?;
                    shellmem.write(shellcode)?;
                    self.0.virtual_protect_ex(shellmem.base(), shellmem.size(), PageProtection::new(PageProtect::PageExecuteRead, PageFlags::empty()))?;
                    shellmem
                }
                false => {
                    let shellmem = self.0.virtual_alloc(None, shellcode.len(), alloc_type, PageProtection::new(PageProtect::PageExecuteReadwrite, PageFlags::empty()), flag_free)?;
                    shellmem.write(shellcode)?;
                    shellmem
                }
            }
        };
        let thread = self.0.create_remote_thread(0, shellmem.base(), arg_mem.base(), ThreadCreationFlags::CREATE_IMMEDIATE)?;
        thread.wait(u32::MAX)?;
        Ok(thread.status()? as i32)
    }


    /// Registers the runtime function table of a manually mapped image.
    ///
    /// On x64 Windows, manually mapped images are not known by the system
    /// unwinder. This method registers the image's runtime function table so that
    /// exceptions can correctly unwind through code belonging to the mapped image.
    ///
    /// The runtime function entries are copied into the target process before being
    /// registered.
    ///
    /// This function is typically called automatically when
    /// [`ProcessMapOption::map_unwind`] is enabled.
    ///
    /// # Errors
    ///
    /// Returns an error if the runtime function table could not be registered or
    /// if any underlying Win32 operation fails.
    pub fn map_virtual_unwid(&mut self, ldr: &LdrModule, args: Vec<RuntimeFunction>) -> Result<(), <Self as LoaderBackend>::E> {
        let rtl_add_function = unsafe {
            GetProcAddress(GetModuleHandleA("Kernel32.dll\0".as_ptr().cast()), "RtlAddFunctionTable\0".as_ptr().cast()).unwrap()
        };
        let runt_size = args.iter().map(|e|IMAGE_RUNTIME_FUNCTION_ENTRY {
            BeginAddress: e.begin_address,
            EndAddress: e.end_address,
            Anonymous: IMAGE_RUNTIME_FUNCTION_ENTRY_0 {
                UnwindInfoAddress: e.unwind_info_address
            }
        }).collect::<Vec<_>>();
        let alloc_type = AllocationType::MEM_COMMIT | AllocationType::MEM_RESERVE;
        let page_protect = PageProtection::new(PageProtect::PageReadwrite, PageFlags::empty());
        let free_flags = VirtualFreeFlags::MEM_RELEASE | VirtualFreeFlags::MEM_DECOMMIT;
        let size = runt_size.len() * size_of::<IMAGE_RUNTIME_FUNCTION_ENTRY>();
        let arg_mem = self.0.virtual_alloc(None, size, alloc_type, page_protect, free_flags)?;
        let slice_arr = unsafe {core::slice::from_raw_parts(runt_size.as_ptr() as *const u8, size)};
        arg_mem.write(slice_arr)?;
        let mut arg_map = HashMap::new();
        arg_map.insert(MfsRegister::Rcx, arg_mem.base());
        arg_map.insert(MfsRegister::Rdx, runt_size.len() as u64);
        arg_map.insert(MfsRegister::R8, ldr.base_address());
        let res = self.execute_with_register(rtl_add_function as u64, arg_map)?;
        if res == 0 {
            return Err(std::io::Error::new(ErrorKind::Other, "failed to add unwid function"))
        }
        Ok(())
    }

    /// Maps a PE image into the target process.
    ///
    /// This is a convenience wrapper around [`Ldr`] that configures the loader
    /// according to the provided [`ProcessMapOption`] before mapping the image.
    ///
    /// The image is loaded from `bytes` and mapped into the target process.
    /// `full_path` and `name` are used as the module path and module name exposed
    /// by the mapped image when applicable.
    ///
    /// The behavior of the mapping process (section protections, dependency
    /// loading, TLS callbacks, unwind registration, etc.) is controlled by
    /// `option`.
    ///
    /// # Errors
    ///
    /// Returns [`LdrError`] if the image could not be mapped, if a required import
    /// could not be resolved, or if any underlying Win32 operation fails.
    pub fn map_process(mut self, bytes: Vec<u8>, full_path: Option<String>, name: Option<String>, option: &ProcessMapOption) -> Result<Ldr<ProcessMapper>, LdrError<std::io::Error>> {
        let mut ldr_option = LdrOption::default();
        let get_modules = |proc_map: &mut ProcessMapper| proc_map.get_system_loaded_module();
        let virtual_protect = |proc_map: &mut Self, addr, size, mem_protect | proc_map.virtual_protect(addr, size, mem_protect);
        let unwind = |proc_map: &mut Self, ldr: &LdrModule, runts: Vec<RuntimeFunction> | proc_map.map_virtual_unwid(ldr, runts);
        let load_library = |proc_map: &mut Self, dll: &str | proc_map.remote_load_library(dll);
        if option.use_loaded_module {
            ldr_option.use_loaded_module = Some(UseLoadedModule::new(false, true, &get_modules, GetExportMethod::ParseExport))
        }
        ldr_option.section_protection = match option.map_protect {
            MapProtectMethod::AllSame(mem) => SectionProtectOption::AllSame(mem),
            MapProtectMethod::Normally {not_xw} => {
                self.1 = not_xw;
                SectionProtectOption::ApplyProtect {virtual_protect: &virtual_protect, not_xw}
            }
        };
        ldr_option.execute_tls_callback = option.execute_tls_callback;
        if option.map_unwid {
            ldr_option.map_unwind = Some(&unwind);
        }
        ldr_option.load_module = option.load_module.as_ref().map(|e|match e {
            LoadModuleBy::CustomLoad => LoadModuleMethod::Manually,
            LoadModuleBy::LoadLibraryA => LoadModuleMethod::CustomLoad(&load_library)
        });
        Ldr::new_from_static_bytes(self, bytes, full_path, name, &ldr_option)
    }

    /// Changes the protection of a region in the target process.
    ///
    /// `protect` is translated to the corresponding Windows page protection before
    /// calling `VirtualProtectEx`.
    pub fn virtual_protect(&mut self, addr: u64, size: usize, protect: MemoryProtect) -> Result<(), <Self as LoaderBackend>::E> {
        self.0.virtual_protect_ex(addr, size, memory_protect_to_page_protection(protect))?;
        Ok(())
    }

    /// Loads a dll into the target process using [`LoadLibraryA`](https://learn.microsoft.com/fr-fr/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibrarya) with [`CreateRemoteThread`](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createremotethread).
    ///
    /// The DLL is loaded in a newly created remote thread. On success, the base
    /// address of the loaded module is returned.
    ///
    /// If the module cannot be found after [`LoadLibraryA`](https://learn.microsoft.com/fr-fr/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibrarya) completes, an error is
    /// returned.
    pub fn remote_load_library(&mut self, dll: &str) -> Result<Option<u64>, <Self as LoaderBackend>::E> {
        let dll_path = self.resolve_sys_path(dll)?;
        let mem_path = self.0.virtual_alloc(None, dll.len() + 1, AllocationType::MEM_COMMIT | AllocationType::MEM_RESERVE,
                                            PageProtection::new(PageProtect::PageReadwrite, PageFlags::empty()),
                                            VirtualFreeFlags::MEM_RELEASE | VirtualFreeFlags::MEM_DECOMMIT)?;

        mem_path.write(&format!("{dll_path}\0").as_bytes())?;
        let ldr_lib_a = unsafe {
            let k32 = GetModuleHandleA("Kernel32.dll\0".as_ptr() as _);
            GetProcAddress(k32, "LoadLibraryA\0".as_ptr() as _).unwrap()
        };
        let thread = self.0.create_remote_thread(0, ldr_lib_a as u64, mem_path.base(), ThreadCreationFlags::CREATE_IMMEDIATE)?;
        thread.wait(0xFFFFFFFF)?;
        let res = thread.status()? as i32;
        if res == 0 {
            return Err(std::io::Error::new(ErrorKind::InvalidInput, "invalid load library"));
        }
        let modules = self.0.modules_by_snap()?;
        let dll_path = Path::new(&dll_path);
        for modules in modules {
            if Path::new(modules.path()) == dll_path {
                return Ok(Some(modules.base()))
            }
        }
        Err(std::io::Error::new(ErrorKind::InvalidInput, "failed to load library"))
    }

    /// Returns the modules currently loaded in the target process.
    ///
    /// Each [`ModuleLoaded`] contains the module name, full path, base address and
    /// image size.
    ///
    /// This information is typically used to resolve imports against modules that
    /// are already loaded in the target process.
    pub fn get_system_loaded_module(&mut self) -> Result<Vec<ModuleLoaded>, <ProcessMapper as LoaderBackend>::E> {
        let all_module = self.0.modules_by_snap()?;
        let mut out = Vec::with_capacity(all_module.len());
        for module in all_module {
            out.push(ModuleLoaded {
                base_addr: module.base(),
                size: module.size(),
                full_name: module.path().to_string(),
                module_name: module.name().to_string(),
            })
        }
        Ok(out)
    }
}

impl LoaderBackend for ProcessMapper {
    type E = std::io::Error;
    fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Self::E> {
        self.0.read_process_memory(addr, buf).map(|_|())
    }

    fn write_memory(&mut self, addr: u64, buf: &[u8]) -> Result<(), Self::E> {
        Ok(self.0.write_process_memory(addr, buf).map(|_|())?)
    }

    fn alloc(&mut self, size: usize, protect: MemoryProtect) -> Result<u64, Self::E> {
        let protect = memory_protect_to_page_protection(protect);
        let alloc = self.0.virtual_alloc(None, size, AllocationType::MEM_COMMIT | AllocationType::MEM_RESERVE, protect, VirtualFreeFlags::MEM_RELEASE)?;
        let base = alloc.base();
        // leak memory
        mem::forget(alloc);
        Ok(base)
    }


    fn free(&mut self, _addr: u64, _size: usize) -> Result<(), Self::E> {
        Ok(())
    }

    fn resolve_sys_path(&mut self, dll_name: &str) -> Result<String, Self::E> {
        let dll_name = CString::new(dll_name).map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "invalid dll name"))?;
        unsafe {
            let module = LoadLibraryExA(dll_name.as_ptr() as _, std::ptr::null_mut(), DONT_RESOLVE_DLL_REFERENCES);
            if module.is_null() {
                return Err(std::io::Error::last_os_error());
            }

            let mut buffer = vec![0u8; 260];
            let len = GetModuleFileNameA(module, buffer.as_mut_ptr(), buffer.len() as u32);
            let result = if len == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                buffer.truncate(len as usize);
                Ok(String::from_utf8_lossy(&buffer).into_owned())
            };
            FreeLibrary(module);
            result
        }
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, Self::E> {
        std::fs::read(path)
    }

    fn execute(&mut self, addr: u64, arg: HashMap<MfsRegister, u64>) -> Result<i32, Self::E> {
        self.execute_with_register(addr, arg)
    }
}