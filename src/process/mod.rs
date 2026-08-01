extern crate std;
use std::path::Path;
use alloc::ffi::CString;
use alloc::{format, vec};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use winproc_rs::memory::{AllocationType, PageFlags, PageProtect, PageProtection, VirtualFreeFlags};
use winproc_rs::Process;
use winproc_rs::thread::ThreadCreationFlags;
use winproc_rs::windows_sys::Win32::Foundation::FreeLibrary;
use winproc_rs::windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExA, DONT_RESOLVE_DLL_REFERENCES, GetModuleFileNameA, GetModuleHandleA};
use crate::backend::LoaderBackend;
use crate::err::LdrError;
use crate::Ldr;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use crate::option::{LdrOption, UseLoadedModule};
use crate::ut::FuncType;

fn memory_protect_to_page_protection(protect: MemoryProtect) -> PageProtection {
    match protect {
        MemoryProtect::ReadWrite => PageProtection::new(PageProtect::PageReadwrite, PageFlags::empty()),
        MemoryProtect::ReadExecute => PageProtection::new(PageProtect::PageExecuteRead, PageFlags::empty()),
        MemoryProtect::ExecuteReadWrite => PageProtection::new(PageProtect::PageExecuteReadwrite, PageFlags::empty()),
        MemoryProtect::Read => PageProtection::new(PageProtect::PageReadonly, PageFlags::empty()),
        MemoryProtect::Execute => panic!("not execute only possible"),
    }
}


pub struct ProcessMapper(Process);

impl ProcessMapper {
    pub const fn new(process: Process) -> Self {
        Self(process)
    }
    pub fn map_process(self, bytes: Vec<u8>, full_path: Option<String>, name: Option<String>, option: LdrOption) -> Result<Ldr<ProcessMapper>, LdrError<std::io::Error>> {
        let mut option = option;
        option.use_loaded_module = Some(UseLoadedModule::ParseExport);
        Ldr::new_from_static_bytes(self, bytes, full_path, name, &option)
    }
}

impl LoaderBackend for ProcessMapper {
    type E = std::io::Error;
    fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Self::E> {
        self.0.read_process_memory(addr, buf).map(|_|())
    }

    fn write_memory(&mut self, addr: u64, buf: &[u8]) -> Result<(), Self::E> {
        self.0.write_process_memory(addr, buf).map(|_|())
    }

    fn alloc(&mut self, size: usize, protect: MemoryProtect) -> Result<u64, Self::E> {
        let protect = memory_protect_to_page_protection(protect);
        let alloc = self.0.virtual_alloc(None, size, AllocationType::MEM_COMMIT | AllocationType::MEM_RESERVE, protect, VirtualFreeFlags::MEM_RELEASE)?;
        let base = alloc.base();
        // leak memory
        std::mem::forget(alloc);
        Ok(base)
    }


    fn virtual_protect(&mut self, addr: u64, size: usize, protect: MemoryProtect) -> Result<(), Self::E> {
        let page_protect = memory_protect_to_page_protection(protect);
        self.0.virtual_protect_ex(addr, size, page_protect)?;
        Ok(())
    }

    fn get_system_loaded_module(&mut self) -> Result<Vec<ModuleLoaded>, Self::E> {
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

    /// This implementation is only an example and should not be used in production.
    /// When using the process mapper, you must enable
    /// [ParseExport](UseLoadedModule::ParseExport) instead of calling this function.
    fn get_proc_address(&mut self, module: &ModuleLoaded, proc_name: FuncType) -> Result<u64, Self::E> {

        unsafe {
            let addr = GetProcAddress(module.base_addr as _, {
                match proc_name {
                    FuncType::Name(name) => format!("{name}\0").as_ptr() as _,
                    FuncType::Ordinal(ord) => ord as _,
                }
            });
            if addr.is_none() {
                return Err(std::io::Error::last_os_error());
            }
            Ok(addr.map(|a|a as u64).unwrap_or_default())
        }
    }

    fn resolve_sys_path(&mut self, dll_name: &str) -> Result<String, Self::E> {
        let dll_name = CString::new(dll_name).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid dll name"))?;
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

    fn virtual_free(&mut self, _addr: u64, _size: usize) -> Result<(), Self::E> {
        Ok(())
    }

    fn execute(&mut self, addr: u64, arg1: u64) -> Result<i32, Self::E> {
        let thread = self.0.create_remote_thread(0, addr, arg1, ThreadCreationFlags::CREATE_IMMEDIATE)?;
        thread.wait(0xFFFFFFFF)?;
        Ok(thread.status()? as i32)
    }

    fn load_library(&mut self, dll: &str) -> Result<Option<u64>, Self::E> {
        let dll_path = self.resolve_sys_path(dll)?;
        let mem_path = self.0.virtual_alloc(None, dll.len() + 1,
                                          AllocationType::MEM_COMMIT | AllocationType::MEM_RESERVE,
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
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid load library"));
        }
        let modules = self.0.modules_by_snap()?;
        let dll_path = Path::new(&dll_path);
        for modules in modules {
            if Path::new(modules.path()) == dll_path {
                return Ok(Some(modules.base()))
            }
        }
        Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "failed to load library"))
    }

    fn free_library(&mut self, _dll: u64) -> Result<(), Self::E> {
        Ok(())
    }
}