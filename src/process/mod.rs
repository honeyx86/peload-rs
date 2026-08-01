extern crate std;

use alloc::ffi::CString;
use alloc::{format, vec};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use winproc_rs::memory::{AllocationType, PageFlags, PageProtect, PageProtection, VirtualFreeFlags};
use winproc_rs::Process;
use winproc_rs::thread::ThreadCreationFlags;
use winproc_rs::windows_sys::Win32::Foundation::FreeLibrary;
use winproc_rs::windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExA, DONT_RESOLVE_DLL_REFERENCES, GetModuleFileNameA};
use crate::backend::LoaderBackend;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;



fn memory_protect_to_page_protection(protect: MemoryProtect) -> PageProtection {
    match protect {
        MemoryProtect::ReadWrite => PageProtection::new(PageProtect::PageReadwrite, PageFlags::empty()),
        MemoryProtect::ReadExecute => PageProtection::new(PageProtect::PageExecuteRead, PageFlags::empty()),
        MemoryProtect::ExecuteReadWrite => PageProtection::new(PageProtect::PageExecuteReadwrite, PageFlags::empty()),
        MemoryProtect::Read => PageProtection::new(PageProtect::PageReadonly, PageFlags::empty()),
        MemoryProtect::Execute => panic!("not execute only possible"),
    }
}

impl LoaderBackend for Process {
    type E = std::io::Error;
    fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Self::E> {
        self.read_process_memory(addr, buf).map(|_|())
    }

    fn write_memory(&mut self, addr: u64, buf: &[u8]) -> Result<(), Self::E> {
        self.write_process_memory(addr, buf).map(|_|())
    }

    fn alloc(&mut self, size: usize, protect: MemoryProtect) -> Result<u64, Self::E> {
        let protect = memory_protect_to_page_protection(protect);
        let alloc = self.virtual_alloc(None, size, AllocationType::MEM_COMMIT | AllocationType::MEM_RESERVE, protect, VirtualFreeFlags::MEM_RELEASE)?;
        let base = alloc.base();
        // leak memory
        std::mem::forget(alloc);
        Ok(base)
    }


    fn virtual_protect(&mut self, addr: u64, size: usize, protect: MemoryProtect) -> Result<(), Self::E> {
        let page_protect = memory_protect_to_page_protection(protect);
        self.virtual_protect_ex(addr, size, page_protect)?;
        Ok(())
    }

    fn get_system_loaded_module(&mut self) -> Result<Vec<ModuleLoaded>, Self::E> {
        let all_module = self.modules_by_snap()?;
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
    /// [ParseExport](crate::option::UseLoadedModule::ParseExport) instead of calling this function.
    fn get_proc_address(&mut self, module: &ModuleLoaded, proc_name: &str) -> Result<u64, Self::E> {
        unsafe {
            let addr = GetProcAddress(module.base_addr as _, format!("{proc_name}\0").as_mut_ptr());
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

    fn virtual_free(&mut self, addr: u64, size: usize) -> Result<(), Self::E> {
        self.virtual_free_ex(addr, size, VirtualFreeFlags::MEM_RELEASE | VirtualFreeFlags::MEM_DECOMMIT)
    }

    fn execute(&mut self, addr: u64, arg1: u64) -> Result<i32, Self::E> {
        let thread = self.create_remote_thread(0, addr, arg1, ThreadCreationFlags::CREATE_IMMEDIATE)?;
        thread.wait(0xFFFFFFFF)?;
        Ok(thread.status()? as i32)
    }
}