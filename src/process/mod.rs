extern crate std;

use alloc::format;
use alloc::vec::Vec;
use winproc_rs::memory::{AllocationType, PageFlags, PageProtect, PageProtection, VirtualFreeFlags};
use winproc_rs::Process;
use winproc_rs::thread::ThreadCreationFlags;
use winproc_rs::windows_sys::Win32::System::LibraryLoader::GetProcAddress;
use crate::backend::LoaderBackend;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;

impl LoaderBackend for Process {
    type E = std::io::Error;
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, Self::E> {
        std::fs::read(path)
    }

    fn alloc(&mut self, size: usize, protect: MemoryProtect) -> Result<u64, Self::E> {
        let protect = match protect {
            MemoryProtect::ReadWrite => PageProtection::new(PageProtect::PageReadwrite, PageFlags::empty()),
            MemoryProtect::ReadExecute => PageProtection::new(PageProtect::PageExecuteRead, PageFlags::empty()),
            MemoryProtect::ExecuteReadWrite => PageProtection::new(PageProtect::PageExecuteReadwrite, PageFlags::empty()),
            MemoryProtect::Read => PageProtection::new(PageProtect::PageReadonly, PageFlags::empty()),
            MemoryProtect::Execute => panic!("not execute only possible"),
        };
        let alloc = self.virtual_alloc(None, size, AllocationType::MEM_COMMIT | AllocationType::MEM_RESERVE, protect, VirtualFreeFlags::MEM_RELEASE)?;
        let base = alloc.base();
        // leak memory
        std::mem::forget(base);
        Ok(base)
    }

    fn get_proc_address(&mut self, module: &ModuleLoaded, proc_name: &str) -> Result<u64, Self::E> {
        unsafe {
            let addr = GetProcAddress(module.base_addr as _, format!("{proc_name}\0").as_mut_ptr());
            if addr.is_none() {
                return Err(std::io::Error::last_os_error());
            }
            Ok(addr.map(|a|a as u64).unwrap_or_default())
        }
    }
    fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Self::E> {
        self.read_process_memory(addr, buf).map(|_|())
    }

    fn write_memory(&mut self, addr: u64, buf: &[u8]) -> Result<(), Self::E> {
        self.write_process_memory(addr, buf).map(|_|())
    }

    fn execute(&mut self, addr: u64, arg1: u64) -> Result<i32, Self::E> {
        let thread = self.create_remote_thread(0, addr, arg1, ThreadCreationFlags::CREATE_IMMEDIATE)?;
        thread.wait(0xFFFFFFFF)?;
        Ok(thread.status()? as i32)
    }

    fn virtual_protect(&mut self, addr: u64, size: usize, protect: MemoryProtect) -> Result<(), Self::E> {
        
    }
}