extern crate std;
use std::path::Path;
use alloc::ffi::CString;
use alloc::{format, vec};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use winproc_rs::memory::{AllocationType, PageFlags, PageProtect, PageProtection, VirtualFreeFlags};
use winproc_rs::Process;
use winproc_rs::thread::{ThreadCreationFlags};
use winproc_rs::windows_sys::Win32::Foundation::FreeLibrary;
use winproc_rs::windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExA, DONT_RESOLVE_DLL_REFERENCES, GetModuleFileNameA, GetModuleHandleA};
use crate::backend::LoaderBackend;
use crate::err::LdrError;
use crate::execute::MfsRegister;
use crate::Ldr;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use crate::option::{LdrOption, GetExportMethod};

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

impl ProcessMapper {
    pub const fn new(process: Process) -> Self {
        Self(process, false)
    }
    pub fn map_process(mut self, bytes: Vec<u8>, full_path: Option<String>, name: Option<String>, option: & mut LdrOption<Self>) -> Result<Ldr<ProcessMapper>, LdrError<std::io::Error>> {
        if let Some(use_ld) = &mut option.use_loaded_module {
            use_ld.get_export_method = GetExportMethod::ParseExport;
        }
        self.1 = option.section_protection.not_xw();
        Ldr::new_from_static_bytes(self, bytes, full_path, name, &option)
    }

    pub fn load_library(&mut self, dll: &str) -> Result<Option<u64>, <Self as LoaderBackend>::E> {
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
        std::mem::forget(alloc);
        Ok(base)
    }


    fn free(&mut self, _addr: u64, _size: usize) -> Result<(), Self::E> {
        Ok(())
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

    fn execute(&mut self, addr: u64, arg: hashbrown::HashMap<MfsRegister, u64>) -> Result<i32, Self::E> {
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
}