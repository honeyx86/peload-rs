#![feature(str_as_str)]
#![no_std]
extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::offset_of;
use goblin::pe::import::Import;
use goblin::pe::PE;
use goblin::pe::relocation::RelocationData;
use goblin::pe::tls::TlsData;
use crate::backend::LoaderBackend;
use crate::err::LdrError;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use crate::memory::pe::{ImageRelocationType, SectionCharacteristic};
use crate::option::{LdrOption, UseLoadedModule};
use crate::ut::{get_export_with_export_table, FuncType, resolve_func, DLL_PROCESS_ATTACH};

pub mod err;
pub mod backend;
pub mod memory;
pub mod option;
pub mod ldrdef;
pub mod allc;
#[cfg(feature = "process")]
pub mod process;
pub mod ut;

#[derive(Clone)]
pub struct LdrModule {
    name: Option<String>,
    full_path: Option<String>,
    data: Vec<u8>,
    is_64: bool,
    base_addr: u64,
    img_size: usize,
    img_base: u64,
    entry_point: u32,
}


type LoadedSysModule = Option<(Vec<ModuleLoaded>, UseLoadedModule)>;

impl LdrModule {
    fn pe<E>(&self) -> Result<PE<'_>, LdrError<E>> {
        Ok(PE::parse(&self.data)?)
    }
    pub fn name(&self) -> Option<&str> {
        self.name.as_ref().map(|name| name.as_str())
    }

    pub fn full_path(&self) -> Option<&str> {
        self.full_path.as_ref().map(|path| path.as_str())
    }
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn is_64(&self) -> bool {
        self.is_64
    }

    pub fn base_address(&self) -> u64 {
        self.base_addr
    }

    pub fn image_base(&self) -> u64 {
        self.img_base
    }

    pub fn img_size(&self) -> usize {
        self.img_size
    }

    pub fn entry_point(&self) -> u64 {
        self.base_addr + self.entry_point as u64
    }
    pub fn get_exported_function_by_name<T: LoaderBackend>(&self, mapper: &mut T, func: FuncType, history_modules: &mut Vec<LdrModule>, loaded_sys_module: &LoadedSysModule, map_opt: &LdrOption) -> Result<Option<u64>, LdrError<T::E>> {
        let pe = self.pe()?;
        Ok(get_export_with_export_table(mapper, self.base_addr, &pe, func, history_modules, loaded_sys_module, map_opt)?)
    }
    
    fn map_relocation<T: LoaderBackend>(&self, mapper: &mut T, rel: Option<RelocationData>) -> Result<(), LdrError<T::E>>{
        if let Some(reloc) = &rel {
            for block in reloc.blocks() {
                let block = block?;
                for word in block.words() {
                    let word = word?;
                    match ImageRelocationType::try_from(word.reloc_type()).map_err(|_|LdrError::InvalidReloc)? {
                        ImageRelocationType::Dir64 => {
                            let addr = word.offset() as u64 + block.rva as u64 + self.base_addr;
                            let old_rel = mapper.read_memory_t::<u64>(addr).map_err(LdrError::ReadMemoryError)?;
                            let new_rel = old_rel - self.img_base + self.base_addr;
                            mapper.write_memory_t(addr, new_rel).map_err(LdrError::WriteMemoryError)?;
                        }
                        ImageRelocationType::HighLow => {
                            let addr = word.offset() as u64 + block.rva as u64 + self.base_addr;
                            let old_rel = mapper.read_memory_t::<u32>(addr).map_err(LdrError::ReadMemoryError)?;
                            let new_rel = old_rel - self.img_base as u32 + self.base_addr as u32;
                            mapper.write_memory_t(addr, new_rel).map_err(LdrError::WriteMemoryError)?;
                        }
                        ImageRelocationType::Absolute => {},
                        _ => return Err(LdrError::InvalidReloc),
                    }
                }
            }
        }
        Ok(())
    }

    fn map_iat<T: LoaderBackend>(&self, mapper: &mut T, import: Vec<Import>, history_module: &mut Vec<LdrModule>, loaded_sys_module: LoadedSysModule, map_option: &LdrOption) -> Result<(), LdrError<T::E>> {
        history_module.push(self.clone());

        for import in &import {
            let addr_import = self.base_address() + import.offset as u64;
            let func_type = if import.name.is_empty() {
                FuncType::Ordinal(import.ordinal)
            } else {
                FuncType::Name(import.name.as_str())
            };
            let target_addr = resolve_func(mapper, import.dll, func_type, history_module, &loaded_sys_module, map_option)?.ok_or(LdrError::NotImportDllFinded)?;
            if self.is_64() {
                mapper.write_memory_t(addr_import, target_addr).map_err(LdrError::WriteMemoryError)?;
            } else {
                mapper.write_memory_t(addr_import, target_addr as u32).map_err(LdrError::WriteMemoryError)?;
            }
        }
        Ok(())
    }
    
    pub fn execute_dll_main<T: LoaderBackend>(&self, mapper: &mut T, target_addr: u64, reason: u32, reserved: u64) -> Result<i32, LdrError<T::E>> {
        #[repr(C)]
        pub struct DllMainArg {
            pub base_addr: u64,
            pub reason: u64,
            pub reserved: u64,
            pub target_addr: u64,
        }
        const _: () = assert!(offset_of!(DllMainArg, target_addr) == 0x18);
        const _: () = assert!(offset_of!(DllMainArg, reserved) == 0x10);
        const _: () = assert!(offset_of!(DllMainArg, reason) == 0x8);
        const _: () = assert!(offset_of!(DllMainArg, base_addr) == 0);
        let arg_alloc = mapper.alloc(size_of::<DllMainArg>(), MemoryProtect::ReadWrite).map_err(|e|LdrError::AllocError(e))?;
        let arg = DllMainArg { base_addr: self.base_address(), reason: reason as u64, reserved, target_addr };
        mapper.write_memory_t(arg_alloc, arg).map_err(|e|LdrError::WriteMemoryError(e))?;

        let shellcode = [0x49, 0x89, 0xCF, 0x49, 0x8B, 0x0F, 0x49, 0x8B, 0x57, 0x08, 0x4D, 0x8B, 0x47, 0x10, 0x41, 0xFF, 0x67, 0x18];
        let code_alloc = mapper.alloc(shellcode.len(), MemoryProtect::ReadWrite).map_err(|e|LdrError::AllocError(e))?;
        mapper.write_memory(code_alloc, &shellcode).map_err(|e|LdrError::WriteMemoryError(e))?;
        mapper.virtual_protect(code_alloc, shellcode.len(), MemoryProtect::ReadExecute).map_err(|e|LdrError::VirtualProtectError(e))?;
        let res = mapper.execute(code_alloc, arg_alloc).map_err(|e|LdrError::ExecError(e))?;

        mapper.free(arg_alloc, size_of::<DllMainArg>()).map_err(|e|LdrError::VirtualFreeError(e))?;
        mapper.free(code_alloc, shellcode.len()).map_err(|e|LdrError::VirtualFreeError(e))?;
        Ok(res)
    }
    
    pub fn map_tls<T: LoaderBackend>(&self, mapper: &mut T, tls_data: Option<TlsData>, ldr_option: &LdrOption) -> Result<(), LdrError<T::E>> {
        if let Some(tls_data) = tls_data && let Some(tls_option) = ldr_option.tls_option {
            if tls_option.execute_callback {
                for callback in tls_data.callbacks {
                    let callback = callback - self.image_base() + self.base_address();
                    self.execute_dll_main(mapper, callback, DLL_PROCESS_ATTACH, 0)?;
                }
            }
        }
        Ok(())
    }

    pub fn map_new_module<T: LoaderBackend>(mapper: &mut T, history_module: &mut Vec<LdrModule>, bytes: Vec<u8>, full_path: Option<String>, name: Option<String>, map_option: &LdrOption) -> Result<LdrModule, LdrError<T::E>> {
        let pe = PE::parse(&bytes)?;
        let opt_header = pe.header.optional_header.ok_or(LdrError::NotOptHeader)?;
        let img_size = opt_header.windows_fields.size_of_image as usize;
        let base_addr = mapper.alloc(img_size, MemoryProtect::ReadWrite).map_err(LdrError::AllocError)?;
        for sec in &pe.sections {
            let sec_car = SectionCharacteristic::from_bits(sec.characteristics).ok_or(LdrError::CaracteristicInvalid)?;
            let mut sec_protect = MemoryProtect::ExecuteReadWrite;
            if sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_EXECUTE) {
                if sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) && sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_WRITE) && !map_option.not_xw_section {
                    sec_protect = MemoryProtect::ExecuteReadWrite;
                } else if sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) {
                    sec_protect = MemoryProtect::ReadExecute;
                }
            } else if sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_WRITE) && sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) {
                sec_protect = MemoryProtect::ReadWrite;
            } else {
                if map_option.not_xw_section {
                    sec_protect = match sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_EXECUTE) {
                        true => MemoryProtect::ReadExecute,
                        false => MemoryProtect::ReadWrite,
                    };
                } else {
                    sec_protect = MemoryProtect::ExecuteReadWrite;
                }
            }
            let sec_addr = base_addr + sec.virtual_address as u64;
            let sec_size = sec.virtual_size as usize;
            let sec_data = sec.data(&bytes)?.ok_or(LdrError::NotPeData)?;
            mapper.write_memory(sec_addr, &sec_data).map_err(LdrError::WriteMemoryError)?;
            mapper.virtual_protect(sec_addr, sec_size, sec_protect).map_err(LdrError::VirtualProtectError)?;
        }

        let loaded_sys_module = if let Some(map) = map_option.use_loaded_module {
            Some((mapper.get_system_loaded_module().map_err(LdrError::GetLoadedSystemModuleError)?, map))
        } else {
            None
        };

        let ldr = LdrModule {
            name,
            full_path,
            data: bytes.clone(),
            base_addr,
            is_64: pe.is_64,
            img_size,
            img_base: pe.image_base,
            entry_point: pe.entry,
        };
        
        ldr.map_relocation(mapper, pe.relocation_data)?;
        ldr.map_iat(mapper, pe.imports, history_module, loaded_sys_module, &map_option)?;
        ldr.map_tls(mapper, pe.tls_data, &map_option)?;
        Ok(ldr)
    }
}


pub struct Ldr<T: LoaderBackend> {
    ldr: LdrModule,
    mapper: T,
    modules: Vec<LdrModule>,
}

impl<T: LoaderBackend> Ldr<T> {

    pub fn new_from_static_bytes(mapper: T, bytes: Vec<u8>, full_path: Option<String>, name: Option<String>, map_option: &LdrOption) -> Result<Self, LdrError<T::E>> {
        let mut historic = Vec::new();
        let mut mapper = mapper;
        let ldr = LdrModule::map_new_module(&mut mapper, &mut historic, bytes, full_path, name, map_option)?;
        Ok(Self {
            mapper, ldr, modules: historic
        })
    }

    pub fn entry_point(&self) -> u64 {
        self.ldr.entry_point()
    }
    pub fn execute_dllmain(&mut self, reason: u32, reserved: u64) -> Result<i32, LdrError<T::E>> {
        let entry = self.entry_point();
        self.ldr.execute_dll_main(&mut self.mapper, entry, reason, reserved)
    }

    pub fn base_address(&self) -> u64 {
        self.ldr.base_address()
    }

    pub fn pe_image_base(&self) -> u64 {
        self.ldr.image_base()
    }

    pub fn get_export_by_name(&mut self, name: &str, use_loaded_module: Option<UseLoadedModule>) -> Result<Option<u64>, LdrError<T::E>> {
        let loaded_sys_module = if let Some(map) = use_loaded_module {
            Some((self.mapper.get_system_loaded_module().map_err(LdrError::GetLoadedSystemModuleError)?, map))
        } else {
            None
        };
        self.ldr.get_exported_function_by_name(&mut self.mapper, FuncType::Name(name), &mut self.modules, &loaded_sys_module, &LdrOption::default())
    }
}

impl<T: LoaderBackend> Drop for Ldr<T> {
    fn drop(&mut self) {
        for module in &self.modules {
            let _ = self.mapper.free(module.base_addr, module.img_size);
        }
    }
}


#[cfg(test)]
pub mod tests {
    extern crate std;
    use std::println;
    use winproc_rs::{Process, ProcessAccess};
    use crate::option::{LdrOption, LoadModuleMethod, UseLoadedModule};
    use crate::process::ProcessMapper;


    #[test]
    fn main_test() {
        let process = Process::find_from_name("Notepad.exe").unwrap();
        let process = Process::open(ProcessAccess::ALL_ACCESS, false, process[0].th32ProcessID).unwrap();
        let target_dll = include_bytes!("../example/test_dll_01/target/release/test_dll.dll").to_vec();
        let mut option = LdrOption::default();
        option.use_loaded_module = Some(UseLoadedModule::ParseExport);
        option.load_module = Some(LoadModuleMethod::CustomLoad);
        option.not_xw_section = true;
        let proc_map = ProcessMapper::new(process);
        let mut ldr = proc_map.map_process(target_dll, None, None, option).unwrap();
        println!("dll loaded at {:#x}", ldr.base_address());
        let res = ldr.execute_dllmain(1, 0xdead).unwrap();
        println!("res = {:#x}", res);
        let func_addr = ldr.get_export_by_name("DllMain", Some(UseLoadedModule::ParseExport)).unwrap();
        println!("func addr = {:#x?}", func_addr);
        println!("entry point = {:#x}", ldr.entry_point());
    }
}

