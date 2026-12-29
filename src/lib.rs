#![feature(str_as_str)]
#![no_std]
extern crate alloc;
pub extern crate hashbrown;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::mem::offset_of;
use goblin::pe::exception::ExceptionData;
use goblin::pe::import::Import;
use goblin::pe::PE;
use goblin::pe::relocation::RelocationData;
use goblin::pe::section_table::SectionTable;
use goblin::pe::tls::TlsData;
use hashbrown::HashMap;
use windows_sys::Win32::System::Diagnostics::Debug::{IMAGE_NT_HEADERS32, IMAGE_NT_HEADERS64};
use windows_sys::Win32::System::SystemServices::IMAGE_DOS_HEADER;
use crate::backend::LoaderBackend;
use crate::err::LdrError;
use crate::execute::MfsRegister;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use crate::memory::pe::{ImageRelocationType, SectionCharacteristic};
use crate::option::{LdrOption, SectionProtectOption, UseLoadedModule};
use crate::ut::{get_export_with_export_table, FuncType, resolve_func, DLL_PROCESS_ATTACH};

pub mod err;
pub mod backend;
pub mod memory;
pub mod option;
#[cfg(feature = "process")]
pub mod process;
pub mod ut;
pub mod execute;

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
    free_on_drop: bool,
}


type LoadedSysModule<'a, T> = Option<(Vec<ModuleLoaded>, &'a UseLoadedModule<'a, T>)>;
pub type LdrResult<T, L> = Result<T, LdrError<<L as LoaderBackend>::E>>;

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

    pub fn get_exported_function_by_name<T: LoaderBackend>(&self, mapper: &mut T, func: FuncType, history_modules: &mut Vec<LdrModule>, loaded_sys_module: &LoadedSysModule<T>, map_opt: &LdrOption<T>) -> Result<Option<u64>, LdrError<T::E>> {
        let pe = self.pe()?;
        Ok(get_export_with_export_table(mapper, self.base_addr, &pe, func, history_modules, loaded_sys_module, map_opt)?)
    }

    fn map_relocation<T: LoaderBackend>(&self, mapper: &mut T, rel: Option<RelocationData>) -> LdrResult<(), T>{
        if let Some(reloc) = &rel {
            for block in reloc.blocks() {
                let block = block?;
                for word in block.words() {
                    let word = word?;
                    match ImageRelocationType::try_from(word.reloc_type()).map_err(|_| LdrError::InvalidReloc)? {
                        ImageRelocationType::Absolute => {},
                        ImageRelocationType::High => {
                            let addr = word.offset() as u64 + block.rva as u64 + self.base_addr;
                            let old = mapper.read_memory_t::<u16>(addr).map_err(LdrError::ReadMemoryError)?;
                            let delta = (self.base_addr - self.img_base) >> 16;
                            let new = old.wrapping_add(delta as u16);
                            mapper.write_memory_t(addr, new).map_err(LdrError::WriteMemoryError)?;
                        }
                        ImageRelocationType::Low => {
                            let addr = word.offset() as u64 + block.rva as u64 + self.base_addr;
                            let old = mapper.read_memory_t::<u16>(addr).map_err(LdrError::ReadMemoryError)?;
                            let delta = self.base_addr.wrapping_sub(self.img_base);
                            let new = old.wrapping_add(delta as u16);
                            mapper.write_memory_t(addr, new).map_err(LdrError::WriteMemoryError)?;
                        }
                        ImageRelocationType::HighLow => {
                            let addr = word.offset() as u64 + block.rva as u64 + self.base_addr;
                            let old = mapper.read_memory_t::<u32>(addr).map_err(LdrError::ReadMemoryError)?;
                            let delta = self.base_addr.wrapping_sub(self.img_base);
                            let new = old.wrapping_add(delta as u32);
                            mapper.write_memory_t(addr, new).map_err(LdrError::WriteMemoryError)?;
                        }
                        ImageRelocationType::Dir64 => {
                            let addr = word.offset() as u64 + block.rva as u64 + self.base_addr;
                            let old = mapper.read_memory_t::<u64>(addr).map_err(LdrError::ReadMemoryError)?;
                            let delta = self.base_addr.wrapping_sub(self.img_base);
                            let new = old.wrapping_add(delta);
                            mapper.write_memory_t(addr, new).map_err(LdrError::WriteMemoryError)?;
                        }
                        _ => return Err(LdrError::InvalidReloc),
                    }
                }
            }
        }
        Ok(())
    }

    fn map_iat<T: LoaderBackend>(&self, mapper: &mut T, import: Vec<Import>, history_module: &mut Vec<LdrModule>, map_option: &LdrOption<T>) -> LdrResult<(), T> {
        history_module.push(self.clone());
        for import in &import {
            let loaded_sys_module = if let Some(map) = &map_option.use_loaded_module {
                Some(((map.get_system_loaded_module)(mapper).map_err(LdrError::GetLoadedSystemModuleError)?, map))
            } else {
                None
            };
            let addr_import = self.base_address() + import.offset as u64;
            let func_type = if import.name.is_empty() {
                FuncType::Ordinal(import.ordinal)
            } else {
                FuncType::Name(import.name.as_str())
            };
            let target_addr = resolve_func(mapper, import.dll, func_type, history_module, &loaded_sys_module, map_option)?.ok_or(LdrError::NotImportDllFinded {dllname: import.dll.to_string(), function: import.name.to_string()})?;
            if self.is_64() {
                mapper.write_memory_t(addr_import, target_addr).map_err(LdrError::WriteMemoryError)?;
            } else {
                mapper.write_memory_t(addr_import, target_addr as u32).map_err(LdrError::WriteMemoryError)?;
            }
        }
        Ok(())
    }

    pub fn virtual_protect<T: LoaderBackend>(mapper: &mut T, addr: u64, size: usize, mem_protect: MemoryProtect, option: &SectionProtectOption<T>) -> LdrResult<(), T> {
        match option {
            SectionProtectOption::ApplyProtect {virtual_protect, not_xw} => {
                let mem_protect = {
                    if *not_xw {
                        mem_protect.patch_execute_write().unwrap_or(mem_protect)
                    } else {
                        mem_protect
                    }
                };
                virtual_protect(mapper, addr, size, mem_protect).map_err(LdrError::VirtualProtectError)?;
            },
            _ => return Ok(())
        }
        Ok(())
    }

    pub fn execute_dll_main<T: LoaderBackend>(&self, mapper: &mut T, target_addr: u64, reason: u32, reserved: u64) -> LdrResult<i32, T> {
        let mut arg = HashMap::new();
        arg.insert(MfsRegister::Rcx, self.base_addr);
        arg.insert(MfsRegister::Rdx, reason as u64);
        arg.insert(MfsRegister::R8, reserved);
        let res = mapper.execute(target_addr, arg).map_err(|e|LdrError::ExecError(e))?;
        Ok(res)
    }

    pub fn map_tls<T: LoaderBackend>(&self, mapper: &mut T, tls_data: Option<TlsData>, ldr_option: &LdrOption<T>) -> Result<(), LdrError<T::E>> {
        if let Some(tls_data) = tls_data && ldr_option.execute_tls_callback {
            for callback in tls_data.callbacks {
                let callback = callback - self.image_base() + self.base_address();
                self.execute_dll_main(mapper, callback, DLL_PROCESS_ATTACH, 0)?;
            }
        }
        Ok(())
    }

    fn raw_protect_map(sec: SectionCharacteristic) -> Option<MemoryProtect> {
        if sec.contains(SectionCharacteristic::IMAGE_SCN_MEM_EXECUTE) {
            if sec.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) && sec.contains(SectionCharacteristic::IMAGE_SCN_MEM_WRITE) {
                Some(MemoryProtect::ExecuteReadWrite)
            } else if sec.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) {
                Some(MemoryProtect::ReadExecute)
            } else if sec.contains(SectionCharacteristic::IMAGE_SCN_MEM_WRITE) {
                Some(MemoryProtect::ExecuteWrite)
            }
            else {
                Some(MemoryProtect::Execute)
            }
        }
        else if sec.contains(SectionCharacteristic::IMAGE_SCN_MEM_WRITE) && sec.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) {
            return Some(MemoryProtect::ReadWrite)
        } else if sec.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) {
            return Some(MemoryProtect::Read)
        } else if sec.contains(SectionCharacteristic::IMAGE_SCN_MEM_WRITE) {
            return Some(MemoryProtect::Write)
        } else {
            None
        }
    }

    fn section_caracteristic_to_memory_protect(sec: SectionCharacteristic, not_xw: bool) -> Option<MemoryProtect> {
        let sec_protect = Self::raw_protect_map(sec);
        if !not_xw {
            return sec_protect
        }
        if let Some(protect) = sec_protect {
            return match protect {
                MemoryProtect::ExecuteReadWrite => Some(MemoryProtect::ReadExecute),
                m => Some(m)
            }
        }
        sec_protect
    }

    fn map_section<T: LoaderBackend>(&self, mapper: &mut T, sections: &[SectionTable]) -> LdrResult<(), T> {
        for sec in sections {
            let sec_addr = self.base_addr + sec.virtual_address as u64;
            let raw = sec.data(&self.data)?;
            let mut copy_size = 0;
            if let Some(data) = raw {
                copy_size = data.len().min(sec.virtual_size as usize);
                mapper.write_memory(sec_addr, &data[..copy_size]).map_err(LdrError::WriteMemoryError)?;
            }

            if sec.virtual_size as usize > copy_size {
                let zeroed = vec![0u8; sec.virtual_size as usize - copy_size];
                mapper.write_memory(sec_addr + copy_size as u64, &zeroed).map_err(LdrError::WriteMemoryError)?;
            }
        }
        Ok(())
    }

    pub fn map_section_protect<T: LoaderBackend>(&self, mapper: &mut T, sections: &[SectionTable], protect_option: &SectionProtectOption<T>) -> LdrResult<(), T> {
        match protect_option {
            SectionProtectOption::AllSame(_) => return Ok(()),
            SectionProtectOption::ApplyProtect { virtual_protect, not_xw } => {
                for sec in sections {
                    let sec_addr = self.base_addr + sec.virtual_address as u64;
                    let sec_size = sec.virtual_size as usize;
                    let sec_char = SectionCharacteristic::from_bits_retain(sec.characteristics);
                    let proct = Self::section_caracteristic_to_memory_protect(sec_char, *not_xw).ok_or(LdrError::CaracteristicInvalid)?;
                    virtual_protect(mapper, sec_addr, sec_size, proct).map_err(LdrError::VirtualProtectError)?;
                }
            }
        }
        Ok(())
    }

    fn map_unwind_data<T: LoaderBackend>(&self, mapper: &mut T, exception: Option<ExceptionData>, ldr_option: &LdrOption<T>) -> LdrResult<(), T> {
        if let Some(exception) = exception {
            let mut except_vec = Vec::with_capacity(exception.len());
            for func in &exception {
                except_vec.push(func?);
            }
            if let Some(unwid_mapper) = ldr_option.map_unwind {
                unwid_mapper(mapper, self, except_vec).map_err(LdrError::MapUnwindError)?;
            }
        }
        Ok(())
    }

    pub fn map_new_module<T: LoaderBackend>(mapper: &mut T, history_module: &mut Vec<LdrModule>, bytes: Vec<u8>, full_path: Option<String>, name: Option<String>, map_option: &LdrOption<T>) -> LdrResult<LdrModule, T> {
        let pe = PE::parse(&bytes)?;
        let opt_header = pe.header.optional_header.ok_or(LdrError::NotOptHeader)?;
        let img_size = opt_header.windows_fields.size_of_image as usize;
        let initial_protect = map_option.section_protection.get_same_protect().unwrap_or(MemoryProtect::ReadWrite);
        let base_addr = mapper.alloc(img_size, initial_protect).map_err(LdrError::AllocError)?;
        let sections = pe.sections;
        let ldr = LdrModule {
            name,
            full_path,
            img_base: pe.image_base,
            entry_point: pe.entry,
            is_64: pe.is_64,
            data: bytes,
            base_addr,
            img_size,
            free_on_drop: map_option.free_on_drop,
        };
        let pe = ldr.pe()?;
        if !map_option.erase_pe_header {
            mapper.write_memory(base_addr, &ldr.data[..opt_header.windows_fields.size_of_headers as usize]).map_err(LdrError::WriteMemoryError)?;
            let dos_head_raw = mapper.read_memory_t::<IMAGE_DOS_HEADER>(base_addr).map_err(LdrError::ReadMemoryError)?;
            if pe.is_64 {
                let pimage_base = (base_addr + dos_head_raw.e_lfanew as u64) + offset_of!(IMAGE_NT_HEADERS64, OptionalHeader.ImageBase) as u64;
                mapper.write_memory_t(pimage_base, base_addr).map_err(LdrError::WriteMemoryError)?;
            } else {
                let pimage_base = (base_addr + dos_head_raw.e_lfanew as u64) + offset_of!(IMAGE_NT_HEADERS32, OptionalHeader.ImageBase) as u64;
                mapper.write_memory_t(pimage_base, base_addr as u32).map_err(LdrError::WriteMemoryError)?;
            };
        }
        ldr.map_section(mapper, &sections)?;
        ldr.map_relocation(mapper, pe.relocation_data)?;
        ldr.map_iat(mapper, pe.imports, history_module, &map_option)?;
        ldr.map_tls(mapper, pe.tls_data, &map_option)?;
        ldr.map_unwind_data(mapper, pe.exception_data, &map_option)?;
        ldr.map_section_protect(mapper, &sections, &map_option.section_protection)?;
        Ok(ldr)
    }
}


pub struct Ldr<T: LoaderBackend> {
    ldr: LdrModule,
    mapper: T,
    modules: Vec<LdrModule>,
}

impl<T: LoaderBackend> Ldr<T> {
    /// Maps a PE image from its raw bytes.
    ///
    /// The image is mapped using `mapper` according to the options specified in
    /// `map_option`.
    ///
    /// Any dependency loaded while mapping the image is tracked internally and may
    /// be reused later, for example when resolving forwarded exports.
    ///
    /// `full_path` and `name` describe the mapped image. They are used when
    /// resolving imports and whenever the loader needs to identify the module.
    pub fn new_from_pe_bytes(mapper: T, bytes: Vec<u8>, full_path: Option<String>, name: Option<String>, map_option: &LdrOption<T>) -> Result<Self, LdrError<T::E>> {
        let mut historic = Vec::new();
        let mut mapper = mapper;
        let ldr = LdrModule::map_new_module(&mut mapper, &mut historic, bytes, full_path, name, map_option)?;
        Ok(Self {
            mapper, ldr, modules: historic
        })
    }

    /// Returns the absolute address of the mapped image's entry point.
    ///
    /// This is equivalent to:
    /// `base_address() + AddressOfEntryPoint`.
    pub fn entry_point(&self) -> u64 {
        self.ldr.entry_point()
    }

    /// Executes the mapped image's `DllMain`.
    ///
    /// `reason` corresponds to the standard `fdwReason` argument passed to
    /// `DllMain` (e.g. `DLL_PROCESS_ATTACH`, `DLL_THREAD_ATTACH`, ...).
    ///
    /// `reserved` is forwarded as the `lpReserved` argument.
    ///
    /// The return value is the value returned by `DllMain`.
    pub fn execute_dllmain(&mut self, reason: u32, reserved: u64) -> Result<i32, LdrError<T::E>> {
        let entry = self.entry_point();
        self.ldr.execute_dll_main(&mut self.mapper, entry, reason, reserved)
    }
    /// Returns the base address at which the image is currently mapped.
    pub fn base_address(&self) -> u64 {
        self.ldr.base_address()
    }

    /// Returns the preferred image base specified in the PE headers.
    ///
    /// This value corresponds to the PE's `ImageBase` field and may differ
    /// from [`Self::base_address`] if the image had to be relocated.
    pub fn pe_image_base(&self) -> u64 {
        self.ldr.image_base()
    }

    /// Resolves an exported function by name.
    ///
    /// If `use_loaded_module` is provided, already loaded modules may be used
    /// to resolve forwarded exports according to the supplied configuration.
    ///
    /// Returns `Ok(None)` if the export could not be found.
    pub fn get_export_by_name(&mut self, name: &str, use_loaded_module: Option<UseLoadedModule<T>>) -> Result<Option<u64>, LdrError<T::E>> {
        let loaded_sys_module = if let Some(map) = &use_loaded_module {
            Some(((map.get_system_loaded_module)(&mut self.mapper).map_err(LdrError::GetLoadedSystemModuleError)?, map))
        } else {
            None
        };
        self.ldr.get_exported_function_by_name(&mut self.mapper, FuncType::Name(name), &mut self.modules, &loaded_sys_module, &LdrOption::<T>::default())
    }

    pub fn mapper(&self) -> &T {
        &self.mapper
    }

    pub fn mapper_mut(&mut self) -> &mut T {
        &mut self.mapper
    }
}

impl<T: LoaderBackend> Drop for Ldr<T> {
    fn drop(&mut self) {
        if self.ldr.free_on_drop {
            for module in &self.modules {
                if let Err(_) = self.mapper.free(module.base_addr, module.img_size) {
                    panic!("Failed to free memory mapped for {:?} module ({:#x})", module.name, module.base_addr);
                }
            }
        }
    }
}


#[cfg(test)]
pub mod tests {
    extern crate std;
    use std::println;
    use winproc_rs::{Process};
    use crate::process::{LoadModuleBy, MapProtectMethod, ProcessMapOption, ProcessMapper};


    #[test]
    fn main_test() {
        let process = Process::current();
        let target_dll = include_bytes!("../example/test_dll_01/target/release/test_dll.dll").to_vec();
        let proc_map = ProcessMapper::new(process);
        let mut option = ProcessMapOption::default();
        option.map_unwid = true;
        option.map_protect = MapProtectMethod::Normally {not_xw: true};
        option.execute_tls_callback = true;
        option.use_loaded_module = true;
        option.load_module = Some(LoadModuleBy::LoadLibraryA);
        let mut ldr = proc_map.map_process(target_dll, None, None, &mut option).unwrap();
        println!("dll loaded at {:#x}", ldr.base_address());
        let res = ldr.execute_dllmain(1, 0xdead).unwrap();
        println!("res = {:#x}", res);
    }
}

