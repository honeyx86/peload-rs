use goblin::pe::export::Export;
use goblin::pe::import::Import;
use goblin::pe::PE;
use crate::backend::LoaderBackend;
use crate::err::LdrError;
use crate::memory::MemoryProtect;
use crate::memory::pe::{ImageRelocationType, SectionCharacteristic};
use crate::option::{LdrOption, UseLoadedModule};

pub mod err;
pub mod backend;
pub mod memory;
pub mod option;
pub mod ldrdef;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum ModuleState {
    Loading,
    Ready,
    Executed,
}


#[derive(Clone)]
pub struct LdrModule {
    name: Option<String>,
    full_path: Option<String>,
    data: Vec<u8>,
    is_64: bool,
    base_addr: u64,
    state: ModuleState,
}





fn get_export_with_export_table(pe: &[Export], func: &str) -> Option<u64> {
    pe.iter().find(|e| e.name.map(|name| name == func).unwrap_or(false)).map(|e|e.rva as u64)
}

impl LdrModule {
    pub fn get_pe<'a>(&self) -> Result<PE, LdrError<()>> {
        Ok(PE::parse(&self.data)?)
    }

    pub fn get_exported_function_by_name(&self, func: &str) -> Option<u64> {
        let pe = self.get_pe().ok()?;
        get_export_with_export_table(&pe.exports, func)
    }
}



pub struct Ldr {
    ldr: LdrModule,
    manual_loaded_module: Vec<LdrModule>,
}




impl Ldr {
    pub fn get_exported_function_by_name(&self, func: &str) -> Option<u64> {
        self.ldr.get_exported_function_by_name(func)
    }

    pub fn map_new_module<T: LoaderBackend>(mapper: &mut T, history_module: &mut Vec<LdrModule>, bytes: Vec<u8>, full_path: Option<String>, name: Option<String>, map_option: LdrOption) -> Result<Self, LdrError<T::E>> {
        let pe = PE::parse(&bytes)?;
        let opt_header = pe.header.optional_header.ok_or(LdrError::NotOptHeader)?;
        let base_addr = mapper.alloc(opt_header.windows_fields.size_of_image as usize).map_err(LdrError::AllocError)?;
        for sec in &pe.sections {
            let sec_car = SectionCharacteristic::from_bits(sec.characteristics).ok_or(LdrError::CaracteristicInvalid)?;
            let mut sec_protect = MemoryProtect::ExecuteReadWrite;
            if sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_EXECUTE) {
                if sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) && sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_WRITE) && !map_option.not_rw_section {
                    sec_protect = MemoryProtect::ExecuteReadWrite;
                } else if sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) {
                    sec_protect = MemoryProtect::ReadExecute;
                }
            } else if sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_WRITE) && sec_car.contains(SectionCharacteristic::IMAGE_SCN_MEM_READ) {
                sec_protect = MemoryProtect::ReadWrite;
            } else {
                if map_option.not_rw_section {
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

        if let Some(reloc) = &pe.relocation_data {
            for block in reloc.blocks() {
                let block = block?;
                for word in block.words() {
                    let word = word?;
                    match ImageRelocationType::try_from(word.reloc_type()).map_err(|_|LdrError::InvalidReloc)? {
                        ImageRelocationType::Dir64 => {
                            let addr = word.offset() as u64 + block.rva as u64 + base_addr;
                            let old_rel = mapper.read_memory_t::<u64>(addr).map_err(LdrError::ReadMemoryError)?;
                            let new_rel = old_rel - pe.image_base + base_addr;
                            mapper.write_memory_t(addr, new_rel).map_err(LdrError::WriteMemoryError)?;
                        }
                        ImageRelocationType::Absolute => {},
                        _ => return Err(LdrError::InvalidReloc),
                    }
                }
            }
        }

        let loaded_sys_module = if let Some(map) = map_option.use_loaded_module {
            Some((mapper.get_system_loaded_module().map_err(LdrError::GetLoadedSystemModuleError)?, map))
        } else {
            None
        };

        let ldr = LdrModule {
            name,
            full_path,
            data: bytes,
            base_addr,
            state: ModuleState::Loading,
            is_64: pe.is_64,
        };

        history_module.push(ldr);

        {

            for import in &pe.imports {
                let addr_import = base_addr + import.rva as u64;
                let mut target_addr: Option<u64> = None;
                if let Some((loaded_module, map)) = &loaded_sys_module
                    && let Some(module) = loaded_module.iter().find(|m|m.module_name.to_lowercase() == import.dll.to_lowercase()) {
                    match map {
                        UseLoadedModule::GetProdAddr => target_addr = Some(mapper.get_proc_address(module, &import.name).map_err(LdrError::GetProcAddressError)?),
                        UseLoadedModule::ParseExport => {
                            let path = mapper.resolve_sys_path(import.dll).map_err(LdrError::ResolveSysPathError)?;
                            let bytes = mapper.read_file(&path).map_err(LdrError::ReadFileError)?;
                            let pe = PE::parse(&bytes)?;
                            target_addr = get_export_with_export_table(&pe.exports, &import.name).map(|e|e + module.base_addr)
                        }
                    }
                }
                else if let Some(module) = history_module.iter().find(|e|e.name.clone().map(|e|e.to_lowercase()) == Some(import.dll.to_lowercase())) {
                    target_addr = module.get_exported_function_by_name(&import.name);
                }
                else if map_option.manual_load_module {
                    let path = mapper.resolve_sys_path(import.dll).map_err(LdrError::ResolveSysPathError)?;
                    let bytes = mapper.read_file(&path).map_err(LdrError::ReadFileError)?;
                    let mapped = Self::map_new_module(mapper, history_module, &bytes, Some(path), Some(import.name.to_string()), map_option)?;
                    target_addr = mapped.get_exported_function_by_name(&import.name);
                } else {
                    return Err(LdrError::NotImportDllFinded)
                }

                if !pe.is_64 {
                    let target_addr = target_addr.ok_or(LdrError::NotImportDllFinded)?;
                    mapper.write_memory_t(addr_import, target_addr).map_err(LdrError::WriteMemoryError)?;
                } else {
                    let target_addr = target_addr.ok_or(LdrError::NotImportDllFinded)? as u32;
                    mapper.write_memory_t(addr_import, target_addr).map_err(LdrError::WriteMemoryError)?;
                }
            }
        }
        Ok(ldr)
    }
    pub fn new_from_static_bytes<T: LoaderBackend>(mapper: &mut T, bytes: Vec<u8>, full_path: Option<String>, name: Option<String>, map_option: LdrOption) -> Result<Self, LdrError<T::E>> {
        let mut historic = Vec::new();
        Self::map_new_module(mapper, &mut historic, bytes, full_path, name, map_option)
    }
}


#[cfg(test)]
pub mod tests {
    use goblin::pe::PE;

    #[test]
    fn main_test() {
        // just for print the structure
        let pe = PE::parse(include_bytes!(r"C:\addprogramm\rhythia\swscale-7.dll")).unwrap();
        for import in pe.imports {
            println!("{:x?}", import);
        }
        for import2 in pe.import_data.unwrap().import_data {
            println!("{:x?}", import2);
        }
    }
}

