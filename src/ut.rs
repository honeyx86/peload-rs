use alloc::format;
use alloc::vec::Vec;
use goblin::pe::export::{Export, Reexport};
use goblin::pe::PE;
use crate::backend::LoaderBackend;
use crate::{LdrModule, LoadedSysModule};
use crate::err::LdrError;
use crate::option::{LdrOption, LoadModuleMethod, UseLoadedModule};



// name1 is always lowercase
pub fn find_name(name1: &str, name2: &str) -> bool {
    let name2l = name2.to_lowercase();
    name1.contains(&name2l) || name2l.contains(&name1)
}


pub const DLL_PROCESS_ATTACH: u32 = 1;



pub fn get_export_with_export_table<T: LoaderBackend>(mapper: &mut T, base_dll: u64, pe: &PE, func: FuncType, history_modules: &mut Vec<LdrModule>, loaded_sys_module: &LoadedSysModule, map_opt: &LdrOption) -> Result<Option<u64>, LdrError<T::E>> {
    if let Some(exp_data) = &pe.export_data {
        let ordi_base = exp_data.export_directory_table.ordinal_base;
        let all_ord = &exp_data.export_ordinal_table;
        let mut finded = None::<&Export>;
        for (i, exported) in pe.exports.iter().enumerate() {
            match func {
                FuncType::Name(name) => if exported.name.map(|n|n == name).unwrap_or(false) {
                    finded = Some(exported);
                }
                FuncType::Ordinal(ord) => if all_ord[i] + ordi_base as u16 == ord {
                    finded = Some(exported);
                }
            }
        }
        if let Some(finded) = finded {
            return if let Some(reexp) = &finded.reexport {
                let (new_func, lib) = match reexp {
                    Reexport::DLLName {export, lib} => (FuncType::Name(export), lib),
                    Reexport::DLLOrdinal {ordinal, lib} => (FuncType::Ordinal(*ordinal as u16), lib),
                };
                let lib = format!("{lib}.dll");
                resolve_func(mapper, &lib, new_func, history_modules, loaded_sys_module, map_opt)
            } else {
                extern crate std;
                std::println!("offset = {:#x} - {:?}", finded.rva, finded.name);
                Ok(Some(finded.rva as u64 + base_dll))
            }
        }
    }
    Ok(None)
}

#[derive(Debug)]
pub enum FuncType<'a> {
    Ordinal(u16),
    Name(&'a str),
}

pub fn resolve_func<T: LoaderBackend>(mapper: &mut T, rdll_name: &str, func: FuncType, history_module: &mut Vec<LdrModule>, loaded_sys_module: &LoadedSysModule, map_option: &LdrOption) -> Result<Option<u64>, LdrError<T::E>> {
    let dll_name = rdll_name.to_lowercase();
    let resolved = mapper.resolve_sys_path(&rdll_name).map_err(|e|LdrError::ResolveSysPathError(e))?.to_lowercase();
    if let Some((loaded_module, map)) = &loaded_sys_module
        && let Some(module) = loaded_module.iter().find(|m| find_name(&dll_name, &m.module_name) || find_name(&resolved, &m.module_name)) {
        match map {
            UseLoadedModule::GetProdAddr => Ok(Some(mapper.get_proc_address(module, func).map_err(LdrError::GetProcAddressError)?)),
            UseLoadedModule::ParseExport => {
                extern crate std;
                std::println!("ntdll = {} - {:?} - {:#x} - {}", rdll_name, func, module.base_addr, module.full_name);
                let bytes = mapper.read_file(&resolved).map_err(LdrError::ReadFileError)?;
                let pe = PE::parse(&bytes)?;
                Ok(get_export_with_export_table(mapper, module.base_addr, &pe, func, history_module, loaded_sys_module, map_option)?)
            }
        }
    } else if let Some(module) = history_module.iter().find(|m| m.name().map(|n| find_name(&dll_name, n)).unwrap_or(false)) {
        let mut temp_hist = history_module.clone();
        let result = module.get_exported_function_by_name(mapper, func, &mut temp_hist, loaded_sys_module, map_option);
        *history_module = temp_hist;
        result
    } else {
        match map_option.load_module.ok_or(LdrError::NotImportDllFinded)? {
            LoadModuleMethod::Manually => {
                let bytes = mapper.read_file(&resolved).map_err(LdrError::ReadFileError)?;
                let mapped = LdrModule::map_new_module(mapper, history_module, bytes, Some(resolved), Some(dll_name), map_option)?;
                mapped.get_exported_function_by_name(mapper, func, history_module, loaded_sys_module, map_option)
            }
            LoadModuleMethod::CustomLoad => {
                let base = mapper.load_library(&rdll_name).map_err(|e| LdrError::LoadLibraryError(e))?;
                if let Some(base) = base {
                    let path = mapper.resolve_sys_path(rdll_name).map_err(LdrError::ResolveSysPathError)?;
                    let bytes = mapper.read_file(&path).map_err(LdrError::ReadFileError)?;
                    let pe = PE::parse(&bytes)?;
                    Ok(get_export_with_export_table(mapper, base, &pe, func, history_module, loaded_sys_module, map_option)?)
                } else {
                    let bytes = mapper.read_file(&resolved).map_err(LdrError::ReadFileError)?;
                    let mapped = LdrModule::map_new_module(mapper, history_module, bytes, Some(resolved), Some(dll_name), map_option)?;
                    mapped.get_exported_function_by_name(mapper, func, history_module, loaded_sys_module, map_option)
                }
            }
        }
    }
}