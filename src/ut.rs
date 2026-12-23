use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use goblin::pe::export::{Export, Reexport};
use goblin::pe::PE;
use typed_path::{WindowsPath};
use crate::backend::LoaderBackend;
use crate::{LdrModule, LdrResult, LoadedSysModule};
use crate::err::LdrError;
use crate::option::{LdrOption, LoadModuleMethod, GetExportMethod};



pub fn path_is_equal(name1: &WindowsPath, name2: &WindowsPath, case_insensitive: bool) -> bool {
    let p1 = name1.normalize();
    let p2 = name2.normalize();

    if case_insensitive {
        p1.to_string_lossy().eq_ignore_ascii_case(&p2.to_string_lossy())
    } else {
        p1 == p2
    }
}

pub fn str_is_equal(name1: &str, name2: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        name1.eq_ignore_ascii_case(name2)
    } else {
        name1 == name2
    }
}


pub const DLL_PROCESS_ATTACH: u32 = 1;



pub fn get_export_with_export_table<T: LoaderBackend>(mapper: &mut T, base_dll: u64, pe: &PE, func: FuncType, history_modules: &mut Vec<LdrModule>, loaded_sys_module: &LoadedSysModule<T>, map_opt: &LdrOption<T>) -> LdrResult<Option<u64>, T> {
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
                Ok(Some(finded.rva as u64 + base_dll))
            }
        }
    }
    Ok(None)
}

#[derive(Debug, Copy, Clone)]
pub enum FuncType<'a> {
    Ordinal(u16),
    Name(&'a str),
}

impl<'a> FuncType<'a> {
    pub fn to_string(self) -> String {
        match self {
            Self::Ordinal(ordinal) => format!("Ordinal({ordinal})"),
            Self::Name(name) => format!("Name({name})"),
        }
    }
}

pub fn resolve_func<T: LoaderBackend>(mapper: &mut T, rdll_name: &str, func: FuncType, history_module: &mut Vec<LdrModule>, loaded_sys_module: &LoadedSysModule<T>, map_option: &LdrOption<T>) -> LdrResult<Option<u64>, T> {
    let dll_name = rdll_name.to_lowercase();
    let rsvl = mapper.resolve_sys_path(&rdll_name).map_err(|e|LdrError::ResolveSysPathError(e))?;
    let resolved = WindowsPath::new(&rsvl);
    if let Some((loaded_module, map)) = &loaded_sys_module
        && let Some(module) = loaded_module.iter().find(|m| path_is_equal(resolved, WindowsPath::new(&m.full_name), map.case_insensitive)
            || !map.only_same_path && str_is_equal(&m.filename, rdll_name, map.case_insensitive)) {
        match map.get_export_method {
            GetExportMethod::GetProdAddr(get_proc_address) => Ok(Some(get_proc_address(mapper, module, func).map_err(LdrError::GetProcAddressError)?)),
            GetExportMethod::ParseExport => {
                let bytes = mapper.read_file(&rsvl).map_err(LdrError::ReadFileError)?;
                let pe = PE::parse(&bytes)?;
                Ok(get_export_with_export_table(mapper, module.base_addr, &pe, func, history_module, loaded_sys_module, map_option)?)
            }
        }
    } else if let Some(module) = history_module.iter().find(|m| m.full_path.as_ref().map(|n| path_is_equal(resolved, WindowsPath::new(&n), false)).unwrap_or(false)) {
        let mut temp_hist = history_module.clone();
        let result = module.get_exported_function_by_name(mapper, func, &mut temp_hist, loaded_sys_module, map_option);
        *history_module = temp_hist;
        result
    } else {
        match map_option.load_module.as_ref().ok_or(LdrError::NotImportDllFinded {dllname: dll_name.clone(), function: func.to_string()})? {
            LoadModuleMethod::Manually => {
                let bytes = mapper.read_file(&rsvl).map_err(LdrError::ReadFileError)?;
                let mapped = LdrModule::map_new_module(mapper, history_module, bytes, Some(rsvl), Some(dll_name), map_option)?;
                mapped.get_exported_function_by_name(mapper, func, history_module, loaded_sys_module, map_option)
            }
            LoadModuleMethod::CustomLoad(load_library) => {
                let base = load_library(mapper, &rdll_name).map_err(|e| LdrError::LoadLibraryError(e))?;
                if let Some(base) = base {
                    let path = mapper.resolve_sys_path(rdll_name).map_err(LdrError::ResolveSysPathError)?;
                    let bytes = mapper.read_file(&path).map_err(LdrError::ReadFileError)?;
                    let pe = PE::parse(&bytes)?;
                    Ok(get_export_with_export_table(mapper, base, &pe, func, history_module, loaded_sys_module, map_option)?)
                } else {
                    let bytes = mapper.read_file(&rsvl).map_err(LdrError::ReadFileError)?;
                    let mapped = LdrModule::map_new_module(mapper, history_module, bytes, Some(rsvl), Some(dll_name), map_option)?;
                    mapped.get_exported_function_by_name(mapper, func, history_module, loaded_sys_module, map_option)
                }
            }
        }
    }
}