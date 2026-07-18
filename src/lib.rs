use bitflags::Flags;
use goblin::pe::PE;
use crate::backend::LoaderBackend;
use crate::err::LdrError;
use crate::memory::{MemoryProtect, SectionCharacteristic};
use crate::option::LdrOption;

pub mod err;
pub mod backend;
pub mod memory;
pub mod option;

pub struct Ldr<'a> {
    pe: PE<'a>,
    base_addr: u64
}




impl<'a> Ldr<'a> {
    fn alloc_memory<T: LoaderBackend>(mapper: &mut T, size: usize) -> Result<u64, LdrError<T::E>> {
        mapper.alloc(size).map_err(LdrError::AllocError)
    }

    fn virtual_protect_memory<T: LoaderBackend>(mapper: &mut T, addr: u64, size: usize, protect: MemoryProtect) -> Result<(), LdrError<T::E>> {
        mapper.virtual_protect(addr, size, protect).map_err(LdrError::VirtualProtectError)
    }

    pub fn new_from_static_bytes<T: LoaderBackend>(mapper: &mut T, bytes: &'a [u8], map_option: LdrOption) -> Result<Self, LdrError<T::E>> {
        let pe = PE::parse(bytes)?;
        let opt_header = pe.header.optional_header.ok_or(LdrError::NotOptHeader)?;

        let base_addr = Self::alloc_memory(mapper, opt_header.windows_fields.size_of_image as usize)?;
        for sec in &pe.sections {
            let sec_car = SectionCharacteristic::from_bits(sec.characteristics).ok_or(LdrError::CaracteristicInvalid)?;
            let mut sec_protect;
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
            Self::virtual_protect_memory(mapper, sec_addr, sec_size, sec_protect)?;
        }

        if let Some(reloc) = pe.relocation_data {
            for block in reloc.blocks() {
                for word in block?.words() {
                    let word = word?;
                }
            }
        }
        Ok(Ldr { pe, base_addr })
    }
}
