use bitflags::Flags;
use goblin::pe::PE;
use crate::backend::LoaderBackend;
use crate::err::LdrError;
use crate::memory::{ImageRelocationType, MemoryProtect, SectionCharacteristic};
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


    pub fn new_from_static_bytes<T: LoaderBackend>(mapper: &mut T, bytes: &'a [u8], map_option: LdrOption) -> Result<Self, LdrError<T::E>> {
        let pe = PE::parse(bytes)?;
        let opt_header = pe.header.optional_header.ok_or(LdrError::NotOptHeader)?;

        let base_addr = Self::alloc_memory(mapper, opt_header.windows_fields.size_of_image as usize)?;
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
                        _ => return Err(LdrError::InvalidReloc),
                    }
                }
            }
        }
        Ok(Ldr { pe, base_addr })
    }
}


#[test]
fn main_test() {
    let pe = PE::parse(include_bytes!(r"C:\addprogramm\rhythia\swscale-7.dll")).unwrap();
    for block in pe.relocation_data.unwrap().blocks() {
        let block = block.unwrap();
        println!("{:#?}", block);
        for word in block.words() {
            let word = word.unwrap();
            println!("{:#x}", word.offset() as u64 + block.rva as u64);
        }
    }
}
