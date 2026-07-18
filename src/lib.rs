use goblin::pe::PE;
use crate::err::LdrError;

pub mod err;
pub mod backend;

pub struct Ldr<'a> {
    pe: PE<'a>,
}



impl Ldr {
    pub fn new_from_static_bytes(bytes: &[u8]) -> Result<Self, LdrError> {
        let pe = PE::parse(bytes)?;
        Ok(Ldr { pe })
    }
}
