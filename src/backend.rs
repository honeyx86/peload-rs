use std::mem::MaybeUninit;
use std::ptr;
use crate::err::LdrError;

pub trait LoaderBackend {
    fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), LdrError>;
    fn read_memory_t<T>(&mut self, addr: u64) -> Result<T, LdrError> {
        let mut buf = MaybeUninit::<T>::uninit();
        unsafe {
            let slice = core::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, size_of::<T>());
            self.read_memory(addr, slice)?;
            Ok(buf.assume_init())
        }
    }
    fn write_memory(&mut self, addr: u64, buf: &[u8]) -> Result<(), LdrError>;
    fn write_memory_t<T>(&mut self, addr: u64, data: T) -> Result<(), LdrError> {
        unsafe {
            let buf = core::slice::from_raw_parts(ptr::addr_of!(data) as *mut u8, size_of::<T>());
            self.write_memory(addr, buf)
        }
    }
}