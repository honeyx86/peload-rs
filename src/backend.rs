use std::mem::MaybeUninit;
use std::ptr;
use crate::memory::MemoryProtect;

pub trait LoaderBackend {
    type E;
    fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Self::E>;
    fn read_memory_t<T>(&mut self, addr: u64) -> Result<T, Self::E> {
        let mut buf = MaybeUninit::<T>::uninit();
        unsafe {
            let slice = core::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, size_of::<T>());
            self.read_memory(addr, slice)?;
            Ok(buf.assume_init())
        }
    }
    fn write_memory(&mut self, addr: u64, buf: &[u8]) -> Result<(), Self::E>;
    fn write_memory_t<T>(&mut self, addr: u64, data: T) -> Result<(), Self::E> {
        unsafe {
            let buf = core::slice::from_raw_parts(ptr::addr_of!(data) as *mut u8, size_of::<T>());
            self.write_memory(addr, buf)
        }
    }

    fn alloc(&mut self, size: usize) -> Result<u64, Self::E>;
    
    fn virtual_protect(&mut self, addr: u64, size: usize, protect: MemoryProtect) -> Result<(), Self::E>;
}