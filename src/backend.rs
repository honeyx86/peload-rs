extern crate alloc;
use core::mem::MaybeUninit;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use alloc::string::String;
use alloc::vec::Vec;

pub trait LoaderBackend {
    /// custom error type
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
            let buf = core::slice::from_raw_parts(core::ptr::addr_of!(data) as *mut u8, size_of::<T>());
            self.write_memory(addr, buf)
        }
    }

    fn alloc(&mut self, size: usize, protect: MemoryProtect) -> Result<u64, Self::E>;

    fn virtual_protect(&mut self, addr: u64, size: usize, protect: MemoryProtect) -> Result<(), Self::E>;
    /// for module loaded in a target process or system
    fn get_system_loaded_module(&mut self) -> Result<Vec<ModuleLoaded>, Self::E>;
    
    
    /// find a exported function in a module
    fn get_proc_address(&mut self, module: &ModuleLoaded, proc_name: &str) -> Result<u64, Self::E>;
    
    fn resolve_sys_path(&mut self, dll_name: &str) -> Result<String, Self::E>;
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, Self::E>;
    fn virtual_free(&mut self, addr: u64, size: usize) -> Result<(), Self::E>;
    fn execute(&mut self, addr: u64, arg1: u64) -> Result<i32, Self::E>;
}