extern crate alloc;
use core::mem::MaybeUninit;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use alloc::string::String;
use alloc::vec::Vec;
use crate::ut::FuncType;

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
    fn get_proc_address(&mut self, module: &ModuleLoaded, proc_name: FuncType) -> Result<u64, Self::E>;

    fn resolve_sys_path(&mut self, dll_name: &str) -> Result<String, Self::E>;
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, Self::E>;
    fn virtual_free(&mut self, addr: u64, size: usize) -> Result<(), Self::E>;
    fn execute(&mut self, addr: u64, arg1: u64) -> Result<i32, Self::E>;
    /// Attempts to load a library using a custom external loader.
    ///
    /// This function is called before the internal loader tries to map the DLL.
    /// Implementations can provide their own loading mechanism (for example, using
    /// an existing module already loaded in the process).
    ///
    /// Returns:
    /// - `Ok(Some(address))` if the library was successfully loaded externally.
    ///   The returned address must be the base address of the loaded module.
    /// - `Ok(None)` if the library was not loaded externally and the caller should
    ///   proceed with the default loading process.
    /// - `Err(error)` if an error occurred while attempting to load the library.
    fn load_library(&mut self, dll: &str) -> Result<Option<u64>, Self::E>;

    /// Releases a library previously loaded by [`Self::load_library`].
    ///
    /// The provided address is the base address returned by `load_library`.
    ///
    /// This function is only called for libraries that were successfully loaded
    /// through the external loading mechanism.
    fn free_library(&mut self, dll: u64) -> Result<(), Self::E>;

}