extern crate alloc;
use core::mem::MaybeUninit;
use crate::memory::MemoryProtect;
use alloc::string::String;
use alloc::vec::Vec;
use hashbrown::HashMap;
use crate::execute::MfsRegister;

pub trait LoaderBackend {
    /// Custom error type returned by the backend.
    type E;
    /// Reads memory from the target environment.
    ///
    /// The implementation must read `buf.len()` bytes starting from `addr` and
    /// write the result into `buf`.
    fn read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Self::E>;

    /// Reads a value of type `T` from the target memory.
    ///
    /// This is a helper function built on top of [`LoaderBackend::read_memory`].
    /// Implementations can override it if they want a more optimized way to read
    /// typed data.
    fn read_memory_t<T>(&mut self, addr: u64) -> Result<T, Self::E> {
        let mut buf = MaybeUninit::<T>::uninit();
        unsafe {
            let slice = core::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, size_of::<T>());
            self.read_memory(addr, slice)?;
            Ok(buf.assume_init())
        }
    }

    /// Writes memory to the target environment.
    ///
    /// The implementation must write all bytes from `buf` starting at `addr`.
    fn write_memory(&mut self, addr: u64, buf: &[u8]) -> Result<(), Self::E>;

    /// Writes a value of type `T` to the target memory.
    ///
    /// This is a helper function built on top of [`LoaderBackend::write_memory`].
    /// Implementations can override it if they want a more optimized way to write
    /// typed data.
    fn write_memory_t<T>(&mut self, addr: u64, data: T) -> Result<(), Self::E> {
        unsafe {
            let buf = core::slice::from_raw_parts(core::ptr::addr_of!(data) as *mut u8, size_of::<T>());
            self.write_memory(addr, buf)
        }
    }
    /// Allocates a memory region in the target environment.
    ///
    /// The allocated region must have the requested `size` and memory protection
    /// defined by [`MemoryProtect`].
    fn alloc(&mut self, size: usize, protect: MemoryProtect) -> Result<u64, Self::E>;

    /// Frees a previously allocated memory region.
    ///
    /// The region starts at `addr` and has a size of `size` bytes.
    fn free(&mut self, addr: u64, size: usize) -> Result<(), Self::E>;


    /// Resolves a regular dll name into its real file path.
    ///
    /// For example, a name like `"kernel32.dll"` should be resolved into the actual
    /// DLL path that can be used with [`LoaderBackend::read_file`].
    ///
    /// This function is not called when using [`UseLoadedModule::GetProcAddr`] with
    /// [`LoadModuleMethod::CustomLoad`], or when the `load_module` field is [`None`].
    ///
    /// The returned path must be usable as input for [`LoaderBackend::read_file`].
    fn resolve_sys_path(&mut self, dll_name: &str) -> Result<String, Self::E>;

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, Self::E>;

    /// Executes code at the given address.
    ///
    /// The function is called using the backend's execution mechanism.
    ///
    /// The values provided in `arg` are assigned to the corresponding registers
    /// before execution (for example `RCX`, `RDX`, `R8` and `R9` on x64 when using
    /// the Microsoft calling convention).
    ///
    /// The returned value corresponds to the exit code or return value produced by
    /// the executed function, depending on the backend implementation.
    fn execute(&mut self, addr: u64, arg: HashMap<MfsRegister, u64>) -> Result<i32, Self::E>;
}