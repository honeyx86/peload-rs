extern crate alloc;
use core::mem::MaybeUninit;
use crate::memory::MemoryProtect;
use crate::memory::module::ModuleLoaded;
use alloc::string::String;
use alloc::vec::Vec;
use crate::ut::FuncType;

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

    /// Applies a memory protection to a memory region.
    ///
    /// The protection is applied starting at `addr` for the given `size` using the
    /// provided [`MemoryProtect`] enum.
    fn virtual_protect(&mut self, addr: u64, size: usize, protect: MemoryProtect) -> Result<(), Self::E>;
    /// Returns the modules currently loaded in the target environment.
    ///
    /// The returned list contains DLLs loaded by the system or the target process.
    /// It does not include modules manually mapped or loaded by the internal loader.
    ///
    /// This function is called when `use_loaded_module` is set to any
    /// [`UseLoadedModule`] value inside `Some(...)`
    fn get_system_loaded_module(&mut self) -> Result<Vec<ModuleLoaded>, Self::E>;


    /// Resolves an exported function address from a loaded dll module (returned by [`LoaderBackend::get_system_loaded_module`])
    ///
    /// The provided module comes from [`LoaderBackend::get_system_loaded_module`]
    /// and the function must return the address of the requested exported symbol.
    ///
    /// This function is only called when using
    /// `use_loaded_module = Some(`[`UseLoadedModule::GetProcAddr`]`)`.
    fn get_proc_address(&mut self, module: &ModuleLoaded, proc_name: FuncType) -> Result<u64, Self::E>;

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
    /// The implementation must be able to execute a function that takes at least
    /// one argument (`arg1`) and return the value contained in the `rax` register
    /// after execution.
    ///
    /// The returned value corresponds to the value returned by the executed
    /// function.
    fn execute(&mut self, addr: u64, arg1: u64) -> Result<i32, Self::E>;
    /// Note:
    /// When using [`CustomLoad`](LoadModuleMethod::CustomLoad) in option,
    /// the library loaded by this function must be visible in the return of [`get_system_loaded_module`](LoaderBackend::get_system_loaded_module)
    ///
    /// The returned address is treated as an already loaded module. The loader
    /// will not try to free or unload it by itself because it does not own the
    /// module lifetime.
    ///
    /// The user is responsible to keep the module alive and to manage its unload
    /// if needed. Please take this behavior into account when implementing a
    /// custom loader.
    fn load_library(&mut self, dll: &str) -> Result<Option<u64>, Self::E>;
}