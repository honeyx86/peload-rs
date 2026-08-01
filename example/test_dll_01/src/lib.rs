use windows::core::{BOOL, PCSTR};
use windows::Win32::Foundation::*;
use windows::Win32::UI::WindowsAndMessaging::*;

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_hinst_dll: HINSTANCE, fdw_reason: u32, _lpv_reserved: *mut core::ffi::c_void, ) -> BOOL {
    const DLL_PROCESS_ATTACH: u32 = 1;
    if fdw_reason == DLL_PROCESS_ATTACH {
        unsafe {
            MessageBoxA(None, PCSTR("its good\0".as_ptr() as _), PCSTR("\0".as_ptr() as _), MB_OK);
        }
    }
    TRUE
}