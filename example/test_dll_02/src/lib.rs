use microseh::{try_seh};
use windows::core::{BOOL, PCSTR};
use windows::Win32::Foundation::*;
use windows::Win32::UI::WindowsAndMessaging::*;

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_hinst_dll: HINSTANCE, fdw_reason: u32, _lpv_reserved: *mut core::ffi::c_void) -> BOOL {
    const DLL_PROCESS_ATTACH: u32 = 1;

    if fdw_reason == DLL_PROCESS_ATTACH {
        let text = match try_seh(|| unsafe {
            *(0x1234usize as *mut u32) = 1;
        }) {
            Ok(_) => c"No exception",
            Err(e) => c"SEH OK",
        };

        unsafe {
            MessageBoxA(None, PCSTR(text.as_ptr() as _), PCSTR("Test\0".as_ptr() as _), MB_OK);
        }
    }

    TRUE
}