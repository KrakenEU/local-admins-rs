use std::ffi::OsStr;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetLocalGroupAddMembers, LOCALGROUP_MEMBERS_INFO_3,
};

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(once(0)).collect()
}

fn main() {
    let username = "dev\\low";
    let group    = "Administrators";

    match add_to_local_group(group, username) {
        Ok(())     => println!("[+] '{}' added to '{}'.", username, group),
        Err(code)  => eprintln!("[-] Win32 error: 0x{:08X}", code),
    }
}

fn add_to_local_group(group: &str, username: &str) -> Result<(), u32> {
    let     group_wide = to_wide(group);
    let mut user_wide  = to_wide(username);

    let mut member = LOCALGROUP_MEMBERS_INFO_3 {
        lgrmi3_domainandname: user_wide.as_mut_ptr(),
    };

    let status = unsafe {
        NetLocalGroupAddMembers(
            std::ptr::null(),
            group_wide.as_ptr(),
            3,
            &mut member as *mut _ as *mut u8,
            1,
        )
    };

    if status == 0 { Ok(()) } else { Err(status) }
}