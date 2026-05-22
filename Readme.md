# Adding a user to the local Administrators group — three approaches

## Method 1 — `NetLocalGroupAddMembers` (netapi32.dll)

This is the most straightforward approach and the exact API that `net.exe` calls under the hood. `NetLocalGroupAddMembers` with level 3 accepts a plain `DOMAIN\username` string, resolves it to a SID internally, and forwards the call to the SAM server via RPC. Because `windows-sys` emits the `#[link(name = "netapi32")]` pragma automatically, no manual library loading or `build.rs` is needed. This is the right choice for any production code that simply needs to manage local group membership.

## Method 2 — ADSI WinNT provider (COM / activeds.dll)

ADSI (Active Directory Service Interfaces) is a COM-based abstraction layer that sits above the native SAM calls. It represents local groups as `IADsGroup` objects addressed by `WinNT://HOSTNAME/GroupName,group` paths. Because `windows-sys` only provides raw FFI types without generated COM wrappers, the interface pointer's vtable must be navigated manually: `IADsGroup::Add` lives at slot 24, counting all inherited methods from `IUnknown`, `IDispatch`, and `IADs`. The user path must use the machine's actual NetBIOS name — using `"."` as a shorthand works for opening the group object but fails when resolving member paths. `activeds.dll` and `oleaut32.dll` are loaded dynamically since they are not linked by `windows-sys`.

## Method 3 — SAM API directly (samlib.dll)

This approach bypasses the high-level wrappers and speaks directly to the Security Account Manager. The call chain mirrors what `netapi32` does internally: `SamConnect` opens a handle to the local SAM server, `SamOpenDomain` opens the `BUILTIN` domain (S-1-5-32, where local groups live), `SamOpenAlias` opens the `Administrators` alias by its fixed RID (544), and `SamAddMemberToAlias` appends the user's SID. Two details matter: `SamConnect` requires a properly initialized `OBJECT_ATTRIBUTES` struct (even if all fields are zero except `Length`) — passing a null pointer causes `STATUS_ACCESS_DENIED` before the token is even evaluated; and using `MAXIMUM_ALLOWED` for all access masks avoids having to enumerate the exact permission bits for each object. `samlib.dll` has no import library in the public SDK, so all functions are loaded via `GetProcAddress`.
