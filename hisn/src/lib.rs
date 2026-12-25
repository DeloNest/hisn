// Windows handles (HKEY, HANDLE) are pointer-typed but never dereferenced here.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
pub mod container;
pub mod desktop;
pub mod icon;
pub mod ops;
pub mod proc_guard;
pub mod procs;
pub mod quarantine;
pub mod reg;
pub mod scan;
pub mod screen;
pub mod selftest;
pub mod util;
pub mod zone;
