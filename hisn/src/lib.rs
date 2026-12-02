// Windows handles (HKEY, HANDLE) are pointer-typed but never dereferenced here.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
pub mod container;
pub mod ops;
pub mod quarantine;
pub mod scan;
pub mod selftest;
pub mod util;
pub mod zone;
pub mod desktop;
pub mod screen;
