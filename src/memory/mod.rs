pub mod pe;
pub mod module;

pub enum MemoryProtect {
    Read,
    ReadWrite,
    Execute,
    ReadExecute,
    ExecuteReadWrite,
}
