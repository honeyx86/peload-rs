pub mod pe;
pub mod module;

pub enum MemoryProtect {
    Read,
    ReadWrite,
    Execute, // for hv etc, useless for now
    ReadExecute,
    ExecuteReadWrite,
}
