pub mod pe;
pub mod module;


#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Debug)]
pub enum MemoryProtect {
    /// ReadOnly access
    Read,
    /// 'WriteOnly' access (for ept/npt access)
    Write,
    /// 'ExecuteOnly' access (for ept/npt access)
    Execute,
    /// Allow Execute and write access (for ept/npt access)
    ExecuteWrite,
    ReadExecute,
    ExecuteReadWrite,
    ReadWrite,
}


impl MemoryProtect {
    pub const fn is_execute(&self) -> bool {
        matches!(self, MemoryProtect::Execute | MemoryProtect::ExecuteWrite | MemoryProtect::ReadExecute | MemoryProtect::ExecuteReadWrite)
    }

    pub const fn is_readeable(&self) -> bool {
        matches!(self, MemoryProtect::Read | MemoryProtect::ReadExecute | MemoryProtect::ReadWrite | MemoryProtect::ExecuteReadWrite)
    }

    pub const fn is_writeable(&self) -> bool {
        matches!(self, MemoryProtect::Write | MemoryProtect::ExecuteWrite | MemoryProtect::ExecuteReadWrite | MemoryProtect::ReadWrite)
    }

    pub const fn patch_execute_write(self) -> Option<Self> {
        match self {
            Self::ExecuteWrite => None,
            Self::ExecuteReadWrite => Some(Self::ReadExecute),
            e => Some(e)
        }
    }
}
