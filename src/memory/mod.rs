pub mod module;
pub mod pe;

/// Memory access permissions.
///
/// This type is used by the loader and memory management APIs to describe the
/// protection applied to a memory region.
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Debug)]
pub enum MemoryProtect {
    /// Read-only access.
    Read,
    /// Write-only access.
    ///
    /// This protection is mainly useful for environments such as EPT/NPT.
    Write,
    /// Execute-only access.
    ///
    /// This protection is mainly useful for environments such as EPT/NPT.
    Execute,
    /// Write and execute access.
    ///
    /// This protection is mainly useful for environments such as EPT/NPT.
    ExecuteWrite,
    /// Read and execute access.
    ReadExecute,
    /// Read, write and execute access.
    ExecuteReadWrite,
    /// Read and write access.
    ReadWrite,
}

impl MemoryProtect {
    /// Returns `true` if execution is permitted.
    pub const fn is_execute(&self) -> bool {
        matches!(self, MemoryProtect::Execute | MemoryProtect::ExecuteWrite | MemoryProtect::ReadExecute | MemoryProtect::ExecuteReadWrite)
    }

    /// Returns `true` if reading is permitted.
    pub const fn is_readeable(&self) -> bool {
        matches!(self, MemoryProtect::Read | MemoryProtect::ReadExecute | MemoryProtect::ReadWrite | MemoryProtect::ExecuteReadWrite)
    }

    /// Returns `true` if writing is permitted.
    pub const fn is_writeable(&self) -> bool {
        matches!(self, MemoryProtect::Write | MemoryProtect::ExecuteWrite | MemoryProtect::ExecuteReadWrite | MemoryProtect::ReadWrite)
    }

    /// Removes write permission from executable protections.
    ///
    /// This is mainly used when writable and executable permissions should not
    /// be granted at the same time.
    ///
    /// Returns `None` for [`MemoryProtect::ExecuteWrite`], as there is no
    /// equivalent execute-only protection on Windows.
    pub const fn patch_execute_write(self) -> Option<Self> {
        match self {
            Self::ExecuteWrite => None,
            Self::ExecuteReadWrite => Some(Self::ReadExecute),
            e => Some(e),
        }
    }
}