pub enum LdrError<T> {
    GoblinError(goblin::error::Error),
    NotOptHeader,
    NotPeData,
    CaracteristicInvalid,
    InvalidReloc,
    AllocError(T),
    VirtualProtectError(T),
    ReadMemoryError(T),
    WriteMemoryError(T),
}


impl<T> From<goblin::error::Error> for LdrError<T> {
    fn from(e: goblin::error::Error) -> Self {
        LdrError::GoblinError(e)
    }
}