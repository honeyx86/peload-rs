pub enum LdrError<T> {
    GoblinError(goblin::error::Error),
    NotOptHeader,
    AllocError(T),
    VirtualProtectError(T),
    CaracteristicInvalid,
}


impl<T> From<goblin::error::Error> for LdrError<T> {
    fn from(e: goblin::error::Error) -> Self {
        LdrError::GoblinError(e)
    }
}