pub enum LdrError {
    GoblinError(goblin::error::Error),
}


impl From<goblin::error::Error> for LdrError {
    fn from(e: goblin::error::Error) -> Self {
        LdrError::GoblinError(e)
    }
}