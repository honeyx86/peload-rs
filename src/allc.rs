use crate::backend::LoaderBackend;
use crate::memory::MemoryProtect;

pub struct MapperAllocator<'a, T: LoaderBackend> {
    pub mapper: &'a mut T,
    pub base_addr: u64,
    pub size: usize,
}


impl<'a, T: LoaderBackend> MapperAllocator<'a, T> {
    pub fn new(mapper: &'a mut T, size: usize, protect: MemoryProtect) -> Result<MapperAllocator<'a, T>, T::E> {
        let base_addr = mapper.alloc(size, protect)?;
        Ok(Self {
            mapper, base_addr, size,
        })
    }
}

impl<'a, T: LoaderBackend> Drop for MapperAllocator<'a, T> {
    fn drop(&mut self) {
        let _ = self.mapper.virtual_free(self.base_addr, self.size);
    }
}