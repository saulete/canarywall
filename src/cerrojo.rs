//! Un `Mutex` cuyo dueño falló no puede tumbar todo lo que venga detrás: se sigue con lo que haya.
use std::sync::{Mutex, MutexGuard, PoisonError};

pub trait Coge<T> {
    fn coge(&self) -> MutexGuard<'_, T>;
}

impl<T> Coge<T> for Mutex<T> {
    fn coge(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
