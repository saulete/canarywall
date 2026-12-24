//! A `Mutex` whose owner panicked must not take down everyone behind it: we carry on with what we have.
use std::sync::{Mutex, MutexGuard, PoisonError};

pub trait Take<T> {
    fn take(&self) -> MutexGuard<'_, T>;
}

impl<T> Take<T> for Mutex<T> {
    fn take(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
