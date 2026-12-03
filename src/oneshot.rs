//! A value good for exactly one use: the prepared operation of a key that
//! requires user authentication on every use.

use crate::{Error, ErrorKind, Result};
use std::sync::Mutex;

/// Holds a value until its one use takes it.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) struct OneShot<T>(Mutex<Option<T>>);

#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
impl<T> OneShot<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Mutex::new(Some(value)))
    }

    /// Look at the value while it is unused; `None` once it is used.
    pub(crate) fn peek<R>(&self, f: impl FnOnce(&T) -> Option<R>) -> Option<R> {
        let guard = self.0.lock().ok()?;
        guard.as_ref().and_then(f)
    }

    /// Take the value for its one use. A second take is refused with
    /// `ProviderRefused`, as is a take after a thread panicked holding it.
    pub(crate) fn take(&self) -> Result<T> {
        let mut guard = self.0.lock().map_err(|_| already_used())?;
        guard.take().ok_or_else(already_used)
    }
}

fn already_used() -> Error {
    Error::new(
        ErrorKind::ProviderRefused,
        "a prepared operation is good for one use",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Removing the `take` in `OneShot::take` (handing out a clone, say)
    /// fails this test.
    #[test]
    fn a_prepared_value_serves_one_use_and_is_gone_after_it() {
        let once = OneShot::new(7u8);
        assert_eq!(once.peek(|v| Some(*v)), Some(7));
        assert_eq!(once.take().unwrap(), 7);
        assert_eq!(once.peek(|v| Some(*v)), None);
        assert_eq!(once.take().unwrap_err().kind(), ErrorKind::ProviderRefused);
        assert_eq!(once.take().unwrap_err().kind(), ErrorKind::ProviderRefused);
    }

    #[test]
    fn concurrent_uses_get_one_value_between_them() {
        let once = std::sync::Arc::new(OneShot::new(()));
        let wins: usize = (0..8)
            .map(|_| {
                let once = once.clone();
                std::thread::spawn(move || once.take().is_ok())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum();
        assert_eq!(wins, 1);
    }
}
