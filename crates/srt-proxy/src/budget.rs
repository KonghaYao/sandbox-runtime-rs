//! 跨连接共享的有界缓冲计数；所有退出路径通过 RAII 归还。
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

pub(crate) const MAX_BUFFERED: usize = 256 << 20;
pub(crate) const EXHAUSTED: &str = "too many request bodies held for inspection";

#[derive(Clone, Default)]
pub(crate) struct Budget(Arc<AtomicUsize>);
pub(crate) struct Reservation {
    budget: Budget,
    size: usize,
}
impl Budget {
    pub(crate) fn reserve(&self, size: usize) -> Result<Reservation, String> {
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                n.checked_add(size).filter(|n| *n <= MAX_BUFFERED)
            })
            .map_err(|_| EXHAUSTED.to_owned())?;
        Ok(Reservation {
            budget: self.clone(),
            size,
        })
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.0.fetch_sub(self.size, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_limit_and_release() {
        let budget = Budget::default();
        let mut held = Vec::new();
        for _ in 0..8 {
            held.push(budget.clone().reserve(32 << 20).unwrap());
        }
        assert_eq!(budget.reserve(1).err().unwrap(), EXHAUSTED);
        held.pop();
        let replacement = budget.reserve(32 << 20).unwrap();
        assert!(budget.reserve(1).is_err());
        drop((held, replacement));
        assert!(budget.reserve(MAX_BUFFERED).is_ok());
    }
}
