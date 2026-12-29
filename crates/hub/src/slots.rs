//! Bound in-flight work without keeping an idle entry for every past member.
use std::sync::{Arc, Mutex};

pub struct Slots {
    total: usize,
    per_owner: usize,
    active: Mutex<Vec<Option<String>>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Busy {
    Member,
    Global,
}

pub struct Permit {
    slots: Arc<Slots>,
    owner: Option<String>,
}

impl Slots {
    pub fn new(total: usize, per_owner: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            per_owner,
            active: Mutex::new(Vec::with_capacity(total)),
        })
    }

    // A single, short critical section reserves both limits. The verifier has
    // no member identity and still counts against the global upload limit.
    pub fn acquire(self: &Arc<Self>, owner: Option<String>) -> Result<Arc<Permit>, Busy> {
        let mut active = self.active.lock().map_err(|_| Busy::Global)?;
        if owner.is_some() && active.iter().filter(|id| **id == owner).count() >= self.per_owner {
            return Err(Busy::Member);
        }
        if active.len() >= self.total {
            return Err(Busy::Global);
        }
        active.push(owner.clone());
        Ok(Arc::new(Permit { slots: self.clone(), owner }))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut active = self.slots.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = active.iter().position(|id| *id == self.owner) {
            active.swap_remove(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_limit_and_drop_of_last_handle() {
        let slots = Slots::new(4, 1);
        let owner = Some("a".to_owned());
        let a = slots.acquire(owner.clone()).unwrap();
        let work = a.clone();
        drop(a);
        assert_eq!(slots.acquire(owner.clone()).err(), Some(Busy::Member));
        let others: Vec<_> = ["b", "c", "d"].map(|s| slots.acquire(Some(s.into())).unwrap()).into();
        assert_eq!(slots.acquire(Some("e".into())).err(), Some(Busy::Global));
        drop(work);
        let _new = slots.acquire(owner).unwrap();
        drop(others);
        assert_eq!(slots.active.lock().unwrap().len(), 1);
    }
}
