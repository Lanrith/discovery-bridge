use super::Question;
use anyhow::{Result, ensure};
use discovery_core::Fact;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Interest {
    permanent: bool,
    dependent: bool,
    observed: bool,
    waiters: BTreeSet<u64>,
    end: u64,
    due: u64,
    refresh: Option<u64>,
    sent: Option<u64>,
    tries: u8,
}
impl Interest {
    fn scheduled(&self) -> Option<u64> {
        let retry = (self.permanent
            || (!self.observed && (self.dependent || !self.waiters.is_empty())))
        .then_some(self.due);
        retry.into_iter().chain(self.refresh).min()
    }
    fn retained(&self) -> bool {
        self.permanent || self.dependent || self.observed || !self.waiters.is_empty()
    }
}
/// One scheduler per link lifetime. The token bucket spans both transports.
pub struct Scheduler {
    work: BTreeMap<Question, Interest>,
    credit: u64,
    last: u64,
}
impl Default for Scheduler {
    fn default() -> Self {
        Self {
            work: BTreeMap::new(),
            credit: 20000,
            last: 0,
        }
    }
}
impl Scheduler {
    pub fn watch(&mut self, q: Question) {
        self.work.entry(q).or_default().permanent = true;
    }
    pub fn demand(&mut self, q: Question, id: u64, now: u64) -> Result<()> {
        self.prune(now);
        ensure!(
            self.work.contains_key(&q)
                || self
                    .work
                    .values()
                    .filter(|w| !w.waiters.is_empty()
                        && !w.permanent
                        && !w.dependent
                        && !w.observed)
                    .count()
                    < 16,
            "cold interest limit"
        );
        let w = self.work.entry(q).or_default();
        if w.waiters.is_empty() {
            w.end = now + 6000;
        }
        ensure!(
            w.waiters.contains(&id) || w.waiters.len() < 64,
            "waiter limit"
        );
        w.waiters.insert(id);
        Ok(())
    }
    pub fn cancel(&mut self, id: u64) {
        self.work.retain(|_, w| {
            w.waiters.remove(&id);
            w.retained()
        });
    }
    fn prune(&mut self, now: u64) {
        self.work.retain(|_, w| {
            if now >= w.end {
                w.waiters.clear();
            }
            w.retained()
        });
    }
    /// Recompute dependencies from the current authorized graph. Re-reading
    /// the same facts cannot slide a deadline or repeat an attempt.
    pub fn sync<'a>(
        &mut self,
        needs: BTreeSet<Question>,
        live: impl Iterator<Item = &'a Fact>,
        allowed: impl Fn(&Question) -> bool,
    ) {
        for w in self.work.values_mut() {
            w.observed = false;
            w.dependent = false;
            w.refresh = None;
        }
        for q in needs {
            self.work.entry(q).or_default().dependent = true;
        }
        for f in live {
            let q = Question::new(f.record.name.clone(), f.record.data.kind());
            let w = self.work.entry(q).or_default();
            w.observed = true;
            let jitter = f
                .record
                .name
                .labels()
                .iter()
                .flatten()
                .fold(f.received, |hash, b| {
                    hash.wrapping_mul(31).wrapping_add(*b as u64)
                });
            let next = refresh_times(f, jitter)
                .into_iter()
                .find(|t| w.sent.is_none_or(|s| *t > s));
            w.refresh = w.refresh.into_iter().chain(next).min();
        }
        self.work.retain(|q, w| {
            if !w.waiters.is_empty() && !allowed(q) {
                w.waiters.clear();
            }
            w.retained()
        });
    }
    pub fn next(&mut self, now: u64, transports: u64) -> Option<Question> {
        self.prune(now);
        self.credit =
            (self.credit + now.saturating_sub(self.last).saturating_mul(20).min(20000)).min(20000);
        self.last = now;
        if !(1..=2).contains(&transports) || self.credit < transports * 1000 {
            return None;
        }
        let (_, q, w) = self
            .work
            .iter_mut()
            .filter_map(|(q, w)| w.scheduled().filter(|t| *t <= now).map(|t| (t, q, w)))
            .min_by_key(|(t, _, _)| *t)?;
        self.credit -= transports * 1000;
        w.sent = Some(now);
        w.refresh = None;
        w.due = now + (1000u64 << w.tries.min(5)).min(29000);
        w.tries = w.tries.saturating_add(1);
        Some(q.clone())
    }
}
pub fn refresh_times(f: &Fact, jitter: u64) -> [u64; 4] {
    let duration = u128::from(f.until.saturating_sub(f.received));
    [80, 85, 90, 95]
        .map(|p| f.received + (duration * u128::from(p * 10 + jitter % 20) / 1000) as u64)
}
#[cfg(test)]
mod tests {
    use super::*;
    use discovery_core::Name;
    #[test]
    fn charged_across_families() {
        let mut s = Scheduler::default();
        for i in 0..16 {
            s.demand(
                Question::new(Name::parse(&format!("h{i}.local")).unwrap(), 1),
                i,
                0,
            )
            .unwrap();
        }
        let q = Question::new(Name::parse("h0.local").unwrap(), 1);
        s.demand(q.clone(), 17, 0).unwrap();
        s.cancel(0);
        assert!(
            s.demand(
                Question::new(Name::parse("excess.local").unwrap(), 1),
                18,
                0
            )
            .is_err()
        );
        for _ in 0..10 {
            assert!(s.next(0, 2).is_some());
        }
        assert!(s.next(0, 1).is_none());
        assert!(s.next(50, 1).is_some());
        assert!(s.next(6000, 1).is_none());
    }

    #[test]
    fn renewals_are_anchored_to_receipt_and_cancelled_on_revocation() {
        let mut s = Scheduler::default();
        let f = Fact {
            received: 0,
            until: 120_000,
            record: discovery_core::Record {
                name: Name::parse("h.local").unwrap(),
                data: discovery_core::Data::Ip("192.0.2.1".parse().unwrap()),
            },
        };
        let mut sent = vec![];
        for now in (0..120_000).step_by(100) {
            s.sync(BTreeSet::new(), std::iter::once(&f), |_| true);
            if s.next(now, 2).is_some() {
                sent.push(now);
            }
            assert!(s.next(now, 2).is_none());
        }
        assert_eq!(sent.len(), 4);
        for (attempt, percent) in sent.into_iter().zip([80, 85, 90, 95]) {
            assert!((1200 * percent..=1200 * (percent + 2)).contains(&attempt));
        }
        let q = Question::new(f.record.name.clone(), 28);
        s.demand(q.clone(), 1, 120_000).unwrap();
        s.sync(BTreeSet::from([q]), std::iter::empty(), |_| true);
        assert!(s.next(120_000, 1).is_some());
        s.sync(BTreeSet::new(), std::iter::empty(), |_| false);
        assert!(s.next(121_000, 1).is_none());
    }
}
