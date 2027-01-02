//! What the processes of a job may use of memory and time.
use super::{job::Job, process, usage};
use crate::{
    kernel::{host_thread, kernel},
    status::*,
    vm::PAGE,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::*},
    },
    time::{Duration, Instant},
};

/// The memory that processes of a job have committed, in bytes: what all may have, and each.
pub struct Purse {
    used: AtomicU64,
    most: AtomicU64,
    /// The most that one process ever had.
    most_of_one: AtomicU64,
    all: AtomicU64,
    each: AtomicU64,
}
impl Default for Purse {
    fn default() -> Self {
        let none = || AtomicU64::new(u64::MAX);
        Purse { used: 0.into(), most: 0.into(), most_of_one: 0.into(), all: none(), each: none() }
    }
}
impl Purse {
    pub fn limit(&self, all: Option<u64>, each: Option<u64>) {
        self.all.store(all.unwrap_or(u64::MAX), Release);
        self.each.store(each.unwrap_or(u64::MAX), Release);
    }
    pub fn used(&self) -> u64 {
        self.used.load(Acquire)
    }
    pub fn most(&self) -> u64 {
        self.most.load(Acquire)
    }
    pub fn most_of_one(&self) -> u64 {
        self.most_of_one.load(Acquire)
    }
    pub fn forget_most(&self) {
        self.most.store(self.used(), Release);
    }
    /// False if that is too much; then nothing is taken, unless it has to be.
    fn take(&self, n: u64, must: bool) -> bool {
        let all = self.all.load(Acquire);
        let r = self.used.try_update(AcqRel, Acquire, |u| (must || u + n <= all).then_some(u + n));
        r.inspect(|u| _ = self.most.fetch_max(u + n, AcqRel)).is_ok_and(|u| u + n <= all)
    }
    fn give(&self, n: u64) {
        self.used.fetch_sub(n, AcqRel);
    }
}

/// Who answers for the memory of a process: the jobs it is in.
#[derive(Default)]
pub struct Payer {
    pid: u32,
    jobs: Vec<Arc<Job>>,
    /// Somebody was told that it had too much, which happens once.
    told: bool,
}
impl Payer {
    /// One more, which takes over what the process has. False if that is too much for it.
    pub fn join(&mut self, pid: u32, job: &Arc<Job>, has: u64) -> bool {
        self.pid = pid;
        self.jobs.push(job.clone());
        job.purse.most_of_one.fetch_max(has, AcqRel);
        let good = job.purse.take(has, true);
        if !good {
            self.report(job.clone(), super::job::JOB_MEMORY);
        }
        good
    }
    pub fn leave(&mut self, has: u64) {
        self.give_back(has);
        *self = Payer::default();
    }
    /// For memory that is to be committed, by a process that has some. Without the tables' lock.
    pub fn charge(&mut self, has: u64, more: u64) -> Result<()> {
        if more == 0 || self.jobs.is_empty() {
            return Ok(());
        }
        let each = |j: &&Arc<Job>| j.purse.each.load(Acquire);
        let strict = self.jobs.iter().min_by_key(each).filter(|j| has + more > each(j)).cloned();
        if let Some(j) = strict {
            self.report(j, super::job::PROCESS_MEMORY);
            return Err(COMMITMENT_LIMIT);
        }
        if let Some(i) = self.jobs.iter().position(|j| !j.purse.take(more, false)) {
            self.jobs[..i].iter().for_each(|j| j.purse.give(more));
            self.report(self.jobs[i].clone(), super::job::JOB_MEMORY);
            return Err(COMMITMENT_LIMIT);
        }
        self.jobs.iter().for_each(|j| _ = j.purse.most_of_one.fetch_max(has + more, AcqRel));
        Ok(())
    }
    pub fn give_back(&self, less: u64) {
        self.jobs.iter().for_each(|j| j.purse.give(less));
    }
    /// The caller has locks that come after the one it takes to tell.
    fn report(&mut self, j: Arc<Job>, what: u64) {
        note!("process {} has no more memory: {what}", self.pid);
        if !std::mem::replace(&mut self.told, true) {
            let pid = self.pid;
            kernel().later(move || j.tell(what, pid));
        }
    }
}

/// Ends processes of a job when they have used up their time, until the job is gone.
pub fn keep_time(j: Arc<Job>) {
    let watch = move || {
        loop {
            let n = j.bell.count();
            if j.is_gone() {
                return;
            }
            j.bell.sleep(n, check(&j).map(|d| Instant::now() + d));
        }
    };
    // The first process is there until the end.
    kernel().later(move || _ = host_thread(1 << 20, watch));
}

/// Ends who has no time left. Says how long to wait for the next look: none of them can use up what
/// he has sooner.
fn check(j: &Arc<Job>) -> Option<Duration> {
    let (live, gone, each, all) = j.times();
    let used: Vec<_> = live.iter().map(|p| usage::of_process(p).user).collect();
    let sum = gone + used.iter().sum::<u64>();
    if live.is_empty() {
        return None;
    }
    if all.is_some_and(|a| sum > a) {
        j.out_of_time();
        return None;
    }
    let mut left = all.map(|a| a - sum);
    for (p, used) in live.iter().zip(used) {
        match each {
            Some(e) if used > e => {
                j.tell(super::job::PROCESS_TIME, p.pid);
                j.ended_one();
                process::end(p, QUOTA_EXCEEDED, true);
            }
            Some(e) => left = Some(left.map_or(e - used, |l| l.min(e - used))),
            None => {}
        }
    }
    wait(left?, super::sysinfo::processors())
}
/// For so much time, in units of 100 ns. Windows looks every few seconds.
fn wait(left: u64, processors: u32) -> Option<Duration> {
    const LEAST: Duration = Duration::from_millis(500);
    Some(Duration::from_nanos((left / u64::from(processors.max(1))).saturating_mul(100)).max(LEAST))
}

/// Limits of memory are in whole pages, and one at least.
pub fn pages(v: u64) -> Result<u64> {
    if v < PAGE { Err(INVALID_PARAMETER) } else { Ok(v & !(PAGE - 1)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_of_a_job() {
        let p = Purse::default();
        assert!(p.take(10 * PAGE, false));
        p.limit(Some(12 * PAGE), None);
        assert!(p.take(2 * PAGE, false) && !p.take(PAGE, false));
        assert_eq!((p.used(), p.most()), (12 * PAGE, 12 * PAGE));
        // Who joins has it already.
        assert!(!p.take(PAGE, true));
        p.give(5 * PAGE);
        assert_eq!((p.used(), p.most()), (8 * PAGE, 13 * PAGE));
        p.forget_most();
        assert_eq!(p.most(), 8 * PAGE);
        assert_eq!((pages(PAGE - 1), pages(2 * PAGE + 5)), (Err(INVALID_PARAMETER), Ok(2 * PAGE)));
    }

    #[test]
    fn a_process_in_two_jobs() {
        let [inner, outer]: [Arc<Job>; 2] = Default::default();
        let mut p = Payer::default();
        assert!(p.join(7, &inner, 3 * PAGE) && p.join(7, &outer, 3 * PAGE));
        // Reported already: there is no kernel here.
        p.told = true;
        outer.purse.limit(Some(8 * PAGE), None);
        inner.purse.limit(None, Some(6 * PAGE));
        assert_eq!(p.charge(3 * PAGE, 3 * PAGE), Ok(()));
        assert_eq!(p.charge(6 * PAGE, PAGE), Err(COMMITMENT_LIMIT));
        inner.purse.limit(None, None);
        // What the one has taken it gives back if the other refuses.
        assert_eq!(p.charge(6 * PAGE, 3 * PAGE), Err(COMMITMENT_LIMIT));
        assert_eq!([&inner, &outer].map(|j| j.purse.used()), [6 * PAGE; 2]);
        assert_eq!(inner.purse.most_of_one(), 6 * PAGE);
        p.leave(6 * PAGE);
        assert_eq!([&inner, &outer].map(|j| j.purse.used()), [0; 2]);
    }

    #[test]
    fn looks_no_sooner_than_needed() {
        assert_eq!(wait(80_000_000, 4), Some(Duration::from_secs(2)));
        assert_eq!(wait(0, 4), Some(Duration::from_millis(500)));
    }
}
