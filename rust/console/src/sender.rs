//! The background runner: a few lazily started threads that run queued jobs and timers (the reporter's goroutines and
//! time.AfterFunc). Nothing here runs on the request thread; a job that panics is caught (the job reports it itself).

use crate::wire::lock;
use std::collections::{BinaryHeap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub(crate) type Job = Box<dyn FnOnce() + Send + 'static>;

struct Timed {
    at: Instant,
    seq: u64,
    job: Job,
}

impl PartialEq for Timed {
    fn eq(&self, o: &Self) -> bool {
        self.at == o.at && self.seq == o.seq
    }
}
impl Eq for Timed {}
impl PartialOrd for Timed {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Timed {
    // a min-heap on (at, seq): the earliest timer first, FIFO among equal times
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        o.at.cmp(&self.at).then(o.seq.cmp(&self.seq))
    }
}

#[derive(Default)]
struct State {
    heap: BinaryHeap<Timed>,
    ready: VecDeque<Job>,
    seq: u64,
    workers: usize,
    idle: usize,
    busy: usize,
}

struct Shared {
    st: Mutex<State>,
    cv: Condvar,
    max: usize,
}

/// Runs jobs now or after a delay on at most `max` threads.
pub(crate) struct Sender {
    sh: Arc<Shared>,
}

const IDLE_EXIT: Duration = Duration::from_secs(30);

impl Sender {
    pub(crate) fn new(max: usize) -> Sender {
        Sender { sh: Arc::new(Shared { st: Mutex::new(State::default()), cv: Condvar::new(), max: max.max(1) }) }
    }

    /// Queues job to run after delay_ms (0 or less: as soon as a thread is free). Never blocks on the job.
    pub(crate) fn submit(&self, delay_ms: f64, job: Job) {
        let mut st = lock(&self.sh.st);
        if delay_ms > 0.0 && delay_ms.is_finite() {
            st.seq += 1;
            let seq = st.seq;
            let at = Instant::now() + Duration::from_secs_f64(delay_ms.min(86_400_000.0) / 1000.0);
            st.heap.push(Timed { at, seq, job });
        } else {
            st.ready.push_back(job);
        }
        // start a thread while ready jobs outnumber idle ones: a just-started or just-woken worker is counted idle
        // until it takes a job, so two back-to-back submits (an event POST then the pull) must not share one thread
        if st.ready.len() > st.idle && st.workers < self.sh.max {
            st.workers += 1;
            st.idle += 1; // counted idle until it picks its first job, so a burst of submits starts only what it needs
            let sh = self.sh.clone();
            drop(st);
            if std::thread::Builder::new().name("xdefend-console".into()).spawn(move || worker(sh)).is_err() {
                let mut st = lock(&self.sh.st);
                st.workers -= 1;
                st.idle -= 1;
            }
            return;
        }
        drop(st);
        self.sh.cv.notify_one();
    }

    /// Jobs queued, waiting on a timer or running.
    pub(crate) fn pending(&self) -> usize {
        let st = lock(&self.sh.st);
        st.ready.len() + st.heap.len() + st.busy
    }
}

fn worker(sh: Arc<Shared>) {
    let mut st = lock(&sh.st);
    loop {
        let now = Instant::now();
        let job = if let Some(j) = st.ready.pop_front() {
            Some(j)
        } else if st.heap.peek().is_some_and(|t| t.at <= now) {
            st.heap.pop().map(|t| t.job)
        } else {
            None
        };
        if let Some(job) = job {
            st.idle -= 1;
            st.busy += 1;
            drop(st);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
            st = lock(&sh.st);
            st.busy -= 1;
            st.idle += 1;
            continue;
        }
        let wait = st.heap.peek().map(|t| t.at.saturating_duration_since(now));
        match wait {
            Some(d) => {
                st = sh.cv.wait_timeout(st, d).unwrap_or_else(|e| e.into_inner()).0;
            }
            None => {
                let (g, r) = sh.cv.wait_timeout(st, IDLE_EXIT).unwrap_or_else(|e| e.into_inner());
                st = g;
                if r.timed_out() && st.ready.is_empty() && st.heap.is_empty() {
                    st.workers -= 1;
                    st.idle -= 1;
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn runs_jobs_and_timers_in_order() {
        let s = Sender::new(2);
        let got = Arc::new(Mutex::new(Vec::new()));
        for (d, n) in [(60.0, 3), (0.0, 1), (30.0, 2)] {
            let g = got.clone();
            s.submit(d, Box::new(move || g.lock().unwrap().push(n)));
        }
        let end = Instant::now() + Duration::from_secs(5);
        while s.pending() > 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(*got.lock().unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn a_panicking_job_does_not_stop_the_runner() {
        let s = Sender::new(1);
        let n = Arc::new(AtomicUsize::new(0));
        s.submit(0.0, Box::new(|| panic!("job down")));
        let m = n.clone();
        s.submit(
            0.0,
            Box::new(move || {
                m.fetch_add(1, Ordering::SeqCst);
            }),
        );
        let end = Instant::now() + Duration::from_secs(5);
        while n.load(Ordering::SeqCst) == 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(n.load(Ordering::SeqCst), 1);
    }
}
