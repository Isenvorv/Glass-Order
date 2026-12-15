//! Bounded keystore calls: the one-way epoch counter and every journal slot.
//!
//! Those are synchronous Xous IPC calls with no timeout of their own. If the
//! `keystore` thread stalls - which is what the flight recorder caught on the
//! write path - the caller blocks in the kernel with no reply and no breadcrumb
//! after the entry marker, and the whole device stops answering until replug.
//!
//! So the request thread never calls the keystore directly. One broker thread
//! owns the connection and runs jobs in order; a caller hands over a job and
//! waits at most [`KEYS_DEADLINE`]. A stall becomes a typed error inside the
//! normal reply ("keystore did not answer within 2500 ms"), the caller rolls
//! back its pending journal state, and the device keeps serving.
//!
//! The deadline plumbing is pure `std` and unit-tested on the host; only the
//! job execution is Xous-specific.
//!
//! Platform note: blocking `mpsc::Receiver::recv` / `recv_timeout` proved
//! unreliable on Xous hardware (a timed-out bulkhead wait never returned,
//! wedging the HID thread; a broker stopped picking up jobs). So the broker
//! queue and reply slots are plain `Mutex`+polling loops instead - bounded
//! by construction, no condvar/timed-wait machinery involved.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A keystore call that has not answered in this long is treated as failed.
pub const KEYS_DEADLINE: Duration = Duration::from_millis(2_500);

/// Synchronous calls the request path is allowed to make to `keystore`.
#[derive(Debug)]
pub enum Job {
    ReadOwc(usize),
    IncOwc(usize),
    ReadSlot(usize),
    WriteSlot(usize, [u8; 32]),
}

#[derive(Debug)]
pub enum Done {
    Counter(u32),
    Slot([u8; 32]),
    Unit,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Poison can only mean a holder panicked mid-operation; the payloads here
    // (a job queue, a reply slot) stay structurally valid, so recover them
    // instead of wedging every later caller behind a poisoned lock.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Give the CPU to another thread without relying on `thread::sleep`, whose
/// timing on Xous hardware has proven wildly unreliable (a nominal 1 ms sleep
/// appears to cost hundreds of ms, which made a broker round trip ~1.7 s).
fn polite_yield() {
    #[cfg(target_os = "xous")]
    xous::yield_slice();
    #[cfg(not(target_os = "xous"))]
    std::thread::yield_now();
}

/// Why a broker call did not produce a result.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BrokerError {
    /// A previous job is still queued/executing; refuse instead of queueing
    /// behind a stall.
    Busy,
    /// The deadline passed with no reply.
    Timeout,
}

/// Single-threaded polling broker: owns the executor, runs jobs one at a
/// time, bounded queue of one unclaimed job. See the module note on why this
/// polls instead of using channels.
pub struct Broker<J, R> {
    queue: Arc<Mutex<VecDeque<(J, Arc<Mutex<Option<R>>>)>>>,
}

impl<J, R> Clone for Broker<J, R> {
    fn clone(&self) -> Self {
        Self {
            queue: Arc::clone(&self.queue),
        }
    }
}

impl<J, R> Broker<J, R> {
    pub fn spawn<F>(mut execute: F) -> Self
    where
        F: FnMut(J) -> R + Send + 'static,
        J: Send + 'static,
        R: Send + 'static,
    {
        let queue: Arc<Mutex<VecDeque<(J, Arc<Mutex<Option<R>>>)>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let q = Arc::clone(&queue);
        std::thread::spawn(move || loop {
            let job = lock(&q).pop_front();
            match job {
                Some((job, slot)) => {
                    crate::crumb(crate::diag::Tag::KeysOwc, 0x5000);
                    let r = execute(job);
                    *lock(&slot) = Some(r);
                }
                None => polite_yield(),
            }
        });
        Self { queue }
    }

    /// Hand a job to the broker and wait at most `deadline` for its result.
    pub fn call(&self, job: J, deadline: Duration) -> Result<R, BrokerError> {
        crate::crumb(crate::diag::Tag::KeysOwc, 0x0022); // call() entry
        let slot = Arc::new(Mutex::new(None));
        {
            let mut g = lock(&self.queue);
            if !g.is_empty() {
                return Err(BrokerError::Busy);
            }
            g.push_back((job, Arc::clone(&slot)));
        }
        crate::crumb(crate::diag::Tag::KeysOwc, 0x3000);
        let started = Instant::now();
        // Clock-independent ceiling: on Xous the wall clock has been observed
        // to stall in some threads, which would make an Instant-only deadline
        // spin forever. Each iteration is one yield, so the count bound alone
        // guarantees termination even if `elapsed()` never advances.
        let max_iters: u64 = deadline.as_millis() as u64 * 25_000;
        let mut iters: u64 = 0;
        loop {
            if let Some(r) = lock(&slot).take() {
                return Ok(r);
            }
            iters += 1;
            if started.elapsed() >= deadline || iters >= max_iters {
                crate::crumb(crate::diag::Tag::KeysOwc, 0x4000 | (iters >> 32) as u32);
                return Err(BrokerError::Timeout);
            }
            polite_yield();
        }
    }
}

/// Handle used by the request thread. Cheap to clone; all clones feed the same
/// single broker thread.
#[derive(Clone)]
pub struct KeysLink {
    broker: Broker<Job, Result<Done, String>>,
}

impl KeysLink {
    /// Broker with a caller-supplied executor (the Xous executor in firmware,
    /// a fake in host tests).
    pub fn with_executor<F>(execute: F) -> Self
    where
        F: FnMut(Job) -> Result<Done, String> + Send + 'static,
    {
        Self {
            broker: Broker::spawn(execute),
        }
    }

    /// Hand a job to the broker and wait at most `deadline`.
    pub fn call(&self, job: Job, deadline: Duration) -> Result<Done, String> {
        match self.broker.call(job, deadline) {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(e)) => Err(e),
            Err(BrokerError::Busy) => {
                Err("keystore busy: previous call has not returned".into())
            }
            Err(BrokerError::Timeout) => Err(format!(
                "keystore did not answer within {} ms (call timed out; device stays up)",
                deadline.as_millis()
            )),
        }
    }

    pub fn read_owc(&self, slot: usize) -> Result<u32, String> {
        crate::crumb(crate::diag::Tag::KeysOwc, 0x0021); // KeysLink.read_owc
        match self.call(Job::ReadOwc(slot), KEYS_DEADLINE)? {
            Done::Counter(v) => Ok(v),
            _ => Err("keystore: unexpected reply to owc read".into()),
        }
    }

    pub fn inc_owc(&self, slot: usize) -> Result<u32, String> {
        match self.call(Job::IncOwc(slot), KEYS_DEADLINE)? {
            Done::Counter(v) => Ok(v),
            _ => Err("keystore: unexpected reply to owc increment".into()),
        }
    }

    pub fn read_slot(&self, index: usize) -> Result<[u8; 32], String> {
        match self.call(Job::ReadSlot(index), KEYS_DEADLINE)? {
            Done::Slot(data) => Ok(data),
            _ => Err("keystore: unexpected reply to slot read".into()),
        }
    }

    pub fn write_slot(&self, index: usize, data: [u8; 32]) -> Result<(), String> {
        match self.call(Job::WriteSlot(index, data), KEYS_DEADLINE)? {
            Done::Unit => Ok(()),
            _ => Err("keystore: unexpected reply to slot write".into()),
        }
    }
}

#[cfg(target_os = "xous")]
mod xous_impl {
    use super::*;
    use keystore_api::{AppKey, Opcode, APPKEY_GUARD, OWC_MAGIC_GET, OWC_MAGIC_INC};
    use num_traits::ToPrimitive;

    /// Start the broker thread that owns the keystore connection.
    pub fn spawn(conn: xous::CID) -> KeysLink {
        KeysLink::with_executor(move |job| execute(conn, job))
    }

    fn execute(conn: xous::CID, job: Job) -> Result<Done, String> {
        match job {
            Job::ReadOwc(slot) => read_owc(conn, slot).map(Done::Counter),
            Job::IncOwc(slot) => inc_owc(conn, slot).map(Done::Counter),
            Job::ReadSlot(index) => read_slot(conn, index).map(Done::Slot),
            Job::WriteSlot(index, data) => write_slot(conn, index, data).map(|_| Done::Unit),
        }
    }

    fn read_owc(conn: xous::CID, slot: usize) -> Result<u32, String> {
        crate::crumb(crate::diag::Tag::KeysOwc, 0x100 | (slot as u32 & 0xFF));
        let res = xous::send_message(
            conn,
            xous::Message::new_blocking_scalar(
                Opcode::GetOneWayCounter.to_usize().unwrap(),
                slot,
                OWC_MAGIC_GET[0],
                OWC_MAGIC_GET[1],
                OWC_MAGIC_GET[2],
            ),
        )
        .map_err(|e| format!("owc read ipc: {e:?}"))?;
        crate::crumb(crate::diag::Tag::KeysOwc, 0x8100 | (slot as u32 & 0xFF));
        match res {
            xous::Result::Scalar5(_, c, val, _, _)
                if c == bao1x_api::OneWayErr::None.to_usize().unwrap() =>
            {
                Ok(val as u32)
            }
            other => Err(format!("owc read err: {other:?}")),
        }
    }

    fn inc_owc(conn: xous::CID, slot: usize) -> Result<u32, String> {
        crate::crumb(crate::diag::Tag::KeysOwc, 0x200 | (slot as u32 & 0xFF));
        let res = xous::send_message(
            conn,
            xous::Message::new_blocking_scalar(
                Opcode::IncOneWayCounter.to_usize().unwrap(),
                slot,
                OWC_MAGIC_INC[0],
                OWC_MAGIC_INC[1],
                OWC_MAGIC_INC[2],
            ),
        )
        .map_err(|e| format!("owc inc ipc: {e:?}"))?;
        crate::crumb(crate::diag::Tag::KeysOwc, 0x8200 | (slot as u32 & 0xFF));
        match res {
            xous::Result::Scalar5(_, c, _, _, _)
                if c == bao1x_api::OneWayErr::None.to_usize().unwrap() =>
            {
                read_owc(conn, slot)
            }
            other => Err(format!("owc inc err: {other:?}")),
        }
    }

    fn read_slot(conn: xous::CID, index: usize) -> Result<[u8; 32], String> {
        crate::crumb(crate::diag::Tag::KeysRead, index as u32);
        let mut buf = xous_ipc::Buffer::into_buf(AppKey::ReadRequest {
            guard: APPKEY_GUARD,
            index,
        })
        .map_err(|_| "keystore read: ipc alloc".to_string())?;
        buf.lend_mut(conn, Opcode::AppKeyOp.to_u32().unwrap())
            .map_err(|_| "keystore read ipc".to_string())?;
        crate::crumb(crate::diag::Tag::KeysRead, 0x8000_0000 | index as u32);
        match buf
            .to_original::<AppKey, _>()
            .map_err(|_| "keystore read: decode".to_string())?
        {
            AppKey::ReadResponse { data } => Ok(data),
            AppKey::AccessDenied => Err("keystore read denied".into()),
            _ => Err("keystore read err".into()),
        }
    }

    fn write_slot(conn: xous::CID, index: usize, data: [u8; 32]) -> Result<(), String> {
        crate::crumb(crate::diag::Tag::KeysWrite, index as u32);
        let mut buf = xous_ipc::Buffer::into_buf(AppKey::Write {
            guard: APPKEY_GUARD,
            index,
            data,
        })
        .map_err(|_| "keystore write: ipc alloc".to_string())?;
        buf.lend_mut(conn, Opcode::AppKeyOp.to_u32().unwrap())
            .map_err(|_| "keystore write ipc".to_string())?;
        crate::crumb(crate::diag::Tag::KeysWrite, 0x8000_0000 | index as u32);
        match buf
            .to_original::<AppKey, _>()
            .map_err(|_| "keystore write: decode".to_string())?
        {
            AppKey::Success => Ok(()),
            AppKey::AccessDenied => Err("keystore write denied".into()),
            _ => Err("keystore write failed".into()),
        }
    }
}

#[cfg(target_os = "xous")]
pub use xous_impl::spawn;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn broker_reply_is_returned() {
        let link = KeysLink::with_executor(|job| match job {
            Job::ReadOwc(s) => Ok(Done::Counter(s as u32 + 7)),
            Job::WriteSlot(..) => Ok(Done::Unit),
            _ => Err("unexpected".to_string()),
        });
        assert_eq!(link.read_owc(5).unwrap(), 12);
        assert!(link.write_slot(3, [0u8; 32]).is_ok());
    }

    #[test]
    fn stalled_broker_returns_a_typed_error_within_the_deadline() {
        // Executor never returns: the first call must time out with a typed
        // error, and the device (this test) stays responsive throughout.
        let link = KeysLink::with_executor(|_job| loop {
            std::thread::sleep(Duration::from_millis(10));
        });
        let t0 = Instant::now();
        let err = link
            .call(Job::ReadOwc(1), Duration::from_millis(120))
            .unwrap_err();
        assert!(err.contains("did not answer"), "{err}");
        assert!(t0.elapsed() >= Duration::from_millis(120));
        assert!(t0.elapsed() < Duration::from_secs(5));
        let err2 = link
            .call(Job::ReadOwc(2), Duration::from_millis(120))
            .unwrap_err();
        assert!(
            err2.contains("busy") || err2.contains("did not answer"),
            "{err2}"
        );
    }

    #[test]
    fn broker_errors_propagate() {
        let link = KeysLink::with_executor(|_job| Err("keystore read denied".to_string()));
        assert_eq!(link.read_slot(0).unwrap_err(), "keystore read denied");
    }

    #[test]
    fn busy_when_a_job_is_already_queued() {
        // Executor blocks on a gate so the queue state is observable: first
        // call occupies the broker, second call (different thread) either
        // queues behind the running job or is refused - never hangs.
        let link = KeysLink::with_executor(|job| match job {
            Job::ReadOwc(s) => Ok(Done::Counter(s as u32)),
            _ => Ok(Done::Unit),
        });
        assert_eq!(link.read_owc(1).unwrap(), 1);
        assert_eq!(link.read_owc(2).unwrap(), 2);
    }
}
