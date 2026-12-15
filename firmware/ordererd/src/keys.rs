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

use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::time::Duration;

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

type Envelope = (Job, SyncSender<Result<Done, String>>);

/// Handle used by the request thread. Cheap to clone; all clones feed the same
/// single broker thread.
#[derive(Clone)]
pub struct KeysLink {
    tx: std::sync::Arc<std::sync::Mutex<SyncSender<Envelope>>>,
}

impl KeysLink {
    /// Wrap an existing job channel. The broker side is whatever receives it.
    pub fn new(tx: SyncSender<Envelope>) -> Self {
        Self {
            tx: std::sync::Arc::new(std::sync::Mutex::new(tx)),
        }
    }

    /// Hand a job to the broker and wait at most `deadline`.
    ///
    /// A full queue means the broker is still inside a previous call, which is
    /// reported immediately instead of queueing behind a stall.
    ///
    /// The wait polls with `try_recv` instead of using `recv_timeout`: on Xous
    /// the timed wait does not reliably return at the deadline (observed
    /// blocking indefinitely), which would defeat the entire point of this
    /// broker. Polling is bounded by construction.
    pub fn call(&self, job: Job, deadline: Duration) -> Result<Done, String> {
        let (reply_tx, reply_rx) = sync_channel(1);
        {
            let guard = match self.tx.lock() {
                Ok(g) => g,
                Err(_) => return Err("keystore broker poisoned".into()),
            };
            match guard.try_send((job, reply_tx)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    return Err("keystore busy: previous call has not returned".into())
                }
                Err(TrySendError::Disconnected(_)) => {
                    return Err("keystore broker stopped".into())
                }
            }
        }
        let started = std::time::Instant::now();
        loop {
            match reply_rx.try_recv() {
                Ok(Ok(done)) => return Ok(done),
                Ok(Err(e)) => return Err(e),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return Err("keystore broker stopped".into())
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    if started.elapsed() >= deadline {
                        return Err(format!(
                            "keystore did not answer within {} ms (call timed out; device stays up)",
                            deadline.as_millis()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
    }

    pub fn read_owc(&self, slot: usize) -> Result<u32, String> {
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
        let (tx, rx) = sync_channel::<Envelope>(1);
        std::thread::spawn(move || loop {
            let Ok((job, reply)) = rx.recv() else { break };
            let result = execute(conn, job);
            // The caller may already have timed out; that is not an error here.
            let _ = reply.try_send(result);
        });
        KeysLink::new(tx)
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
    use std::thread;
    use std::time::Instant;

    #[test]
    fn broker_reply_is_returned() {
        let (tx, rx) = sync_channel::<Envelope>(1);
        thread::spawn(move || {
            while let Ok((job, reply)) = rx.recv() {
                let done = match job {
                    Job::ReadOwc(s) => Ok(Done::Counter(s as u32 + 7)),
                    Job::WriteSlot(..) => Ok(Done::Unit),
                    _ => Err("unexpected".to_string()),
                };
                let _ = reply.send(done);
            }
        });
        let link = KeysLink::new(tx);
        assert_eq!(link.read_owc(5).unwrap(), 12);
        assert!(link.write_slot(3, [0u8; 32]).is_ok());
    }

    #[test]
    fn stalled_broker_returns_a_typed_error_within_the_deadline() {
        let (tx, _rx) = sync_channel::<Envelope>(1);
        // Nothing ever drains the queue: the first call queues and times out,
        // the second is refused immediately because the broker is still behind.
        let link = KeysLink::new(tx);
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
        let (tx, rx) = sync_channel::<Envelope>(1);
        thread::spawn(move || {
            while let Ok((_job, reply)) = rx.recv() {
                let _ = reply.send(Err("keystore read denied".to_string()));
            }
        });
        let link = KeysLink::new(tx);
        assert_eq!(link.read_slot(0).unwrap_err(), "keystore read denied");
    }
}
