//! Bulkhead state machine: keeps `hostlink` answering even when `ordererd`
//! stops responding.
//!
//! The device is only as available as its weakest blocking call, so the HID
//! thread never talks to `ordererd` directly: it hands the request to a worker
//! thread and waits at most `DEADLINE_MS`. When the deadline passes the HID
//! thread keeps running (local ping and diagnostics still answer) while the
//! worker finishes or stays stuck.
//!
//! Pure logic, unit-tested on the host.

/// How long the HID thread waits for the worker before declaring it stuck.
pub const DEADLINE_MS: u64 = 3_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// No request in flight.
    Idle,
    /// A request is with the worker, inside the deadline.
    Busy,
    /// The deadline passed; the worker is still inside `ordererd`.
    Stuck,
    /// The worker thread is gone (panicked or channel closed).
    Dead,
}

impl State {
    pub const fn as_str(self) -> &'static str {
        match self {
            State::Idle => "IDLE",
            State::Busy => "BUSY",
            State::Stuck => "STUCK",
            State::Dead => "DEAD",
        }
    }

    pub const fn from_u8(v: u8) -> State {
        match v {
            0 => State::Idle,
            1 => State::Busy,
            2 => State::Stuck,
            3 => State::Dead,
            _ => State::Dead,
        }
    }

    pub const fn as_u8(self) -> u8 {
        match self {
            State::Idle => 0,
            State::Busy => 1,
            State::Stuck => 2,
            State::Dead => 3,
        }
    }

    /// Can a new request be handed to the worker?
    pub const fn can_dispatch(self) -> bool {
        matches!(self, State::Idle)
    }
}

/// Outcome of one request, as the HID thread sees it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// The worker answered in time; forward its reply.
    Replied,
    /// The deadline passed: answer the host locally and keep serving.
    TimedOut,
    /// Nothing could be dispatched (worker busy or gone).
    Refused,
}

/// Decide what happened after waiting `waited_ms` for a dispatched request.
/// `worker_done` is whether a reply was actually received.
pub fn classify(waited_ms: u64, worker_done: bool) -> Outcome {
    if worker_done {
        Outcome::Replied
    } else if waited_ms >= DEADLINE_MS {
        Outcome::TimedOut
    } else {
        Outcome::Refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_within_deadline_is_forwarded() {
        assert_eq!(classify(10, true), Outcome::Replied);
        assert_eq!(classify(2_999, true), Outcome::Replied);
    }

    #[test]
    fn no_reply_at_deadline_marks_stuck_not_dead() {
        assert_eq!(classify(3_000, false), Outcome::TimedOut);
        assert_eq!(classify(3_001, false), Outcome::TimedOut);
    }

    #[test]
    fn no_reply_before_deadline_is_a_refusal() {
        assert_eq!(classify(5, false), Outcome::Refused);
    }

    #[test]
    fn only_idle_can_dispatch() {
        assert!(State::Idle.can_dispatch());
        for s in [State::Busy, State::Stuck, State::Dead] {
            assert!(!s.can_dispatch(), "{s:?} must not dispatch");
        }
    }

    #[test]
    fn state_round_trips_through_u8() {
        for s in [State::Idle, State::Busy, State::Stuck, State::Dead] {
            assert_eq!(State::from_u8(s.as_u8()), s);
        }
    }
}
