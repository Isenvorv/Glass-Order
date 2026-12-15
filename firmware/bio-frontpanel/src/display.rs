//! OLED page arbitration: keeps the most important page on screen and stops
//! routine traffic (`Ping`, `Status`, `Descriptor`) from erasing a receipt or an
//! alarm.
//!
//! Two state models, per the operator-tool upgrade plan:
//! - the *device snapshot* is owned by the caller (ordererd) and is refreshed by
//!   every response;
//! - the *display state* is owned here and only changes when a page request wins
//!   arbitration.
//!
//! Time is supplied by the caller (`now_ms`), so this module is pure `no_std`
//! logic and is unit-tested on the host.

/// What the screen is showing conceptually. `ordererd` maps each value to a
/// `ScreenPage` using its latest device snapshot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PageKind {
    /// Provisioned, no open epoch.
    Ready,
    /// Identity / fingerprint page.
    FirstContact,
    /// Epoch is open.
    EpochOpen,
    /// Signed close complete.
    Sealed,
    /// A receipt exists for a specific intent (locator + metadata).
    ReceiptLocator,
    /// One request was classified as refused.
    Refused,
    /// Verified isolation alert from the sacrificial probe.
    TrapAlert,
}

impl PageKind {
    /// Higher wins. Safety pages are >= 90 and cannot be displaced by routine
    /// traffic or by an operator transition.
    pub const fn priority(self) -> u8 {
        match self {
            PageKind::Ready => 10,
            PageKind::FirstContact => 15,
            PageKind::EpochOpen => 30,
            PageKind::Sealed => 40,
            PageKind::ReceiptLocator => 60,
            PageKind::Refused => 70,
            PageKind::TrapAlert => 100,
        }
    }
}

/// A candidate page and how long it must stay.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PageRequest {
    pub page: PageKind,
    pub priority: u8,
    pub min_visible_ms: u32,
}

impl PageRequest {
    pub const fn new(page: PageKind, min_visible_ms: u32) -> Self {
        Self {
            page,
            priority: page.priority(),
            min_visible_ms,
        }
    }

    /// Routine refresh that must never displace a receipt or an alarm.
    pub const fn background(page: PageKind) -> Self {
        Self::new(page, 0)
    }
}

const RECEIPT_LEASE_MS: u32 = 10_000;
const REFUSED_LEASE_MS: u32 = 3_000;
const TRAP_LEASE_MS: u32 = 3_000;

/// A receipt stays readable long enough to be scanned, then the epoch page
/// returns by itself. This is a product rule, not a rendered animation.
pub const fn receipt_request() -> PageRequest {
    PageRequest::new(PageKind::ReceiptLocator, RECEIPT_LEASE_MS)
}

pub const fn refused_request() -> PageRequest {
    PageRequest::new(PageKind::Refused, REFUSED_LEASE_MS)
}

pub const fn trap_request() -> PageRequest {
    PageRequest::new(PageKind::TrapAlert, TRAP_LEASE_MS)
}

#[derive(Clone, Copy)]
struct Active {
    page: PageKind,
    priority: u8,
    min_until_ms: u64,
}

/// Decides whether a page request is drawn. Draw only when `request`/`force`
/// returns `Some`.
#[derive(Clone, Copy)]
pub struct PageManager {
    active: Option<Active>,
    /// Page to fall back to when a leased overlay expires.
    restore: Option<PageKind>,
}

impl Default for PageManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PageManager {
    pub const fn new() -> Self {
        Self {
            active: None,
            restore: None,
        }
    }

    pub fn current(&self) -> Option<PageKind> {
        self.active.map(|a| a.page)
    }

    /// Ordinary request. Returns the page to draw, or `None` to keep the screen.
    pub fn request(&mut self, req: PageRequest, now_ms: u64) -> Option<PageKind> {
        let Some(active) = self.active else {
            return Some(self.accept(req, now_ms, None));
        };

        // A newer receipt always replaces the receipt on screen, even inside the
        // previous lease, while every receipt stays retrievable from the journal.
        if req.page == PageKind::ReceiptLocator && active.page == PageKind::ReceiptLocator {
            return Some(self.accept(req, now_ms, self.restore));
        }

        // A genuinely higher-priority page is not blocked by a lease; leases
        // exist to stop *routine* traffic (status/ping/descriptor) from erasing
        // an operator-visible page. This is also how an alarm takes the screen.
        if req.priority > active.priority {
            return Some(self.accept(req, now_ms, Some(active.page)));
        }

        let lease_active = now_ms < active.min_until_ms;
        // Same page refresh (e.g. accepted count changed while the epoch page is
        // up) is allowed only after the lease, so counts never flicker.
        if req.page == active.page && !lease_active {
            return Some(self.accept(req, now_ms, self.restore));
        }

        if !lease_active && req.priority == active.priority {
            return Some(self.accept(req, now_ms, self.restore));
        }

        None
    }

    /// Operator-initiated transition (open/close). Bypasses a receipt lease.
    pub fn force(&mut self, req: PageRequest, now_ms: u64) -> Option<PageKind> {
        match self.active {
            Some(active) => {
                let restore = if active.page == PageKind::ReceiptLocator {
                    Some(PageKind::EpochOpen)
                } else {
                    self.restore
                };
                Some(self.accept(req, now_ms, restore))
            }
            None => Some(self.accept(req, now_ms, None)),
        }
    }

    /// Called on every event. Returns the page to redraw when a leased page has
    /// expired, otherwise `None`.
    pub fn tick(&mut self, now_ms: u64) -> Option<PageKind> {
        let active = self.active?;
        if now_ms < active.min_until_ms {
            return None;
        }
        let restore = self.restore.take()?;
        self.active = Some(Active {
            page: restore,
            priority: restore.priority(),
            min_until_ms: now_ms,
        });
        Some(restore)
    }

    fn accept(&mut self, req: PageRequest, now_ms: u64, restore: Option<PageKind>) -> PageKind {
        self.active = Some(Active {
            page: req.page,
            priority: req.priority,
            min_until_ms: now_ms.saturating_add(req.min_visible_ms as u64),
        });
        self.restore = restore.filter(|r| *r != req.page);
        req.page
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_refresh_does_not_erase_a_receipt() {
        let mut m = PageManager::new();
        assert_eq!(
            m.request(receipt_request(), 0),
            Some(PageKind::ReceiptLocator)
        );
        // Browser polls status right after submitting the intent.
        assert_eq!(
            m.request(PageRequest::background(PageKind::EpochOpen), 100),
            None
        );
        assert_eq!(m.current(), Some(PageKind::ReceiptLocator));
    }

    #[test]
    fn ping_and_descriptor_do_not_erase_the_epoch_page() {
        let mut m = PageManager::new();
        assert_eq!(
            m.request(PageRequest::background(PageKind::EpochOpen), 0),
            Some(PageKind::EpochOpen)
        );
        assert_eq!(
            m.request(PageRequest::background(PageKind::FirstContact), 50),
            None
        );
        assert_eq!(m.current(), Some(PageKind::EpochOpen));
    }

    #[test]
    fn a_new_receipt_replaces_the_old_one_inside_the_lease() {
        let mut m = PageManager::new();
        m.request(receipt_request(), 0);
        assert_eq!(
            m.request(receipt_request(), 1_000),
            Some(PageKind::ReceiptLocator)
        );
    }

    #[test]
    fn receipt_lease_expires_back_to_the_epoch_page() {
        let mut m = PageManager::new();
        m.request(PageRequest::background(PageKind::EpochOpen), 0);
        m.request(receipt_request(), 10);
        assert_eq!(m.tick(5_000), None);
        assert_eq!(m.tick(10_010), Some(PageKind::EpochOpen));
        assert_eq!(m.current(), Some(PageKind::EpochOpen));
    }

    #[test]
    fn refusal_overlays_then_restores_the_receipt() {
        let mut m = PageManager::new();
        m.request(receipt_request(), 0);
        assert_eq!(m.request(refused_request(), 100), Some(PageKind::Refused));
        assert_eq!(
            m.request(PageRequest::background(PageKind::EpochOpen), 200),
            None
        );
        assert_eq!(m.tick(3_101), Some(PageKind::ReceiptLocator));
    }

    #[test]
    fn trap_alert_survives_routine_traffic_and_restores() {
        let mut m = PageManager::new();
        m.request(PageRequest::background(PageKind::EpochOpen), 0);
        assert_eq!(m.request(trap_request(), 10), Some(PageKind::TrapAlert));
        assert_eq!(
            m.request(PageRequest::background(PageKind::EpochOpen), 20),
            None
        );
        assert_eq!(m.tick(3_010), Some(PageKind::EpochOpen));
    }

    #[test]
    fn operator_close_can_preempt_a_receipt_lease() {
        let mut m = PageManager::new();
        m.request(receipt_request(), 0);
        assert_eq!(
            m.force(PageRequest::new(PageKind::Sealed, 0), 100),
            Some(PageKind::Sealed)
        );
        assert_eq!(m.current(), Some(PageKind::Sealed));
    }

    #[test]
    fn ready_cannot_replace_sealed() {
        let mut m = PageManager::new();
        m.request(PageRequest::new(PageKind::Sealed, 0), 0);
        assert_eq!(
            m.request(PageRequest::background(PageKind::Ready), 100),
            None
        );
        assert_eq!(m.current(), Some(PageKind::Sealed));
    }

    #[test]
    fn refusal_is_drawn_even_while_a_receipt_lease_is_active() {
        let mut m = PageManager::new();
        m.request(receipt_request(), 0);
        // Refusal (70) outranks a receipt (60); the lease must not hide an error.
        assert_eq!(m.request(refused_request(), 10), Some(PageKind::Refused));
    }

    #[test]
    fn reset_manager_starts_empty() {
        let m = PageManager::new();
        assert_eq!(m.current(), None);
    }
}
