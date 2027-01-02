//! A process started without a connection to EDAMAME's services
//! (`edamame_posture background-start-disconnected`).
//!
//! The process says so once, before it starts anything, and nothing turns it
//! back: a connected start is another process. From then on nothing in this
//! crate downloads a published file; the embedded copy answers.

use std::sync::atomic::{AtomicBool, Ordering};

static DISCONNECTED: AtomicBool = AtomicBool::new(false);

/// This process opens no connection to EDAMAME's services.
pub fn start_disconnected() {
    DISCONNECTED.store(true, Ordering::Relaxed);
}

/// Whether this process was started without a connection.
pub fn is_disconnected() -> bool {
    DISCONNECTED.load(Ordering::Relaxed)
}
