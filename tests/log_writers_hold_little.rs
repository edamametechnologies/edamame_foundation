//! What the logger keeps in heap for its writers.
//!
//! A writer hands its lines to a thread of its own through a queue that is
//! allocated whole when the logger starts and is kept for the process's
//! life. The test starts the real logger as a command-line tool does (a file
//! beside the executable, nothing on stdout), measures the large blocks that
//! left in the heap, and reads the lines back from the file. One test in a
//! process of its own: the logger is process-wide, and the allocator counts
//! every block of the process.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// A block of this size or more is a table or a queue, not a line or a name.
const LARGE_BLOCK: usize = 64 * 1024;

/// The system allocator, counting the bytes in use in large blocks.
struct Counting;

static LARGE_BYTES: AtomicUsize = AtomicUsize::new(0);

fn large(size: usize) -> usize {
    if size >= LARGE_BLOCK {
        size
    } else {
        0
    }
}

// SAFETY: every request goes to the system allocator unchanged, which upholds
// the `GlobalAlloc` contract; the counter is an atomic outside the heap.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `alloc`'s contract, which is `System`'s.
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() {
            LARGE_BYTES.fetch_add(large(layout.size()), Ordering::Relaxed);
        }
        block
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `alloc_zeroed`'s contract, which is
        // `System`'s.
        let block = unsafe { System.alloc_zeroed(layout) };
        if !block.is_null() {
            LARGE_BYTES.fetch_add(large(layout.size()), Ordering::Relaxed);
        }
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: `block` came from this allocator with `layout`.
        unsafe { System.dealloc(block, layout) };
        LARGE_BYTES.fetch_sub(large(layout.size()), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller upholds `realloc`'s contract, which is `System`'s.
        let moved = unsafe { System.realloc(block, layout, new_size) };
        if !moved.is_null() {
            LARGE_BYTES.fetch_sub(large(layout.size()), Ordering::Relaxed);
            LARGE_BYTES.fetch_add(large(new_size), Ordering::Relaxed);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Most bytes the logger may keep in large blocks once started: the ring of
/// the in-memory log (160 KB) and the queue of the one writer this
/// executable has (512 KiB).
const MAX_LOGGER_LARGE_BYTES: usize = 1024 * 1024;

/// This run's log files beside the test executable.
fn own_log_files() -> Vec<std::path::PathBuf> {
    let executable = std::env::current_exe().expect("the test executable");
    let directory = executable.parent().expect("its directory");
    let stem = format!("edamame_cli_{}.", std::process::id());
    std::fs::read_dir(directory)
        .expect("the directory lists")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&stem))
        })
        .collect()
}

#[test]
fn the_logger_keeps_one_bounded_queue_and_its_lines_reach_the_file() {
    let before = LARGE_BYTES.load(Ordering::Relaxed);
    edamame_foundation::logger::init_logger("cli", "", "test", "", &[]);
    let kept = LARGE_BYTES.load(Ordering::Relaxed).saturating_sub(before);
    println!("log_writers: the logger keeps {kept} bytes in large blocks once started");

    let lines = 200;
    let marker = format!("log-writers-line-{}", std::process::id());
    for line in 0..lines {
        tracing::info!("{marker} {line}");
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let written = loop {
        let written: usize = own_log_files()
            .iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .map(|text| text.matches(&marker).count())
            .sum();
        if written >= lines || Instant::now() >= deadline {
            break written;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    for path in own_log_files() {
        let _ = std::fs::remove_file(path);
    }

    assert_eq!(written, lines, "lines read back from the log file");
    assert!(
        kept <= MAX_LOGGER_LARGE_BYTES,
        "the logger keeps {kept} bytes in large blocks, more than {MAX_LOGGER_LARGE_BYTES}"
    );
}
