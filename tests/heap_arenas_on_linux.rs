//! `runtime::init()` keeps glibc from giving every thread a heap arena of its
//! own. The limit belongs to the process and cannot change once glibc has
//! settled it, so this is one test in a process of its own.
#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::sync::{Arc, Barrier};

/// The number of heap arenas glibc reports (`malloc_info`: one `<heap nr="n">`
/// element per arena).
fn heap_arenas() -> usize {
    let mut text: *mut libc::c_char = std::ptr::null_mut();
    let mut length: libc::size_t = 0;
    // SAFETY: `open_memstream` fills `text` and `length`, which outlive the
    // stream; after `fclose` the buffer is ours, NUL-terminated, and freed once.
    let report = unsafe {
        let stream = libc::open_memstream(&mut text, &mut length);
        assert!(!stream.is_null(), "open_memstream failed");
        assert_eq!(libc::malloc_info(0, stream), 0, "malloc_info failed");
        assert_eq!(libc::fclose(stream), 0, "fclose failed");
        let report = std::ffi::CStr::from_ptr(text)
            .to_string_lossy()
            .into_owned();
        libc::free(text.cast());
        report
    };
    report.matches("<heap nr=").count()
}

#[test]
fn many_threads_share_four_heap_arenas() {
    edamame_foundation::runtime::init();

    // 32 blocking threads that allocate while all the others are alive: with
    // glibc's own limit (eight per core) each would get its own arena.
    let threads = 32;
    let together = Arc::new(Barrier::new(threads));
    let arenas = edamame_foundation::runtime::block_on(async {
        let mut tasks = Vec::new();
        for _ in 0..threads {
            let together = together.clone();
            tasks.push(tokio::task::spawn_blocking(move || {
                let held = vec![1u8; 64 * 1024];
                together.wait();
                let arenas = heap_arenas();
                together.wait();
                drop(held);
                arenas
            }));
        }
        let mut most = 0;
        for task in tasks {
            most = most.max(task.await.expect("a blocking task"));
        }
        most
    });

    assert!(arenas >= 1, "glibc reported no heap arena");
    assert!(arenas <= 4, "{arenas} heap arenas after runtime::init()");
}
