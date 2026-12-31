//! A local caller inside a container that shares the host's network: the
//! loopback resolver finds it by its host pid, and its live chain passes
//! through the container runtime, which the published params name
//! (`caller_chain_passes_through_container_runtime`): such a caller is never
//! read as one outside an agent's tree.
//!
//! Needs Linux, a usable `docker`, the `busybox` image (pulled on demand)
//! and root (as another user the container's process is not visible, and
//! the test says so and returns). Ignored in the default run:
//! `sudo cargo test --features packetcapture --test container_caller_chain -- --ignored --nocapture`.
#![cfg(feature = "monitoring")]
#![cfg(all(target_os = "linux", feature = "packetcapture"))]

use edamame_foundation::vuln_detector_params::caller_chain_passes_through_container_runtime;
use flodbadd::local_peer::{resolve_loopback_peer, walk_live_chain, PeerLookup};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
#[ignore = "needs root, docker and the busybox image"]
fn a_host_network_container_caller_passes_through_its_runtime() {
    let docker_usable = Command::new("docker")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !docker_usable {
        println!("skipped: no usable docker");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let mut container = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "host",
            "busybox",
            "sh",
            "-c",
            &format!("sleep 20 | nc 127.0.0.1 {port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("docker run");
    listener.set_nonblocking(true).expect("non-blocking");
    let deadline = Instant::now() + Duration::from_secs(120);
    let (accepted, peer) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            Err(error) => panic!("no connection from the container: {error}"),
        }
    };
    let lookup = resolve_loopback_peer(accepted.local_addr().expect("local"), peer);
    let _ = container.kill();
    let _ = container.wait();
    let PeerLookup::Found { holders } = lookup else {
        panic!("the container's connection was not found: {lookup:?}");
    };
    if holders.is_empty() {
        println!("skipped: the container's process is not visible as this user (run as root)");
        return;
    }
    for holder in holders {
        let chain = walk_live_chain(holder.pid, holder.start_ms);
        let images: Vec<String> = chain
            .links
            .iter()
            .filter_map(|link| link.image.clone())
            .collect();
        println!("holder {} chain {:?} ({:?})", holder.pid, images, chain.end);
        assert!(
            caller_chain_passes_through_container_runtime(images.iter().map(String::as_str)),
            "the chain of holder {} does not pass through a published container runtime: {images:?}",
            holder.pid
        );
    }
}
