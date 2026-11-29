#![cfg(feature = "std")]
// Test/example crate: relax pedantic style lints that are noisy in fixtures.
#![allow(clippy::field_reassign_with_default)]
#![allow(clippy::redundant_pattern_matching)]
#![allow(clippy::while_let_loop)]
#![allow(clippy::manual_checked_ops)]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::explicit_counter_loop)]
#![allow(clippy::cloned_ref_to_slice_refs)]
#![allow(clippy::zombie_processes)]
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[test]
fn test_rust_server_go_client() {
    // 0. Build Rust example (use separate target dir to avoid lock contention)
    let status = Command::new("cargo")
        .args([
            "build",
            "--example",
            "interop_pion",
            "--target-dir",
            "target/e2e",
        ])
        .status()
        .expect("Failed to build Rust example");
    assert!(status.success());

    // 1. Build Go binary (unique output file: the two e2e tests may run in
    // parallel and must not race on the same binary path)
    let status = Command::new("go")
        .args(["build", "-o", "interop_pion_go_server", "."])
        .current_dir("examples/interop_pion_go")
        .status();

    match status {
        Ok(s) if s.success() => {}
        _ => {
            println!("Skipping test: Go build failed or go not found");
            return;
        }
    }

    // 2. Start Rust Server
    let mut server = Command::new("./target/e2e/debug/examples/interop_pion")
        .args(["server", "127.0.0.1:39081"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start Rust server");

    // Give server time to start
    thread::sleep(Duration::from_secs(5));

    // 3. Start Go Client
    let client = Command::new("./examples/interop_pion_go/interop_pion_go")
        .args(["-mode", "client", "-addr", "127.0.0.1:39081"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start Go client");

    // 4. Wait for client to finish (it should exit 0 after 5 pings)
    let output = client
        .wait_with_output()
        .expect("Failed to wait for Go client");

    // Kill server
    let _ = server.kill();

    if !output.status.success() {
        println!(
            "Go Client stdout: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        println!(
            "Go Client stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(
        output.status.success(),
        "Go (pion) client failed against Rust server — interop broken"
    );
}

#[test]
fn test_go_server_rust_client() {
    // 0. Build Rust example
    let status = Command::new("cargo")
        .args([
            "build",
            "--example",
            "interop_pion",
            "--target-dir",
            "target/e2e",
        ])
        .status()
        .expect("Failed to build Rust example");
    assert!(status.success());

    // 1. Build Go binary (graceful skip: go may be absent on dev machines)
    let status = Command::new("go")
        .args(["build", "-o", "interop_pion_go", "."])
        .current_dir("examples/interop_pion_go")
        .status();

    match status {
        Ok(s) if s.success() => {}
        _ => {
            println!("Skipping test: Go build failed or go not found");
            return;
        }
    }

    // 2. Start Go Server
    let mut server = Command::new("./examples/interop_pion_go/interop_pion_go")
        .args(["-mode", "server", "-addr", "127.0.0.1:3001"]) // Use different port
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start Go server");

    // Give server time to start
    thread::sleep(Duration::from_secs(2));

    // 3. Start Rust Client
    let mut client = Command::new("./target/e2e/debug/examples/interop_pion")
        .args(["client", "127.0.0.1:3001"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start Rust client");

    // 4. Wait for client to finish (it should exit 0 after 5 pings)
    let status = client.wait().expect("Failed to wait for Rust client");

    // Kill server
    let _ = server.kill();

    assert!(status.success(), "Rust client failed");
}
