// Test/example crate: relax pedantic style lints that are noisy in fixtures.
#![allow(clippy::field_reassign_with_default)]
#![allow(clippy::redundant_pattern_matching)]
#![allow(clippy::while_let_loop)]
#![allow(clippy::manual_checked_ops)]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::explicit_counter_loop)]
#![allow(clippy::cloned_ref_to_slice_refs)]
#![allow(clippy::zombie_processes)]
//
//! Pure-RTP VoIP loopback (media-gateway path), fully headless-verifiable.
//!
//! Binds `udp://127.0.0.1:5004` for incoming PCMU/8000 (PT 0) RTP and echoes
//! every packet back to its source address (RTP latching), so ffmpeg — or any
//! SIP-style sender on any local port — gets its media straight back.
//!
//! Run:
//!   cargo run --example rtp_voip_loopback
//!   cargo run --example rtp_voip_loopback -- --selftest   # spawns ffmpeg, PASS/FAIL
//!
//! The echo path is intentionally a minimal fixed-port loop, validated with
//! rustrtc's real RTP parser ([`rustrtc::rtp::RtpPacket`]): a full
//! `RtpTransport`/`IceConn` is built for SDP/ICE-driven peers (it decides its
//! own egress address), while this gateway-style echo needs exactly one
//! behavior — "send to whoever sent last". Parsing each datagram with the
//! library parser keeps the packet discipline (PCMU only, RTP only) without
//! dragging ICE into the picture.
//!
//! Host-only demo: gated out of the no_std build (WP2/G1), mirroring the
//! `[[example]] required-features = ["std"]` entries in Cargo.toml without
//! touching that file.
#[cfg(not(feature = "std"))]
fn main() {}

#[cfg(feature = "std")]
mod host {
    use anyhow::{Context, Result};
    use rustrtc::rtp::RtpPacket;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;
    use tokio::net::UdpSocket;

    const ECHO_PORT: u16 = 5004; // incoming RTP from the "phone"
    const SELFTEST_PORT: u16 = 5006; // selftest relay socket
    const PCMU_PT: u8 = 0;

    pub struct EchoCounters {
        pub rx_packets: AtomicU64,
        pub rx_bytes: AtomicU64,
        pub echoed: AtomicU64,
        pub dropped_non_rtp: AtomicU64,
    }

    impl EchoCounters {
        fn new() -> Self {
            Self {
                rx_packets: AtomicU64::new(0),
                rx_bytes: AtomicU64::new(0),
                echoed: AtomicU64::new(0),
                dropped_non_rtp: AtomicU64::new(0),
            }
        }
    }

    pub fn print_banner() {
        println!("rustrtc RTP VoIP loopback (media-gateway echo)");
        println!();
        println!("  listening on udp://127.0.0.1:{ECHO_PORT} for PCMU/8000 (PT 0)");
        println!("  every valid RTP packet is echoed back to its source address (RTP latching)");
        println!();
        println!(
            "Send a test call (ffmpeg, any local port; `asetnsamples=n=160` = 20 ms VoIP ptime):"
        );
        println!(
            r#"  ffmpeg -re -f lavfi -i "sine=frequency=440:sample_rate=8000,asetnsamples=n=160" -ac 1 -ar 8000 -c:a pcm_mulaw -f rtp rtp://127.0.0.1:{ECHO_PORT}"#
        );
        println!();
        println!("Verify media comes back (RTP latching returns it to the sender's");
        println!(
            "source port, so pin the sender with e.g. `rtp://127.0.0.1:{ECHO_PORT}?localport=5006`"
        );
        println!("and probe from another host — or simply run the built-in check):");
        println!(r#"  ffprobe -v error -f rtp -i rtp://127.0.0.1:{SELFTEST_PORT} -show_streams"#);
        println!(r#"  timeout 8 ffmpeg -f rtp -i rtp://127.0.0.1:{SELFTEST_PORT} -t 3 -f null -"#);
        println!();
        println!("Automated end-to-end check (spawns ffmpeg itself):");
        println!("  cargo run --example rtp_voip_loopback -- --selftest");
        println!();
    }

    /// The echo loop: receive RTP, validate it with rustrtc's parser, echo it
    /// to the latched source address. Runs until the process exits.
    pub async fn run_echo_loop(counters: Arc<EchoCounters>) -> Result<()> {
        let socket = UdpSocket::bind(("127.0.0.1", ECHO_PORT))
            .await
            .with_context(|| format!("bind RTP echo listener on 127.0.0.1:{ECHO_PORT}"))?;
        println!("[echo] listening on udp://127.0.0.1:{ECHO_PORT}");

        let mut buf = vec![0u8; 2048];
        let mut latched: Option<SocketAddr> = None;
        loop {
            let (size, src) = socket.recv_from(&mut buf).await?;
            counters.rx_packets.fetch_add(1, Ordering::Relaxed);
            counters.rx_bytes.fetch_add(size as u64, Ordering::Relaxed);

            // rustrtc's real RTP parser: only echo well-formed RTP (STUN,
            // RTCP and garbage are dropped, not reflected).
            let packet = match RtpPacket::parse(&buf[..size]) {
                Ok(p) => p,
                Err(_) => {
                    counters.dropped_non_rtp.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            if packet.header.payload_type != PCMU_PT {
                counters.dropped_non_rtp.fetch_add(1, Ordering::Relaxed);
                continue;
            }

            if latched != Some(src) {
                println!(
                    "[echo] latched source {} (ssrc {}, pt {}, {} bytes/packet)",
                    src, packet.header.ssrc, packet.header.payload_type, size
                );
                latched = Some(src);
            }

            // Echo to the source address of *this* packet, so any sender on
            // any port gets its own media back.
            socket.send_to(&buf[..size], src).await?;
            let echoed = counters.echoed.fetch_add(1, Ordering::Relaxed) + 1;
            if echoed.is_multiple_of(100) {
                println!("[echo] echoed {} packets", echoed);
            }
        }
    }

    /// `--selftest`: spawn the ffmpeg send command, relay its output through
    /// our own socket into the echo server, and count what comes back — a
    /// genuine end-to-end round trip (ffmpeg -> relay -> echo -> latch ->
    /// relay), CI-verifiable without a browser.
    pub async fn run_selftest() -> Result<i32> {
        println!("[selftest] spawning ffmpeg as the far-end caller...");
        // lavfi's `asetnsamples=n=160` makes each input frame 160 samples,
        // so the RTP muxer emits one 20 ms G.711 frame per packet (172 bytes
        // on the wire) — the same ptime a real VoIP phone uses. Without it
        // ffmpeg packs ~1 KB per packet (~8 pps).
        let mut ffmpeg = std::process::Command::new("ffmpeg")
            .args([
                "-re",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440:sample_rate=8000,asetnsamples=n=160",
                "-ac",
                "1",
                "-ar",
                "8000",
                "-c:a",
                "pcm_mulaw",
                "-f",
                "rtp",
                &format!("rtp://127.0.0.1:{SELFTEST_PORT}"),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .context("spawn ffmpeg (needed on PATH for the selftest)")?;

        let relay = UdpSocket::bind(("127.0.0.1", SELFTEST_PORT))
            .await
            .with_context(|| format!("bind selftest relay socket on 127.0.0.1:{SELFTEST_PORT}"))?;

        let mut buf = vec![0u8; 2048];
        let mut forwarded: u64 = 0;
        let mut echoed: u64 = 0;
        let mut echoed_bytes: u64 = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        println!(
            "[selftest] relaying ffmpeg -> udp://127.0.0.1:{ECHO_PORT} for 5s, counting the echo..."
        );
        loop {
            let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
            if wait.is_zero() {
                break;
            }
            let (size, src) = match tokio::time::timeout(wait, relay.recv_from(&mut buf)).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => return Err(e).context("selftest relay socket failed"),
                Err(_) => break, // deadline hit
            };
            if src.port() == ECHO_PORT {
                // A packet echoed back by the server. Validate it like the
                // far end would: parseable RTP, PCMU payload.
                if let Ok(packet) = RtpPacket::parse(&buf[..size])
                    && packet.header.payload_type == PCMU_PT
                {
                    echoed += 1;
                    echoed_bytes += size as u64;
                }
            } else {
                // Fresh media from ffmpeg: forward into the echo server from
                // our socket, which makes the server latch 127.0.0.1:5006 as
                // the destination for its echoes.
                relay
                    .send_to(&buf[..size], ("127.0.0.1", ECHO_PORT))
                    .await?;
                forwarded += 1;
            }
        }

        let _ = ffmpeg.kill();
        let _ = ffmpeg.wait();

        println!("[selftest] forwarded {forwarded} RTP packets into the echo server");
        println!(
            "[selftest] received   {echoed} echoed PCMU packets ({echoed_bytes} payload bytes) back"
        );

        if echoed > 100 {
            println!("[selftest] PASS: {echoed} echoed packets (> 100 required)");
            Ok(0)
        } else {
            println!("[selftest] FAIL: expected > 100 echoed packets, got {echoed}");
            Ok(1)
        }
    }

    pub async fn run() -> Result<()> {
        print_banner();
        let counters = Arc::new(EchoCounters::new());
        let selftest = std::env::args().any(|a| a == "--selftest");

        let echo = tokio::spawn(run_echo_loop(counters.clone()));
        if selftest {
            let code = run_selftest().await?;
            let rx = counters.rx_packets.load(Ordering::Relaxed);
            let echoed = counters.echoed.load(Ordering::Relaxed);
            let dropped = counters.dropped_non_rtp.load(Ordering::Relaxed);
            println!("[selftest] server totals: rx={rx} echoed={echoed} dropped_non_rtp={dropped}");
            echo.abort();
            std::process::exit(code);
        }
        echo.await?
    }
}

#[cfg(feature = "std")]
#[tokio::main]
async fn main() {
    if let Err(e) = host::run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
