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
//! WebRTC full loop: browser microphone -> rustrtc -> back to the browser.
//!
//! The page POSTs the browser's offer to `POST /offer`; we answer PCMU-only,
//! attach a sender track, and pump every received audio sample straight back
//! into it — the browser hears itself (a VoIP echo test).
//!
//! Run:  cargo run --example browser_echo
//! then open http://127.0.0.1:8081 (Chrome) and click Start.
//!
//! Headless check: launch Chrome with
//!   --use-fake-device-for-media-stream --autoplay-policy=no-user-gesture-required
//! and the fake input tone will come back through your speakers.
//!
//! Host-only demo: gated out of the no_std build (WP2/G1), mirroring the
//! `[[example]] required-features = ["std"]` entries in Cargo.toml without
//! touching that file.
#[cfg(not(feature = "std"))]
fn main() {}

#[cfg(feature = "std")]
mod host {
    use axum::{
        Router,
        extract::Json,
        response::{Html, IntoResponse},
        routing::{get, post},
    };
    use rustrtc::media::{MediaKind, MediaStreamTrack, sample_track};
    use rustrtc::{
        IceConnectionState, PeerConnection, RtcConfiguration, RtpCodecParameters, RtpSender,
        SdpType, SessionDescription, TransceiverDirection,
    };
    use serde::{Deserialize, Serialize};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tracing::{info, warn};

    const HTTP_PORT: u16 = 8081;
    /// SSRC of the audio we send back to the browser (must match the answer
    /// SDP, which rustrtc generates from the sender).
    const ECHO_SSRC: u32 = 2002;

    #[derive(Deserialize)]
    struct OfferRequest {
        sdp: String,
    }

    #[derive(Serialize)]
    struct AnswerResponse {
        sdp: String,
        #[serde(rename = "type")]
        type_: String,
    }

    /// PCMU-only media capabilities: the browser always supports G.711, so a
    /// PCMU-only answer makes it send PCMU/8000 PT 0 — no transcoding, and
    /// every sample we receive is what we echo back.
    fn pcmu_only_config() -> RtcConfiguration {
        let mut config = RtcConfiguration::webrtc();
        // Same-host demo: without this flag ICE never advertises 127.0.0.1
        // candidates and a loopback connection can never form (v0.3.129+,
        // default false).
        config.ice_include_loopback_candidates = true;
        let mut caps = rustrtc::config::MediaCapabilities::default();
        caps.audio = vec![rustrtc::config::AudioCapability {
            payload_type: 0,
            codec_name: "PCMU".to_string(),
            clock_rate: 8000,
            channels: 1,
            ..Default::default()
        }];
        config.media_capabilities = Some(caps);
        config
    }

    pub fn print_banner() {
        println!("rustrtc browser_echo — WebRTC microphone loopback");
        println!();
        println!("  1. open  http://127.0.0.1:{HTTP_PORT}  in Chrome");
        println!("  2. click Start and allow the microphone");
        println!("  3. you hear yourself with ~200ms delay; the level meter reacts to your voice");
        println!();
        println!("Headless / no-mic verification:");
        println!("  chrome --use-fake-device-for-media-stream \\");
        println!(
            "         --autoplay-policy=no-user-gesture-required http://127.0.0.1:{HTTP_PORT}"
        );
        println!();
        println!(
            "Signaling: POST http://127.0.0.1:{HTTP_PORT}/offer  {{\"sdp\": \"...\"}} -> answer SDP"
        );
        println!();
    }

    /// Offer -> answer for one browser session, plus the sample-level echo
    /// pump (receiver track -> sender track).
    async fn handle_offer(offer_sdp: String) -> anyhow::Result<AnswerResponse> {
        let offer = SessionDescription::parse(SdpType::Offer, &offer_sdp)?;
        let pc = PeerConnection::new(pcmu_only_config());
        pc.set_remote_description(offer).await?;

        // Wire one echo path per audio m-line: direction SendRecv (mirrors
        // examples/rtp_pc_echo_bench.rs), a fresh sample track feeding an
        // RtpSender, and a pump that copies received samples into it.
        // (Transceiver kinds are the SDP `rustrtc::MediaKind`; tracks use the
        // media `MediaKind` imported above.)
        for transceiver in pc.get_transceivers() {
            if transceiver.kind() != rustrtc::MediaKind::Audio {
                continue;
            }
            transceiver.set_direction(TransceiverDirection::SendRecv);
            let Some(receiver) = transceiver.receiver() else {
                continue;
            };
            let incoming = receiver.track();

            let (source, outgoing, _) = sample_track(MediaKind::Audio, 64);
            let sender = RtpSender::builder(outgoing, ECHO_SSRC)
                .params(RtpCodecParameters {
                    payload_type: 0,
                    name: "PCMU".to_string(),
                    clock_rate: 8000,
                    channels: 1,
                })
                .build();
            transceiver.set_sender(Some(sender));

            let rx_count = Arc::new(AtomicU64::new(0));
            let rx_count_clone = rx_count.clone();
            tokio::spawn(async move {
                loop {
                    match incoming.recv().await {
                        Ok(sample) => {
                            let n = rx_count_clone.fetch_add(1, Ordering::Relaxed) + 1;
                            if n == 1 {
                                info!("[echo] first audio sample from browser — echoing");
                            }
                            if source.send(sample).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                info!(
                    "[echo] audio pump ended after {} samples",
                    rx_count_clone.load(Ordering::Relaxed)
                );
            });
        }

        // Answer (gather first so the SDP carries full candidates).
        let _ = pc.create_answer().await?;
        pc.wait_for_gathering_complete().await;
        let answer = pc.create_answer().await?;
        pc.set_local_description(answer.clone())?;

        // Log the ICE state so the demo shows connection progress.
        let mut ice_rx = pc.subscribe_ice_connection_state();
        // Hold the PeerConnection for the session's lifetime: dropping it
        // stops the ICE transport right after the answer.
        let keep_pc = pc.clone();
        tokio::spawn(async move {
            let _keep = keep_pc;
            while ice_rx.changed().await.is_ok() {
                let state = *ice_rx.borrow();
                if state == IceConnectionState::Connected || state == IceConnectionState::Completed
                {
                    info!("[echo] browser connected: {:?}", state);
                }
                if matches!(
                    state,
                    IceConnectionState::Disconnected
                        | IceConnectionState::Failed
                        | IceConnectionState::Closed
                ) {
                    break;
                }
            }
        });

        Ok(AnswerResponse {
            sdp: answer.to_sdp_string(),
            type_: "answer".into(),
        })
    }

    async fn index() -> Html<&'static str> {
        Html(include_str!("static/browser_echo.html"))
    }

    async fn offer(Json(payload): Json<OfferRequest>) -> impl IntoResponse {
        match handle_offer(payload.sdp).await {
            Ok(answer) => Json(answer),
            Err(e) => {
                warn!("[echo] offer failed: {e:#}");
                // A 500 with a short body; the page shows it in the status line.
                let body = AnswerResponse {
                    sdp: format!("error: {e}"),
                    type_: "answer".into(),
                };
                Json(body)
            }
        }
    }

    pub async fn run() -> anyhow::Result<()> {
        print_banner();
        let app = Router::new()
            .route("/", get(index))
            .route("/offer", post(offer));
        let addr = SocketAddr::from(([127, 0, 0, 1], HTTP_PORT));
        println!("listening on http://{addr}");
        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(listener, app).await?;
        Ok(())
    }
}

#[cfg(feature = "std")]
#[tokio::main]
async fn main() {
    rustls::crypto::CryptoProvider::install_default(rustls::crypto::ring::default_provider()).ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    if let Err(e) = host::run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
