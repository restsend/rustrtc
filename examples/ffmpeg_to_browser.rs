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
//! Classic RTP-to-web: ffmpeg pushes RTP -> rustrtc -> WebRTC -> browser.
//!
//! The example binds `udp://127.0.0.1:5004` for ffmpeg's plain RTP (PCMU
//! audio) and an axum signaling endpoint on `http://127.0.0.1:8084`. The page
//! POSTs its offer; rustrtc answers `sendonly` PCMU. Once the WebRTC leg is
//! up, a [`rustrtc::transports::rtp::RtpTransport`] rewrite bridge relays the
//! raw RTP straight into the browser's transport (SSRC rewritten to the
//! sender's, packets re-protected with DTLS-SRTP) — the same fast-path the
//! media gateway uses in examples/rewrite_relay_e2e.rs, but with a single
//! audio route and real packets from ffmpeg instead of a synthetic pump.
//!
//! Run:
//!   cargo run --example ffmpeg_to_browser
//!   open http://127.0.0.1:8084 and click Connect, then start ffmpeg:
//!   ffmpeg -re -f lavfi -i "sine=frequency=440:sample_rate=8000" -ac 1 -ar 8000 -c:a pcm_mulaw -f rtp rtp://127.0.0.1:5004
//!
//! Host-only demo: gated out of the no_std build (WP2/G1), mirroring the
//! `[[example]] required-features = ["std"]` entries in Cargo.toml without
//! touching that file.
#[cfg(not(feature = "std"))]
fn main() {}

#[cfg(feature = "std")]
mod host {
    use anyhow::{Context, Result};
    use axum::{
        Router,
        extract::Json,
        response::Html,
        routing::{get, post},
    };
    use bytes::Bytes;
    use rustrtc::media::{MediaKind, sample_track};
    use rustrtc::transports::ice::IceSocketWrapper;
    use rustrtc::transports::ice::conn::IceConn;
    use rustrtc::transports::rtp::RtpTransport;
    use rustrtc::{
        PeerConnection, RtcConfiguration, RtpCodecParameters, RtpRewriteBridgeOptions,
        RtpRewriteRule, SdpType, SessionDescription,
    };
    use serde::{Deserialize, Serialize};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use tokio::sync::watch;
    use tracing::{info, warn};
    const HTTP_PORT: u16 = 8084;
    const RTP_INGRESS_PORT: u16 = 5004; // ffmpeg sends here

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

    fn pcmu_only_config() -> RtcConfiguration {
        let mut config = RtcConfiguration::webrtc();
        // Same-host demo: without this flag ICE never advertises 127.0.0.1
        // candidates and a loopback connection can never form (v0.3.129+).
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

    /// The ffmpeg-facing ingress: one UDP socket + one plain RtpTransport.
    /// We keep our own `Arc<UdpSocket>` clone and read ffmpeg's datagrams,
    /// feeding each one into the transport's inbound pipeline with
    /// [`RtpTransport::feed_packet`] (the same entry point the synthetic
    /// pumps use); the rewrite bridge installed later hooks exactly this
    /// pipeline and relays into the browser leg.
    async fn run_ingress(socket: Arc<UdpSocket>, source: Arc<RtpTransport>) -> Result<()> {
        let mut buf = vec![0u8; 2048];
        loop {
            let (size, peer) = socket.recv_from(&mut buf).await?;
            source
                .feed_packet(Bytes::copy_from_slice(&buf[..size]), peer)
                .await;
        }
    }

    pub fn print_banner() {
        println!("rustrtc ffmpeg_to_browser — plain RTP in, WebRTC out");
        println!();
        println!("  1. open  http://127.0.0.1:{HTTP_PORT}  in Chrome and click Connect");
        println!("  2. start ffmpeg (any time, in any order):");
        println!(
            r#"     ffmpeg -re -f lavfi -i "sine=frequency=440:sample_rate=8000" -ac 1 -ar 8000 -c:a pcm_mulaw -f rtp rtp://127.0.0.1:{RTP_INGRESS_PORT}"#
        );
        println!("  3. you hear the tone in the browser; the page counts the packets arriving");
        println!();
        println!("  RTP ingress : udp://127.0.0.1:{RTP_INGRESS_PORT} (PCMU/8000, PT 0, any SSRC)");
        println!(
            "  Signaling   : POST http://127.0.0.1:{HTTP_PORT}/offer  {{\"sdp\": \"...\"}} -> answer SDP"
        );
        println!();
    }

    async fn handle_offer(offer_sdp: String, ingress: Arc<RtpTransport>) -> Result<AnswerResponse> {
        let offer = SessionDescription::parse(SdpType::Offer, &offer_sdp)?;
        let pc = PeerConnection::new(pcmu_only_config());
        pc.set_remote_description(offer).await?;

        // Sender track on the offered audio m-line: makes the answer sendonly
        // and puts our SSRC in the SDP. The bridge rewrites ffmpeg's SSRC to
        // exactly this one, so the browser sees the stream it negotiated.
        let (_source, track, _) = sample_track(MediaKind::Audio, 64);
        pc.add_track(
            track,
            RtpCodecParameters {
                payload_type: 0,
                name: "PCMU".to_string(),
                clock_rate: 8000,
                channels: 0,
            },
        )?;

        let _ = pc.create_answer().await?;
        pc.wait_for_gathering_complete().await;
        let answer = pc.create_answer().await?;
        pc.set_local_description(answer.clone())?;

        // Once DTLS/SRTP completes with the browser, arm the rewrite bridge:
        // ingress transport -> browser transport, SSRC -> the sender's SSRC
        // (mechanism from examples/rewrite_relay_e2e.rs).
        tokio::spawn(async move {
            let _ = pc.wait_for_connected().await;
            info!("[rtp2web] browser connected, arming rewrite bridge");
            let Some(dst) = pc
                .get_transceivers()
                .into_iter()
                .find(|t| t.kind() == rustrtc::MediaKind::Audio)
                .and_then(|t| t.sender())
                .and_then(|s| s.transport())
            else {
                warn!("[rtp2web] no browser RTP transport — bridge not armed");
                return;
            };
            let out_ssrc = pc
                .get_transceivers()
                .into_iter()
                .find(|t| t.kind() == rustrtc::MediaKind::Audio)
                .and_then(|t| t.sender())
                .map(|s| s.ssrc())
                .unwrap_or(10_000);
            ingress.bridge_rewrite_rules_to(
                dst,
                RtpRewriteBridgeOptions {
                    strip_extensions: true, // plain-RTP ffmpeg packets carry no WebRTC extensions
                },
                vec![RtpRewriteRule {
                    match_payload_type: None,
                    out_ssrc,
                    out_payload_type: None,
                    sdes_mid_extension_id: None,
                    sdes_mid: None,
                    rtx: None,
                }],
            );
            info!(
                "[rtp2web] bridge armed: udp:{RTP_INGRESS_PORT} -> browser (out ssrc {out_ssrc})"
            );
            // Hold the PeerConnection until the browser session ends: the
            // signaling handler returned long ago, and this arming task was
            // its last owner — dropping it would stop the ICE transport
            // immediately after connect.
            let mut ice_rx = pc.subscribe_ice_connection_state();
            while ice_rx.changed().await.is_ok() {
                if matches!(*ice_rx.borrow(), rustrtc::IceConnectionState::Closed) {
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
        Html(include_str!("static/ffmpeg_to_browser.html"))
    }

    pub async fn run() -> Result<()> {
        print_banner();

        // ffmpeg-facing ingress transport (same construction as
        // examples/rewrite_relay_e2e.rs): a dedicated UDP socket wrapped in
        // an IceConn, driven manually since there is no ICE session here.
        let socket = Arc::new(
            UdpSocket::bind(("127.0.0.1", RTP_INGRESS_PORT))
                .await
                .with_context(|| format!("bind RTP ingress on 127.0.0.1:{RTP_INGRESS_PORT}"))?,
        );
        let (_socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(socket.clone())));
        let ingress_conn = IceConn::new(socket_rx, "127.0.0.1:9".parse().unwrap(), None);
        let ingress = Arc::new(RtpTransport::new(ingress_conn, false));
        info!("[rtp2web] RTP ingress listening on udp://127.0.0.1:{RTP_INGRESS_PORT}");

        tokio::spawn(run_ingress(socket.clone(), ingress.clone()));

        let app = Router::new().route("/", get(index)).route(
            "/offer",
            post(move |Json(payload): Json<OfferRequest>| async move {
                match handle_offer(payload.sdp, ingress.clone()).await {
                    Ok(answer) => Json(answer),
                    Err(e) => {
                        warn!("[rtp2web] offer failed: {e:#}");
                        Json(AnswerResponse {
                            sdp: format!("error: {e}"),
                            type_: "answer".into(),
                        })
                    }
                }
            }),
        );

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
