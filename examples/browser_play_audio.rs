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
//! 播放声音: rustrtc pushes audio INTO the browser's speakers.
//!
//! The page creates an `recvonly` audio transceiver and POSTs its offer to
//! `POST /offer`; rustrtc answers `sendonly` with one PCMU/8000 track fed by a
//! built-in 440 Hz tone generator (inline µ-law encoder, 20 ms ptime). The
//! browser should play a steady 440 Hz tone.
//!
//!   cargo run --example browser_play_audio                 # built-in 440 Hz sine
//!   cargo run --example browser_play_audio -- --file output.ulaw   # raw µ-law file instead
//!
//! Then open http://127.0.0.1:8082 and click Connect.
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
        response::Html,
        routing::{get, post},
    };
    use bytes::Bytes;
    use rustrtc::media::{AudioFrame, MediaKind, SampleStreamSource, sample_track};
    use rustrtc::{
        PeerConnection, RtcConfiguration, RtpCodecParameters, SdpType, SessionDescription,
    };
    use serde::{Deserialize, Serialize};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tracing::{info, warn};

    const HTTP_PORT: u16 = 8082;
    const SAMPLE_RATE: u32 = 8000; // PCMU
    const PTIME_MS: u64 = 20;
    /// 20 ms of PCMU at 8 kHz = 160 samples = 160 bytes (one byte per sample).
    const SAMPLES_PER_FRAME: usize = (SAMPLE_RATE / 1000 * PTIME_MS as u32) as usize;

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

    /// Inline µ-law (G.711) encoder: 14-bit linear PCM in, one byte out.
    /// Sign | 3-bit exponent | 4-bit mantissa, then bitwise-inverted so
    /// digital silence is 0xFF on the wire (ITU-T G.711).
    fn ulaw_encode(sample: i16) -> u8 {
        let mut x = sample as i32;
        let sign = if x < 0 { 0x80 } else { 0x00 };
        if x < 0 {
            x = -x;
        }
        x = x.min(0x1FFF); // G.711 clips at 8158
        let mut exponent = 7;
        let mut mask = 0x4000;
        while exponent > 0 && (x & mask) == 0 {
            exponent -= 1;
            mask >>= 1;
        }
        let mantissa = ((x >> (if exponent == 0 { 4 } else { exponent + 3 })) & 0x0F) as u8;
        !(sign | ((exponent as u8) << 4) | mantissa)
    }

    /// One 20 ms frame of a sine tone, µ-law encoded.
    fn tone_frame(freq: f32, amp: i16, phase: &mut f32) -> Vec<u8> {
        let step = 2.0 * std::f32::consts::PI * freq / SAMPLE_RATE as f32;
        let mut out = Vec::with_capacity(SAMPLES_PER_FRAME);
        for i in 0..SAMPLES_PER_FRAME {
            let s = (amp as f32 * (*phase + step * i as f32).sin()) as i16;
            out.push(ulaw_encode(s));
        }
        // Carry the phase across frames so the tone is gapless.
        *phase = (*phase + step * SAMPLES_PER_FRAME as f32) % (2.0 * std::f32::consts::PI);
        out
    }

    /// PCMU-only, loopback-friendly configuration (same shape as the other
    /// browser examples).
    fn pcmu_only_config() -> RtcConfiguration {
        let mut config = RtcConfiguration::webrtc();
        // Same-host demo: without this flag ICE never advertises 127.0.0.1
        // candidates and a loopback connection can never form (v0.3.129+).
        config.ice_include_loopback_candidates = true;
        let mut caps = rustrtc::config::MediaCapabilities::default();
        caps.audio = vec![rustrtc::config::AudioCapability {
            payload_type: 0,
            codec_name: "PCMU".to_string(),
            clock_rate: SAMPLE_RATE,
            channels: 1,
            ..Default::default()
        }];
        config.media_capabilities = Some(caps);
        config
    }

    /// The audio pump: pushes one µ-law frame into the sender track every
    /// 20 ms, starting immediately (frames queue in the track's drop-oldest
    /// ring until the peer connects and playout begins).
    async fn pump_audio(
        source: SampleStreamSource,
        mut next_frame: impl FnMut() -> Vec<u8> + Send + 'static,
    ) {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(PTIME_MS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut rtp_timestamp: u32 = 0;
        loop {
            interval.tick().await;
            let data = next_frame();
            if source
                .send_audio(AudioFrame {
                    rtp_timestamp,
                    clock_rate: SAMPLE_RATE,
                    data: Bytes::from(data),
                    ..Default::default()
                })
                .is_err()
            {
                break; // track closed (peer connection dropped)
            }
            rtp_timestamp = rtp_timestamp.wrapping_add(SAMPLES_PER_FRAME as u32);
        }
    }

    pub fn print_banner(file_mode: bool) {
        println!("rustrtc browser_play_audio — rustrtc pushes audio to your browser");
        println!();
        println!("  1. open  http://127.0.0.1:{HTTP_PORT}  in Chrome");
        println!("  2. click Connect");
        println!(
            "  3. you should hear a steady {} (PCMU/8000, 20 ms ptime);",
            if file_mode {
                "loop of the loaded µ-law file"
            } else {
                "440 Hz tone"
            }
        );
        println!("     the page shows the RTP packet counter climbing");
        println!();
        println!(
            "Signaling: POST http://127.0.0.1:{HTTP_PORT}/offer  {{\"sdp\": \"...\"}} -> answer SDP"
        );
        println!();
    }

    async fn handle_offer(
        offer_sdp: String,
        track: Arc<rustrtc::media::SampleStreamTrack>,
    ) -> anyhow::Result<AnswerResponse> {
        let offer = SessionDescription::parse(SdpType::Offer, &offer_sdp)?;
        let pc = PeerConnection::new(pcmu_only_config());
        pc.set_remote_description(offer).await?;

        // Attach our tone track to the audio m-line the browser offered
        // (add_track reuses the offered transceiver, so the answer is
        // sendonly and carries our SSRC — pion play-from-disk style).
        pc.add_track(
            track,
            RtpCodecParameters {
                payload_type: 0,
                name: "PCMU".to_string(),
                clock_rate: SAMPLE_RATE,
                channels: 1,
            },
        )?;

        let _ = pc.create_answer().await?;
        pc.wait_for_gathering_complete().await;
        let answer = pc.create_answer().await?;
        pc.set_local_description(answer.clone())?;
        info!("[play] answer ready (sendonly PCMU/8000)");

        // The signaling handler returns immediately, so somebody must hold
        // the PeerConnection for the session's lifetime — dropping it stops
        // the ICE transport right after the answer (pion keeps the peer in a
        // list; we hold it until ICE reaches Closed).
        let keep = pc.clone();
        tokio::spawn(async move {
            let mut ice_rx = keep.subscribe_ice_connection_state();
            while ice_rx.changed().await.is_ok() {
                if *ice_rx.borrow() == rustrtc::IceConnectionState::Closed {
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
        Html(include_str!("static/browser_play_audio.html"))
    }

    pub async fn run() -> anyhow::Result<()> {
        // Audio source: `--file <path>` streams a raw µ-law file (the repo's
        // output.ulaw works: `cargo run --example browser_play_audio --
        // --file output.ulaw`); default is the built-in 440 Hz tone.
        let args: Vec<String> = std::env::args().collect();
        let file = args
            .windows(2)
            .find(|w| w[0] == "--file")
            .map(|w| w[1].clone());
        print_banner(file.is_some());

        let (source, track, _) = sample_track(MediaKind::Audio, 64);
        let next_frame: Box<dyn FnMut() -> Vec<u8> + Send> = match file {
            Some(path) => {
                let data = std::fs::read(&path).map_err(|e| anyhow::anyhow!("read {path}: {e}"))?;
                println!(
                    "[play] streaming {} ({} bytes of raw µ-law)",
                    path,
                    data.len()
                );
                let mut pos = usize::MAX; // sentinel: first call resets to 0
                Box::new(move || {
                    if pos >= data.len() {
                        pos = 0; // loop the file
                    }
                    let end = (pos + SAMPLES_PER_FRAME).min(data.len());
                    let mut frame = data[pos..end].to_vec();
                    while frame.len() < SAMPLES_PER_FRAME {
                        frame.push(0xFF); // pad with µ-law silence
                    }
                    pos = end;
                    frame
                })
            }
            None => {
                let mut phase = 0.0_f32;
                Box::new(move || tone_frame(440.0, 9000, &mut phase))
            }
        };

        // Pump starts immediately; the sample ring holds ~1.3 s until ICE/DTLS
        // finishes and the sender picks the stream up.
        tokio::spawn(pump_audio(source, next_frame));

        let app = Router::new().route("/", get(index)).route(
            "/offer",
            post(move |Json(payload): Json<OfferRequest>| async move {
                match handle_offer(payload.sdp, track.clone()).await {
                    Ok(answer) => Json(answer),
                    Err(e) => {
                        warn!("[play] offer failed: {e:#}");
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
