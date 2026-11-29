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
//! 远程控制: a DataChannel JSON command console that controls the audio the
//! browser hears.
//!
//! One PeerConnection carries both a PCMU/8000 audio send track (a tone
//! generator, like examples/browser_play_audio.rs) and one negotiated
//! DataChannel (`control`, id 0). Commands go browser -> server as JSON:
//!
//!   {"cmd":"power","on":true|false}    mute / unmute the tone
//!   {"cmd":"freq","hz":880}            change the tone frequency (200..4000)
//!   {"cmd":"status"}                   query the current state
//!
//! Responses go back as {"ok":true,"state":{"power":...,"freq":...}}. The
//! page renders buttons and a live level meter, so the control effect is both
//! visible and audible.
//!
//! Run: cargo run --example browser_remote_control
//! then open http://127.0.0.1:8083 and click Connect.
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
    use rustrtc::media::{AudioFrame, MediaKind, sample_track};
    use rustrtc::{
        DataChannel, DataChannelConfig, DataChannelEvent, PeerConnection, RtcConfiguration,
        RtpCodecParameters, SdpType, SessionDescription,
    };
    use serde::{Deserialize, Serialize};
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tracing::{info, warn};

    const HTTP_PORT: u16 = 8083;
    const SAMPLE_RATE: u32 = 8000;
    const PTIME_MS: u64 = 20;
    const SAMPLES_PER_FRAME: usize = (SAMPLE_RATE / 1000 * PTIME_MS as u32) as usize;
    const DC_ID: u16 = 0; // negotiated DataChannel id, must match the page

    /// Tone state shared between the DataChannel command handler and the
    /// audio pump. Locks are held only for microseconds, so a std Mutex is
    /// fine on the async paths here.
    #[derive(Clone, Copy)]
    struct ToneState {
        power: bool,
        freq: f32,
    }

    type SharedTone = Arc<Mutex<ToneState>>;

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

    #[derive(Deserialize)]
    struct Command {
        cmd: String,
        #[serde(default)]
        on: Option<bool>,
        #[serde(default)]
        hz: Option<f32>,
    }

    #[derive(Serialize)]
    struct Ack {
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        state: ToneStateJson,
    }

    #[derive(Serialize)]
    struct ToneStateJson {
        power: bool,
        freq: f32,
    }

    fn ulaw_encode(sample: i16) -> u8 {
        let mut x = sample as i32;
        let sign = if x < 0 { 0x80 } else { 0x00 };
        if x < 0 {
            x = -x;
        }
        x = x.min(0x1FFF);
        let mut exponent = 7;
        let mut mask = 0x4000;
        while exponent > 0 && (x & mask) == 0 {
            exponent -= 1;
            mask >>= 1;
        }
        let mantissa = ((x >> (if exponent == 0 { 4 } else { exponent + 3 })) & 0x0F) as u8;
        !(sign | ((exponent as u8) << 4) | mantissa)
    }

    /// One 20 ms frame from the shared state: the tone when power is on,
    /// µ-law silence (0xFF) when off.
    fn tone_frame(state: &ToneState, phase: &mut f32) -> Vec<u8> {
        if !state.power {
            return vec![0xFF; SAMPLES_PER_FRAME];
        }
        let step = 2.0 * std::f32::consts::PI * state.freq / SAMPLE_RATE as f32;
        let mut out = Vec::with_capacity(SAMPLES_PER_FRAME);
        for i in 0..SAMPLES_PER_FRAME {
            let s = (9000.0_f32 * (*phase + step * i as f32).sin()) as i16;
            out.push(ulaw_encode(s));
        }
        *phase = (*phase + step * SAMPLES_PER_FRAME as f32) % (2.0 * std::f32::consts::PI);
        out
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
            clock_rate: SAMPLE_RATE,
            channels: 1,
            ..Default::default()
        }];
        config.media_capabilities = Some(caps);
        config
    }

    /// Apply a JSON command to the shared state; returns (ok, error).
    fn apply_command(state: &SharedTone, cmd: &Command) -> (bool, Option<String>) {
        let mut guard = state.lock().unwrap();
        match cmd.cmd.as_str() {
            "power" => match cmd.on {
                Some(on) => {
                    guard.power = on;
                    info!("[control] power -> {}", on);
                    (true, None)
                }
                None => (false, Some("missing field: on".into())),
            },
            "freq" => match cmd.hz {
                Some(hz) if (200.0..=4000.0).contains(&hz) => {
                    guard.freq = hz;
                    info!("[control] freq -> {} Hz", hz);
                    (true, None)
                }
                Some(hz) => (false, Some(format!("freq {hz} out of range 200..4000"))),
                None => (false, Some("missing field: hz".into())),
            },
            "status" => (true, None),
            other => (false, Some(format!("unknown command: {other}"))),
        }
    }

    fn current_state_json(state: &SharedTone) -> ToneStateJson {
        let guard = state.lock().unwrap();
        ToneStateJson {
            power: guard.power,
            freq: guard.freq,
        }
    }

    /// The DataChannel command loop (pattern from examples/datachannel_chat.rs).
    async fn run_control_channel(pc: PeerConnection, dc: Arc<DataChannel>, state: SharedTone) {
        let mut ice_rx = pc.subscribe_ice_connection_state();
        loop {
            let event = tokio::select! {
                event = dc.recv() => event,
                res = ice_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    match *ice_rx.borrow() {
                        rustrtc::IceConnectionState::Disconnected
                        | rustrtc::IceConnectionState::Failed
                        | rustrtc::IceConnectionState::Closed => break,
                        _ => continue,
                    }
                }
            };
            match event {
                Some(DataChannelEvent::Open) => info!("[control] datachannel open"),
                Some(DataChannelEvent::Message(data)) => {
                    let reply = match serde_json::from_slice::<Command>(&data) {
                        Ok(cmd) => {
                            let (ok, error) = apply_command(&state, &cmd);
                            Ack {
                                ok,
                                error,
                                state: current_state_json(&state),
                            }
                        }
                        Err(e) => Ack {
                            ok: false,
                            error: Some(format!("bad json: {e}")),
                            state: current_state_json(&state),
                        },
                    };
                    let text = serde_json::to_string(&reply).unwrap();
                    if let Err(e) = pc.send_text(DC_ID, text).await {
                        warn!("[control] send_text failed: {e}");
                        break;
                    }
                }
                Some(DataChannelEvent::Close) | None => {
                    info!("[control] datachannel closed");
                    break;
                }
                Some(DataChannelEvent::BufferedAmountLow(_)) => {}
            }
        }
    }

    async fn handle_offer(offer_sdp: String, state: SharedTone) -> anyhow::Result<AnswerResponse> {
        let offer = SessionDescription::parse(SdpType::Offer, &offer_sdp)?;
        let pc = PeerConnection::new(pcmu_only_config());

        // Negotiated DataChannel (id 0): both sides create it out of band,
        // exactly like examples/datachannel_chat.rs.
        let dc = pc
            .create_data_channel(
                "control",
                Some(DataChannelConfig {
                    negotiated: Some(DC_ID),
                    ..Default::default()
                }),
            )
            .map_err(|e| anyhow::anyhow!("create_data_channel: {e}"))?;

        pc.set_remote_description(offer).await?;

        // Audio send track on the offered audio m-line -> answer sendonly.
        let (source, track, _) = sample_track(MediaKind::Audio, 64);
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

        // Audio pump: reads the shared tone state every 20 ms, so a "power"
        // or "freq" command is audible within one frame.
        let pump_state = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(PTIME_MS));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut phase = 0.0_f32;
            let mut rtp_timestamp: u32 = 0;
            loop {
                interval.tick().await;
                let frame = {
                    let guard = pump_state.lock().unwrap();
                    tone_frame(&guard, &mut phase)
                };
                if source
                    .send_audio(AudioFrame {
                        rtp_timestamp,
                        clock_rate: SAMPLE_RATE,
                        data: Bytes::from(frame),
                        ..Default::default()
                    })
                    .is_err()
                {
                    break;
                }
                rtp_timestamp = rtp_timestamp.wrapping_add(SAMPLES_PER_FRAME as u32);
            }
        });

        tokio::spawn(run_control_channel(pc.clone(), dc, state));

        Ok(AnswerResponse {
            sdp: answer.to_sdp_string(),
            type_: "answer".into(),
        })
    }

    async fn index() -> Html<&'static str> {
        Html(include_str!("static/browser_remote_control.html"))
    }

    pub async fn run() -> anyhow::Result<()> {
        println!("rustrtc browser_remote_control — DataChannel audio console");
        println!();
        println!("  1. open  http://127.0.0.1:{HTTP_PORT}  in Chrome");
        println!("  2. click Connect — you hear a 440 Hz tone");
        println!("  3. Power off mutes it, Freq 880 raises the pitch, Status asks the server;");
        println!("     every click is a JSON command over the DataChannel, the ACK and the");
        println!("     level meter show the effect immediately");
        println!();
        println!(
            "Commands: {{\"cmd\":\"power\",\"on\":true|false}} {{\"cmd\":\"freq\",\"hz\":880}} {{\"cmd\":\"status\"}}"
        );
        println!(
            "Signaling: POST http://127.0.0.1:{HTTP_PORT}/offer  {{\"sdp\": \"...\"}} -> answer SDP"
        );
        println!();

        let state: SharedTone = Arc::new(Mutex::new(ToneState {
            power: true,
            freq: 440.0,
        }));

        let app = Router::new().route("/", get(index)).route(
            "/offer",
            post(move |Json(payload): Json<OfferRequest>| {
                let state = state.clone();
                async move {
                    match handle_offer(payload.sdp, state).await {
                        Ok(answer) => Json(answer),
                        Err(e) => {
                            warn!("[control] offer failed: {e:#}");
                            Json(AnswerResponse {
                                sdp: format!("error: {e}"),
                                type_: "answer".into(),
                            })
                        }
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
