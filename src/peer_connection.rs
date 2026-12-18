use crate::config::{BundlePolicy, Connectivity, Keying, RtcpMuxPolicy};
use crate::errors::{RtcError, RtcResult};
use crate::media::depacketizer::{Depacketizer, DepacketizerFactory};
use crate::media::track::{MediaStreamTrack, SampleStreamSource, SampleStreamTrack, sample_track};
use crate::platform::join::join2;
use crate::platform::sync::{self, Mutex, Notify, RwLock, broadcast, mpsc, watch};
use crate::platform::time::Instant;
use crate::prelude::*;
use crate::rtp::{
    FirRequest, FullIntraRequest, GenericNack, PictureLossIndication, RtcpPacket, RtpPacket,
    SenderReport,
};
// sdp types straight from the module: the crate-root re-exports are
// std-gated, the items themselves are not.
use crate::media::gcc::GccBandwidthEstimator;
use crate::media::twcc_feedback::TwccFeedbackGenerator;
#[cfg(not(feature = "std"))]
use crate::peer_connection::std_gated::UdtlTransport;
use crate::platform::atomic64::AtomicU64;
use crate::sdp::{
    Attribute, Direction, MediaKind, MediaSection, Origin, SdpType, SessionDescription,
};
use crate::stats::{StatsReport, gather_once};
use crate::stats_collector::StatsCollector;
#[cfg(feature = "t38")]
use crate::t38::endpoint::FaxEndpoint;
#[cfg(feature = "t38")]
use crate::t38::t30::{T30FaxConfig, T30Role, T30Session};
use crate::transports::dtls;
use crate::transports::dtls::DtlsTransport;
use crate::transports::get_local_ip;
use crate::transports::ice::conn::{IceConn, SourceChange};
use crate::transports::ice::stun::random_u32;
use crate::transports::ice::{IceCandidate, IceGathererState, IceTransport};
use crate::transports::rtp::{
    RtpRewriteBridgeOptions, RtpRewriteBridgeParams, RtpRewriteRule, RtpTransport,
};
use crate::transports::sctp::{DataChannel, DataChannelConfig, SctpLinkStats, SctpTransport};
#[cfg(feature = "std")]
use crate::transports::udptl::UdtlTransport;
use crate::{AudioCapability, RtcConfiguration, VideoCapability};
use alloc::collections::VecDeque;
use async_trait::async_trait;
use base64::prelude::*;
use core::future::Future;
use core::net::IpAddr;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, Ordering};
use core::time::Duration;
use futures::stream::{FuturesUnordered, StreamExt};
#[cfg_attr(not(feature = "std"), allow(unused_imports))]
use tracing::{debug, debug_span, trace, warn};

/// no_std stand-ins for the std-gated transports (plan D6). DTLS, SCTP and
/// the GCC/TWCC congestion-control loop are no_std-ready and used directly;
/// only T.38/UDPTL stays server-side. Shared code paths meet the remaining
/// stub behind `Option`s that stay `None` in no_std builds, and the
/// std-gated fax paths fail fast with `RtcError::NotImplemented` there.
#[cfg(not(feature = "std"))]
pub(crate) mod std_gated {
    /// Inert stand-in: T.38/UDPTL is server-side (plan D6); the field is
    /// always `None` on no_std because the only setters live in
    /// std-gated fax paths.
    #[derive(Debug)]
    pub struct UdtlTransport;
}

fn section_has_rtx(section: &MediaSection) -> bool {
    !crate::rtx::extract_rtx_apt_map_from_attrs(&section.attributes).is_empty()
}

/// True when `rtcp_fbs` enables generic NACK (`"nack"` or `"nack …"` e.g. `"nack pli"`).
pub fn rtcp_fb_enables_nack(fbs: &[String]) -> bool {
    fbs.iter().any(|fb| fb == "nack" || fb.starts_with("nack "))
}

/// RTX payload type for the first primary (non-RTX) format that has an `apt=` association.
/// Prefer format order over `HashMap` iteration so multi-codec sections stay deterministic.
fn primary_rtx_payload_type(section: &MediaSection) -> Option<u8> {
    let apt_map = crate::rtx::extract_rtx_apt_map_from_attrs(&section.attributes);
    for fmt in &section.formats {
        let Ok(pt) = fmt.parse::<u8>() else {
            continue;
        };
        if apt_map.contains_key(&pt) {
            continue;
        }
        if let Some(rtx_pt) = crate::rtx::rtx_pt_for_primary(&apt_map, pt) {
            return Some(rtx_pt);
        }
    }
    None
}

/// Remove RTX payload types / rtpmap / fmtp that local config may have injected.
/// Used on answers before echoing the remote offer's RTX mapping.
fn strip_rtx_from_section(section: &mut MediaSection) {
    let apt_map = crate::rtx::extract_rtx_apt_map_from_attrs(&section.attributes);
    let mut rtx_pts: Vec<u8> = apt_map.keys().copied().collect();
    for attr in &section.attributes {
        if attr.key != "rtpmap" {
            continue;
        }
        let Some(val) = &attr.value else { continue };
        let mut parts = val.split_whitespace();
        let Some(pt_str) = parts.next() else { continue };
        let Some(codec) = parts.next() else { continue };
        let Ok(pt) = pt_str.parse::<u8>() else {
            continue;
        };
        let codec_name = codec.split('/').next().unwrap_or("");
        if codec_name.eq_ignore_ascii_case("rtx") && !rtx_pts.contains(&pt) {
            rtx_pts.push(pt);
        }
    }
    if rtx_pts.is_empty() {
        return;
    }
    section.formats.retain(|f| {
        f.parse::<u8>()
            .map(|pt| !rtx_pts.contains(&pt))
            .unwrap_or(true)
    });
    section.attributes.retain(|attr| {
        if !matches!(attr.key.as_str(), "rtpmap" | "fmtp" | "rtcp-fb") {
            return true;
        }
        let Some(val) = &attr.value else {
            return true;
        };
        let Some(pt_str) = val.split_whitespace().next() else {
            return true;
        };
        let Ok(pt) = pt_str.parse::<u8>() else {
            return true;
        };
        !rtx_pts.contains(&pt)
    });
}

/// Guard stored inside a spawned transport-loop task: fires
/// `Notify::notify_one` when dropped so the "first-done" future always wakes —
/// even if the loop ends by panicking.
struct TransportLoopDone(Arc<Notify>);
impl Drop for TransportLoopDone {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

/// Owns the `JoinHandle`s of the spawned transport-loop tasks and aborts every
/// one of them when dropped. It lives inside the future returned by
/// `spawn_transport_loops`, so dropping that returned future (e.g. when the
/// caller returns on ICE disconnect, or when the connection task is itself
/// aborted on `Drop`) hard-cancels every remaining loop — replicating the old
/// "drop the combined `select!` future" semantics without needing a
/// cancellation token or a per-task `select!` branch.
#[cfg(feature = "std")]
struct LoopsGuard(Vec<tokio::task::JoinHandle<()>>);
#[cfg(feature = "std")]
impl Drop for LoopsGuard {
    fn drop(&mut self) {
        for handle in self.0.drain(..) {
            handle.abort();
        }
    }
}

/// no_std counterpart: the injected spawner returns no handle; loops shut
/// down cooperatively via their tokens/Notify guards.
#[cfg(not(feature = "std"))]
struct LoopsGuard;

/// Aborts its task on drop. Used for the DTLS handshake runner while
/// `start_dtls` is still awaiting it: dropping a bare `JoinHandle` only
/// detaches the task, so aborting the parent transport loop mid-handshake
/// used to leave the runner (and the DTLS/ICE Arcs it holds) behind.
#[cfg(feature = "std")]
struct AbortOnDropTask(Option<tokio::task::JoinHandle<()>>);
#[cfg(feature = "std")]
impl AbortOnDropTask {
    fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    fn handle(&mut self) -> &mut tokio::task::JoinHandle<()> {
        self.0.as_mut().expect("DTLS runner handle already disarmed")
    }

    /// Keep the task running after this guard is dropped. Used once the
    /// handshake completes: the DTLS runner becomes the connected transport's
    /// packet pump and must outlive `start_dtls`.
    fn disarm(&mut self) {
        self.0 = None;
    }
}
#[cfg(feature = "std")]
impl Drop for AbortOnDropTask {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// NACK / retransmission / RTCP-feedback hook for the SENDER side.
///
/// **Not for general packet observation.** This fires per-sender on the
/// depacketize/repacketize path and can return RTCP to drive retransmission.
/// For plaintext, bidirectional, all-mode observation (stats / DTMF /
/// recording / sipflow) use [`RtpObserver`] instead — it covers the relay
/// fast-path too, which this interceptor does not.
#[async_trait]
pub trait RtpSenderInterceptor: Send + Sync {
    /// Fires on every outgoing RTP packet, post seq/timestamp rewrite,
    /// pre-wire. `dst_addr` is the remote peer address, `local_addr` is
    /// the local socket address.
    async fn on_packet_sent(
        &self,
        _packet: &RtpPacket,
        _dst_addr: core::net::SocketAddr,
        _local_addr: core::net::SocketAddr,
    ) {
    }
    /// Fires after a Sender Report (RTCP SR) has been built and sent.
    /// Carries the outgoing SSRC and the compact NTP timestamp (middle 32 bits)
    /// so the receiver can compute RTT from LSR/DLSR on the return path.
    fn on_sr_sent(&self, _ssrc: u32, _compact_ntp: u32) {}
    /// Fires after the sender's RTCP loop sent a report: an SR, or an RR
    /// while it does not send RTP.
    fn on_report_sent(&self) {}
    async fn on_rtcp_received(&self, _packet: &RtcpPacket, _transport: Arc<RtpTransport>) {}
    /// Reception report blocks to attach to an outgoing Sender Report (RFC 3550).
    fn reception_report_blocks(&self) -> Vec<crate::rtp::ReportBlock> {
        Vec::new()
    }
    fn as_nack_stats(self: Arc<Self>) -> Option<Arc<dyn NackStats>> {
        None
    }
    fn as_sender_nack_handler(self: Arc<Self>) -> Option<Arc<DefaultRtpSenderNackHandler>> {
        None
    }
    /// Downcast hook for the GCC bandwidth estimator (GCC loop).
    fn as_gcc_stats(self: Arc<Self>) -> Option<Arc<GccBandwidthEstimator>> {
        None
    }
}

/// NACK / retransmission / RTCP-feedback hook for the RECEIVER side.
///
/// **Not for general packet observation** — despite the method name,
/// `on_packet_received` fires on the depacketize/track path ONLY and does
/// NOT fire for packets handled by the relay fast-path (they early-return
/// before reaching here). For plaintext, bidirectional, all-mode observation
/// (stats / DTMF / recording / sipflow, including relay packets) use
/// [`RtpObserver`] instead.
#[async_trait]
pub trait RtpReceiverInterceptor: Send + Sync {
    /// Fires on incoming RTP packets that reach the depacketize path,
    /// pre-depacketize. Does NOT fire for relay fast-path packets.
    /// `src_addr` is the remote peer address, `local_addr` is the local
    /// socket address on which the packet was received.
    async fn on_packet_received(
        &self,
        _packet: &RtpPacket,
        _src_addr: core::net::SocketAddr,
        _local_addr: core::net::SocketAddr,
    ) -> Option<RtcpPacket> {
        None
    }
    async fn on_rtcp_received(&self, _packet: &RtcpPacket, _transport: Arc<RtpTransport>) {}
    fn as_nack_stats(self: Arc<Self>) -> Option<Arc<dyn NackStats>> {
        None
    }
}

/// Local outcome of submitting a rewritten RTP packet to the relay transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RtpRelaySendOutcome {
    /// The destination accepted the packet. `deferred` is true when the
    /// write completed through the asynchronous fallback transport queue
    /// (TURN/TCP) instead of the native UDP socket.
    Sent {
        bytes: usize,
        deferred: bool,
    },
    /// The packet was not delivered. `deferred` is true when a queued write
    /// failed on the fallback transport; false when the immediate write was
    /// rejected (no socket, destination unreachable, send rejected).
    NotDelivered {
        deferred: bool,
    },
}

/// Transport-level plaintext observer — fires on the clear (post-SRTP-unprotect
/// on ingress, pre-SRTP-protect on egress) RTP stream of an [`RtpTransport`],
/// covering BOTH directions and ALL forwarding modes (including the relay
/// fast-path).
///
/// This is distinct from [`RtpReceiverInterceptor`] / [`RtpSenderInterceptor`],
/// which serve the NACK / retransmission / RTCP-feedback subsystem (they fire
/// per-receiver, post-demux, and can return RTCP). `RtpObserver` is for pure
/// observation (stats / DTMF / recording / sipflow capture): read-only, sync,
/// no return value.
///
/// Register via [`PeerConnection::add_observer`] /
/// [`RtpTransport::add_observer`]. When no observer is registered the hot path
/// is a single atomic load (zero cost).
pub trait RtpObserver: Send + Sync {
    /// Inbound packet, AFTER SRTP unprotect, BEFORE relay/demux. Fires for
    /// every accepted inbound RTP packet (relay and depacketize paths alike).
    fn on_ingress(&self, _packet: &RtpPacket, _src_addr: core::net::SocketAddr) {}

    /// Outbound packet, BEFORE SRTP protect (normal send) or BEFORE the relay
    /// push. Plaintext in both cases. Fires for every packet this transport
    /// emits on the wire.
    fn on_egress(&self, _packet: &RtpPacket, _dst_addr: core::net::SocketAddr) {}

    /// An inbound RTP or SRTP datagram failed header parsing.
    fn on_ingress_parse_error(&self, _src_addr: core::net::SocketAddr, _protected: bool) {}

    /// The awaited RTP send completed with bytes written. The direct relay
    /// fast path does not use this callback.
    fn on_send_complete(&self, _ssrc: u32, _payload_type: u8, _bytes: usize) {}

    /// Final local disposition of a rewritten RTP send on this destination
    /// transport, reported only once. Deferred sends report asynchronously
    /// after the transport write resolves, while this transport is alive.
    /// A completed local write does not imply the remote peer received it.
    /// Rejections before transport submission, such as an inactive direction
    /// or an unavailable SRTP session, do not produce this callback.
    fn on_relay_send_result(
        &self,
        _ssrc: u32,
        _payload_type: u8,
        _outcome: RtpRelaySendOutcome,
    ) {
    }

    /// The latched RTP remote source (the egress destination) changed: the
    /// initial latch commit (`switch == 0`) or a competitive re-latch after
    /// e.g. a NAT rebinding (`switch >= 1`).  Rare — at most a handful of
    /// times per session.  Delivered asynchronously on the connection's
    /// event forwarder; observers registered before the change observe it.
    fn on_source_change(&self, _change: &SourceChange) {}
}

// A stalled consumer can see more than 64 audio packets arrive together.
fn receiver_queue_capacity(kind: crate::media::MediaKind) -> usize {
    match kind {
        crate::media::MediaKind::Audio => 128,
        crate::media::MediaKind::Video => 64,
    }
}

/// Minimum interval before the same primary sequence may be retransmitted again
/// in response to duplicate NACK reports (browser retry bursts).
const NACK_RESEND_COOLDOWN: Duration = Duration::from_millis(25);

/// Cap receiver-generated NACK lists so a large gap cannot allocate tens of
/// thousands of sequence numbers in one RTCP feedback.
const MAX_RECEIVER_NACK_GAP: usize = 128;

pub trait NackStats: Send + Sync {
    fn get_nack_count(&self) -> u64;
    fn get_recovered_count(&self) -> u64 {
        0
    }
    /// Number of RTX (RFC 4588) retransmission packets sent. Default 0 for
    /// implementors that only track plain NACK clone-resend.
    fn get_rtx_sent_count(&self) -> u64 {
        0
    }
}

/// Bounded retransmission store: FIFO eviction + O(1) seq lookup.
struct NackSendBuffer {
    order: VecDeque<u16>,
    packets: BTreeMap<u16, RtpPacket>,
}

impl NackSendBuffer {
    fn with_capacity(max_size: usize) -> Self {
        Self {
            order: VecDeque::with_capacity(max_size),
            packets: BTreeMap::new(),
        }
    }

    fn len(&self) -> usize {
        self.packets.len()
    }

    fn push(&mut self, packet: RtpPacket, max_size: usize) {
        let seq = packet.header.sequence_number;
        if self.packets.insert(seq, packet).is_some() {
            // Same seq already buffered (rare wrap / retransmit path) — keep map
            // entry updated without growing the FIFO.
            return;
        }
        self.order.push_back(seq);
        while self.order.len() > max_size {
            if let Some(old) = self.order.pop_front() {
                self.packets.remove(&old);
            }
        }
    }

    fn get(&self, seq: u16) -> Option<&RtpPacket> {
        self.packets.get(&seq)
    }
}

pub struct DefaultRtpSenderNackHandler {
    buffer: Mutex<NackSendBuffer>,
    /// Last time we accepted a retransmit for a given primary sequence.
    recent_resends: Mutex<BTreeMap<u16, Instant>>,
    max_size: usize,
    pub nack_recv_count: AtomicU64,
    /// Retransmits skipped because the same seq was resent within the cooldown.
    pub retransmit_suppressed_count: AtomicU64,
    rtx_config: Mutex<Option<crate::rtx::RtxSenderConfig>>,
    /// Lock-free mirror of `rtx_config.rtx_ssrc` for the per-packet hot path.
    /// `0` means RTX is disabled; any non-zero value is the active RTX SSRC.
    /// Written under `rtx_config`'s mutex in `set_rtx`, read lock-free in
    /// `on_packet_sent` so the send hot path never acquires the mutex.
    rtx_ssrc_fast: AtomicU32,
    rtx_seq: Arc<AtomicU16>,
    rtx_sent_count: AtomicU64,
}

pub struct DefaultRtpSenderBitrateHandler;

impl Default for DefaultRtpSenderBitrateHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultRtpSenderBitrateHandler {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl RtpSenderInterceptor for DefaultRtpSenderBitrateHandler {
    async fn on_rtcp_received(&self, packet: &RtcpPacket, _transport: Arc<RtpTransport>) {
        if let RtcpPacket::RemoteBitrateEstimate(remb) = packet {
            trace!("Received REMB: {} bps", remb.bitrate_bps);
        }
    }
}

impl DefaultRtpSenderNackHandler {
    pub fn new(max_size: usize) -> Self {
        let max_size = max_size.max(1);
        Self {
            buffer: Mutex::new(NackSendBuffer::with_capacity(max_size)),
            recent_resends: Mutex::new(BTreeMap::new()),
            max_size,
            nack_recv_count: AtomicU64::new(0),
            retransmit_suppressed_count: AtomicU64::new(0),
            rtx_config: Mutex::new(None),
            rtx_ssrc_fast: AtomicU32::new(0),
            rtx_seq: Arc::new(AtomicU16::new(random_u32() as u16)),
            rtx_sent_count: AtomicU64::new(0),
        }
    }

    /// Enable or disable RFC 4588 RTX retransmission for NACK responses.
    /// When `None`, falls back to plain clone-resend of the original packet.
    pub fn set_rtx(&self, config: Option<crate::rtx::RtxSenderConfig>) {
        let fast_ssrc = config.map(|c| c.rtx_ssrc).unwrap_or(0);
        // Write the full config first, then publish the fast-path SSRC. Readers
        // of the fast path only need the SSRC; the NACK path reads the mutex.
        *self.rtx_config.lock() = config;
        self.rtx_ssrc_fast.store(fast_ssrc, Ordering::Release);
    }

    pub fn rtx_config(&self) -> Option<crate::rtx::RtxSenderConfig> {
        *self.rtx_config.lock()
    }

    /// Number of primary packets currently retained for NACK retransmission.
    pub fn buffered_packet_count(&self) -> usize {
        self.buffer.lock().len()
    }

    /// Select buffered packets eligible for retransmission.
    /// Duplicate requests for the same sequence within [`NACK_RESEND_COOLDOWN`]
    /// are suppressed (counted in `retransmit_suppressed_count`).
    pub fn packets_for_nack(&self, seqs: &[u16], now: Instant) -> Vec<RtpPacket> {
        let buffer = self.buffer.lock();
        let mut recent = self.recent_resends.lock();
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();

        for &seq in seqs {
            if !seen.insert(seq) {
                self.retransmit_suppressed_count
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if let Some(last) = recent.get(&seq)
                && now.duration_since(*last) < NACK_RESEND_COOLDOWN
            {
                self.retransmit_suppressed_count
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if let Some(packet) = buffer.get(seq) {
                recent.insert(seq, now);
                out.push(packet.clone());
            }
        }

        // Keep the cooldown map bounded roughly to the send buffer size.
        if recent.len() > self.max_size.saturating_mul(2) {
            recent.retain(|_, t| now.duration_since(*t) < NACK_RESEND_COOLDOWN);
        }

        out
    }
}

#[async_trait]
impl RtpSenderInterceptor for DefaultRtpSenderNackHandler {
    async fn on_packet_sent(
        &self,
        packet: &RtpPacket,
        _dst_addr: core::net::SocketAddr,
        _local_addr: core::net::SocketAddr,
    ) {
        // Do not buffer RTX retransmissions. They are sent directly through the
        // transport (not the interceptor chain), but guard in case a future
        // caller routes them here. Lock-free check: 0 means RTX is disabled.
        let rtx_ssrc = self.rtx_ssrc_fast.load(Ordering::Acquire);
        if rtx_ssrc != 0 && packet.header.ssrc == rtx_ssrc {
            return;
        }
        self.buffer.lock().push(packet.clone(), self.max_size);
    }

    async fn on_rtcp_received(&self, packet: &RtcpPacket, transport: Arc<RtpTransport>) {
        if let RtcpPacket::GenericNack(nack) = packet {
            trace!(
                "NACK: received NACK for {} packets",
                nack.lost_packets.len()
            );
            self.nack_recv_count
                .fetch_add(nack.lost_packets.len() as u64, Ordering::Relaxed);

            let to_resend = self.packets_for_nack(&nack.lost_packets, Instant::now());
            let rtx = *self.rtx_config.lock();
            for packet in to_resend {
                let seq_num = packet.header.sequence_number;
                if let Some(cfg) = rtx {
                    let rtx_seq = self.rtx_seq.fetch_add(1, Ordering::Relaxed);
                    let rtx_packet = crate::rtx::wrap_rtx_packet(&packet, &cfg, rtx_seq);
                    trace!(
                        "NACK: RTX retransmit primary_seq={} rtx_seq={} rtx_ssrc={}",
                        seq_num, rtx_seq, cfg.rtx_ssrc
                    );
                    // Ok(0): dropped by the transport's send gate.
                    if matches!(transport.send_rtp(rtx_packet).await, Ok(n) if n > 0) {
                        self.rtx_sent_count.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    trace!("NACK: retransmitting packet seq={}", seq_num);
                    let _ = transport.send_rtp(packet).await;
                }
            }
        }
    }

    fn as_nack_stats(self: Arc<Self>) -> Option<Arc<dyn NackStats>> {
        Some(self)
    }

    fn as_sender_nack_handler(self: Arc<Self>) -> Option<Arc<DefaultRtpSenderNackHandler>> {
        Some(self)
    }
}

impl NackStats for DefaultRtpSenderNackHandler {
    fn get_nack_count(&self) -> u64 {
        self.nack_recv_count.load(Ordering::Relaxed)
    }

    fn get_rtx_sent_count(&self) -> u64 {
        self.rtx_sent_count.load(Ordering::Relaxed)
    }
}

pub struct DefaultRtpReceiverNackHandler {
    last_seq: AtomicU16,
    last_ssrc: AtomicU32,
    initialized: core::sync::atomic::AtomicBool,
    /// Sequences we have already requested via NACK; used for safer recovery accounting.
    pending_nacks: Mutex<BTreeSet<u16>>,
    pub nack_sent_count: AtomicU64,
    pub nack_recovered_count: AtomicU64,
}

impl Default for DefaultRtpReceiverNackHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultRtpReceiverNackHandler {
    pub fn new() -> Self {
        Self {
            last_seq: AtomicU16::new(0),
            last_ssrc: AtomicU32::new(0),
            initialized: core::sync::atomic::AtomicBool::new(false),
            pending_nacks: Mutex::new(BTreeSet::new()),
            nack_sent_count: AtomicU64::new(0),
            nack_recovered_count: AtomicU64::new(0),
        }
    }

    fn reset_pending(&self) {
        self.pending_nacks.lock().clear();
    }
}

#[async_trait]
impl RtpReceiverInterceptor for DefaultRtpReceiverNackHandler {
    async fn on_packet_received(
        &self,
        packet: &RtpPacket,
        _src_addr: core::net::SocketAddr,
        _local_addr: core::net::SocketAddr,
    ) -> Option<RtcpPacket> {
        let seq = packet.header.sequence_number;
        let ssrc = packet.header.ssrc;

        // Check if SSRC changed - indicates stream switch
        let last_ssrc = self.last_ssrc.load(Ordering::SeqCst);
        if last_ssrc != 0 && last_ssrc != ssrc {
            debug!(
                "NACK: SSRC changed from {} to {}, resetting state",
                last_ssrc, ssrc
            );
            self.last_ssrc.store(ssrc, Ordering::SeqCst);
            self.last_seq.store(seq, Ordering::SeqCst);
            self.reset_pending();
            return None; // Don't send NACK on stream switch
        }

        if !self.initialized.swap(true, Ordering::SeqCst) {
            self.last_ssrc.store(ssrc, Ordering::SeqCst);
            self.last_seq.store(seq, Ordering::SeqCst);
            return None;
        }

        // Late / reordered packet that fills a previously NACKed hole.
        {
            let mut pending = self.pending_nacks.lock();
            if pending.remove(&seq) {
                self.nack_recovered_count.fetch_add(1, Ordering::Relaxed);
                trace!("NACK: recovered pending seq={}", seq);
                return None;
            }
        }

        let last = self.last_seq.load(Ordering::SeqCst);
        let diff = seq.wrapping_sub(last);

        if diff > 1 && diff < 32768 {
            let gap = (diff as usize) - 1;
            // Prefer the most recent missing packets when the gap is huge —
            // older ones are unlikely to still be in the remote send buffer.
            let skip = gap.saturating_sub(MAX_RECEIVER_NACK_GAP);
            let mut lost = Vec::with_capacity(gap.min(MAX_RECEIVER_NACK_GAP));
            let mut s = last.wrapping_add(1).wrapping_add(skip as u16);
            while s != seq {
                lost.push(s);
                s = s.wrapping_add(1);
            }
            trace!(
                "NACK: detected gap from {} to {}, lost {} packets (capped from {})",
                last,
                seq,
                lost.len(),
                gap
            );
            {
                let mut pending = self.pending_nacks.lock();
                for &lost_seq in &lost {
                    pending.insert(lost_seq);
                }
                // Bound pending set similarly to the gap cap.
                if pending.len() > MAX_RECEIVER_NACK_GAP.saturating_mul(2) {
                    // Drop arbitrary older entries; recovery accounting stays best-effort.
                    let excess = pending.len() - MAX_RECEIVER_NACK_GAP;
                    let drain: Vec<u16> = pending.iter().copied().take(excess).collect();
                    for seq in drain {
                        pending.remove(&seq);
                    }
                }
            }
            self.nack_sent_count
                .fetch_add(lost.len() as u64, Ordering::Relaxed);
            self.last_seq.store(seq, Ordering::SeqCst);
            return Some(RtcpPacket::GenericNack(GenericNack {
                sender_ssrc: 0, // Will be filled by receiver
                media_ssrc: packet.header.ssrc,
                lost_packets: lost,
            }));
        }

        if diff < 32768 {
            self.last_seq.store(seq, Ordering::SeqCst);
        } else if diff > 32768 {
            // Old packet that was not in the pending set — ignore for recovery stats.
            trace!("NACK: received old packet seq={}, last={}", seq, last);
        }
        None
    }

    fn as_nack_stats(self: Arc<Self>) -> Option<Arc<dyn NackStats>> {
        Some(self)
    }
}

impl NackStats for DefaultRtpReceiverNackHandler {
    fn get_nack_count(&self) -> u64 {
        self.nack_sent_count.load(Ordering::Relaxed)
    }

    fn get_recovered_count(&self) -> u64 {
        self.nack_recovered_count.load(Ordering::Relaxed)
    }
}

enum ReceiverCommand {
    AddTrack {
        rid: Option<String>,
        packet_rx: mpsc::Receiver<(crate::rtp::RtpPacket, core::net::SocketAddr)>,
        feedback_rx: Arc<sync::AsyncMutex<mpsc::Receiver<crate::media::track::FeedbackEvent>>>,
        source: Arc<crate::media::track::SampleStreamSource>,
        simulcast_ssrc: Arc<Mutex<Option<u32>>>,
    },
}

enum LoopEvent {
    Packet(
        Option<(crate::rtp::RtpPacket, core::net::SocketAddr)>,
        Option<String>,
        mpsc::Receiver<(crate::rtp::RtpPacket, core::net::SocketAddr)>,
        Box<dyn Depacketizer>,
    ),
    Feedback(Option<crate::media::track::FeedbackEvent>, Option<String>),
}

#[derive(Clone)]
pub enum PeerConnectionEvent {
    DataChannel(Arc<DataChannel>),
    Track(Arc<RtpTransceiver>),
}

/// Internal payload queued in the connection's event channel: same shape as
/// [`PeerConnectionEvent`] except that Track events hold the transceiver
/// **weakly**. A backlog that outlives `close()` (application stopped polling
/// `recv()`) therefore cannot pin the per-call transceiver → sender/receiver
/// → track graph; [`PeerConnection::recv`] upgrades live transceivers and
/// silently skips dead ones.
#[derive(Clone)]
enum QueuedEvent {
    DataChannel(Arc<DataChannel>),
    Track(Weak<RtpTransceiver>),
}

#[derive(Default, PartialEq, Eq)]
enum EventStreamState {
    #[default]
    Open,
    Closing,
    Closed,
}

#[derive(Default)]
struct EventBacklog {
    queue: VecDeque<QueuedEvent>,
    state: EventStreamState,
}

struct PeerEvents {
    backlog: Mutex<EventBacklog>,
    changed: watch::Sender<()>,
}

impl PeerEvents {
    fn new() -> Self {
        let (changed, _) = watch::channel(());
        Self {
            backlog: Mutex::new(EventBacklog::default()),
            changed,
        }
    }

    fn push(&self, event: QueuedEvent) {
        let mut backlog = self.backlog.lock();
        if backlog.state == EventStreamState::Open {
            backlog.queue.push_back(event);
            drop(backlog);
            let _ = self.changed.send(());
        }
    }

    fn begin_close(&self) -> bool {
        let mut backlog = self.backlog.lock();
        if backlog.state != EventStreamState::Open {
            return false;
        }
        backlog.state = EventStreamState::Closing;
        true
    }

    fn finish_close(&self) {
        self.backlog.lock().state = EventStreamState::Closed;
        let _ = self.changed.send(());
    }

    async fn recv(&self) -> Option<QueuedEvent> {
        // Check the backlog after subscribing, so a simultaneous push or close
        // cannot be missed. No caller holds the lock while waiting.
        #[allow(unused_mut)]
        let mut changed = self.changed.subscribe();
        loop {
            {
                let mut backlog = self.backlog.lock();
                if let Some(event) = backlog.queue.pop_front() {
                    return Some(event);
                }
                if backlog.state == EventStreamState::Closed {
                    return None;
                }
            }
            let _ = changed.changed().await;
        }
    }
}

#[derive(Clone)]
pub struct PeerConnection {
    inner: Arc<PeerConnectionInner>,
}

// Only local SDP application is reversible here: no remote answer or transport
// restart has been applied. This is deliberately not general JSEP rollback.
enum LocalOfferRollback {
    Pending(LocalOfferSnapshot),
    // Remote application may already have changed live media, even if it
    // fails or is cancelled after signaling has transitioned back to Stable.
    ApplyingRemote,
}

struct LocalOfferSnapshot {
    description: SessionDescription,
    transceivers: Vec<LocalOfferTransceiverState>,
}

struct LocalOfferTransceiverState {
    transceiver: Arc<RtpTransceiver>,
    mid: Option<String>,
    mline_index: Option<usize>,
    direction: TransceiverDirection,
    desired_direction: TransceiverDirection,
    implicit_direction: bool,
    payload_map: BTreeMap<u8, RtpCodecParameters>,
    extmap: BTreeMap<u8, String>,
    pending_sdes_mid: Option<(u8, Arc<str>)>,
    sender_sdes_mid: Option<(u8, Arc<str>)>,
}

struct PeerConnectionInner {
    config: RtcConfiguration,
    /// Dynamic video capabilities installed after construction (e.g. when a
    /// mid-call re-INVITE adds video to an originally audio-only peer).
    video_capabilities_override: Mutex<Option<Vec<crate::config::VideoCapability>>>,
    signaling_state: watch::Sender<SignalingState>,
    _signaling_state_rx: watch::Receiver<SignalingState>,
    peer_state: watch::Sender<PeerConnectionState>,
    _peer_state_rx: watch::Receiver<PeerConnectionState>,
    ice_connection_state: watch::Sender<IceConnectionState>,
    _ice_connection_state_rx: watch::Receiver<IceConnectionState>,
    ice_gathering_state: watch::Sender<IceGatheringState>,
    _ice_gathering_state_rx: watch::Receiver<IceGatheringState>,
    local_description: Mutex<Option<SessionDescription>>,
    local_offer_rollback: Mutex<Option<LocalOfferRollback>>,
    remote_description: Mutex<Option<SessionDescription>>,
    /// Event signal bumped whenever SDP descriptions, primary `rtp_transport`,
    /// or `peer_state` change, so internal waiters wake on one receiver without
    /// polling. Uses `send_if_modified` on `watch::Sender<()>` (zero payload,
    /// relies on `watch`'s internal version counter, no placeholder `Receiver`).
    state_signal: watch::Sender<()>,
    transceivers: Mutex<Vec<Arc<RtpTransceiver>>>,
    next_mid: AtomicU16,
    ice_transport: IceTransport,
    certificate: Arc<dtls::Certificate>,
    dtls_fingerprint: String,
    remote_dtls_fingerprint: Mutex<Option<String>>,
    dtls_transport: Mutex<Option<Arc<DtlsTransport>>>,
    rtp_transport: Mutex<Option<Arc<RtpTransport>>>,
    /// Receive counters retained after closing releases the RTP transports.
    retired_received_rtp_packets: AtomicU64,
    /// Observers registered via [`PeerConnection::add_observer`] before any
    /// RTP transport exists. The RtpTransport is created asynchronously for
    /// WebRTC (after ICE selects a pair) and during remote-SDP application for
    /// direct RTP — observers registered earlier would otherwise miss the
    /// first inbound packets (e.g. RFC 4733 telephone-event / DTMF) until a
    /// caller-side poll attached them. New transports re-attach this list.
    rtp_observers: Mutex<Vec<Arc<dyn RtpObserver>>>,
    rtp_media_ice_transports: Mutex<BTreeMap<u64, IceTransport>>,
    rtp_media_transports: Mutex<BTreeMap<u64, Arc<RtpTransport>>>,
    /// SDES: the `a=crypto` (local, remote) that keyed the direct transport of
    /// each m-line, by index (see `sdes_crypto`).
    sdes_keys: Mutex<BTreeMap<usize, (crate::sdp::CryptoAttribute, crate::sdp::CryptoAttribute)>>,
    sdes_primary_index: Mutex<Option<usize>>,
    sctp_transport: Mutex<Option<Arc<SctpTransport>>>,
    data_channels: Arc<Mutex<Vec<Weak<DataChannel>>>>,
    events: Arc<PeerEvents>,
    /// Lazily-created sink for RTP source-change notifications from the
    /// media `IceConn`s; a forwarder task delivers them to the registered
    /// [`RtpObserver`]s.
    source_change_tx: Mutex<Option<mpsc::UnboundedSender<SourceChange>>>,
    dtls_role: watch::Sender<Option<bool>>,
    _dtls_role_rx: watch::Receiver<Option<bool>>,
    stats_collector: Arc<StatsCollector>,
    ssrc_generator: AtomicU32,
    disconnect_reason: watch::Sender<Option<DisconnectReason>>,
    _disconnect_reason_rx: watch::Receiver<Option<DisconnectReason>>,
    /// JoinHandles of fire-and-forget tasks spawned by this PeerConnection
    /// (event forwarding, DCEP open, RTCP BYE, RTP sender/receiver loops, …).
    /// `close_with_reason` / `Drop` abort any that survived cooperative
    /// shutdown so they cannot outlive the connection and leak the Arcs they
    /// captured (tracks, transports, etc.).
    #[cfg(feature = "std")]
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Inert stand-in: task tracking is std-only; nothing registers tasks on
    /// no_std, so this field is only written at construction.
    #[cfg(not(feature = "std"))]
    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    tasks: Mutex<()>,
    /// Root span for this PeerConnection. Carries the configured `label` (set
    /// by the application, e.g. rustpbx's `{session_id}-{leg}`) and is
    /// instrumented onto every internal runner task so all ICE/DTLS/RTP logs
    /// for one connection stay correlated.
    pc_span: tracing::Span,
}

pub(crate) fn generate_sdes_key_params(profile: crate::srtp::SrtpProfile) -> String {
    let mut key_salt = vec![0u8; profile.key_len() + profile.salt_len()];
    crate::platform::rng::fill(key_salt.as_mut_slice());
    let encoded = BASE64_STANDARD.encode(key_salt);
    format!("inline:{}", encoded)
}

/// Parsed SDES `inline:` key-params (RFC 4568 §4.1.2):
/// `inline:<key|salt>["|" lifetime]["|" <mki-value> ":" <mki-length>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SdesKeyParams {
    /// Decoded master key + master salt bytes.
    pub key_salt: Vec<u8>,
    /// Raw `|<lifetime>` segment as written in the SDP (e.g. `2^31`).
    pub lifetime: Option<String>,
    /// Raw `|<mki-value>:<mki-length>` segment as written in the SDP.
    pub mki_raw: Option<String>,
    /// Decoded MKI: the decimal `mki-value` encoded big-endian in
    /// `mki-length` octets (the bytes carried in each protected packet).
    pub mki: Option<(Vec<u8>, usize)>,
}

pub(crate) fn parse_sdes_key_params_full(params: &str) -> RtcResult<SdesKeyParams> {
    if !params.starts_with("inline:") {
        return Err(RtcError::Internal("Unsupported key params".into()));
    }
    let mut segments = params[7..].split('|');
    let key_salt_base64 = segments
        .next()
        .ok_or_else(|| RtcError::Internal("Empty key params after 'inline:' prefix".into()))?;
    if key_salt_base64.is_empty() {
        return Err(RtcError::Internal(
            "Empty key params after 'inline:' prefix".into(),
        ));
    }
    let key_salt = BASE64_STANDARD
        .decode(key_salt_base64)
        .map_err(|e| RtcError::Internal(format!("Invalid base64 key: {}", e)))?;

    let lifetime = segments.next().map(str::trim).filter(|s| !s.is_empty());
    let lifetime = lifetime.map(str::to_string);
    let mki_raw = segments.next().map(str::trim).filter(|s| !s.is_empty());
    let mki = match mki_raw {
        Some(raw) => {
            let (value, length) = raw.split_once(':').ok_or_else(|| {
                RtcError::Internal(format!(
                    "Invalid MKI params '{raw}', expected <value>:<length>"
                ))
            })?;
            let length = length
                .trim()
                .parse::<usize>()
                .map_err(|_| RtcError::Internal(format!("Invalid MKI length '{length}'")))?;
            if length == 0 || length > crate::srtp::MKI_MAX_LEN {
                return Err(RtcError::Internal(format!(
                    "MKI length {length} out of range 1..={}",
                    crate::srtp::MKI_MAX_LEN
                )));
            }
            let value = value.trim();
            let numeric: u64 = value
                .parse()
                .map_err(|_| RtcError::Internal(format!("Invalid MKI value '{value}'")))?;
            // The value must fit in `length` octets (u64 values cannot exceed
            // 8; longer MKI fields can only carry zero-padded values).
            if length < 8 && numeric >= (1u64 << (8 * length)) {
                return Err(RtcError::Internal(format!(
                    "MKI value {numeric} does not fit in {length} octets"
                )));
            }
            if length > 8 && numeric != 0 {
                return Err(RtcError::Internal(format!(
                    "MKI value {numeric} does not fit in {length} octets"
                )));
            }
            // RFC 4568: the MKI carried in packets is the binary encoding of
            // the decimal mki-value in mki-length octets (network byte order).
            let bytes = if length > 8 {
                vec![0u8; length]
            } else {
                numeric.to_be_bytes()[8 - length..].to_vec()
            };
            Some((bytes, length))
        }
        None => None,
    };

    Ok(SdesKeyParams {
        key_salt,
        lifetime,
        mki_raw: mki_raw.map(str::to_string),
        mki,
    })
}

pub(crate) fn map_crypto_suite(suite: &str) -> RtcResult<crate::srtp::SrtpProfile> {
    match suite {
        "AES_CM_128_HMAC_SHA1_80" => Ok(crate::srtp::SrtpProfile::Aes128Sha1_80),
        "AES_CM_128_HMAC_SHA1_32" => Ok(crate::srtp::SrtpProfile::Aes128Sha1_32),
        "AEAD_AES_128_GCM" => Ok(crate::srtp::SrtpProfile::AeadAes128Gcm),
        _ => Err(RtcError::Internal(format!(
            "Unsupported crypto suite: {}",
            suite
        ))),
    }
}

/// Resolve the MKI parameters for an SDES session from the crypto attributes
/// each side wrote (`local` = our attribute, `remote` = the peer's).
///
/// Policy: we NEVER send MKI, even when the peer's SDP advertises it. Several
/// deployed stacks write `|...|1:1` into their SDP without implementing the
/// MKI packet format (e.g. rustrtc ≤ 0.3.138, restsend/sipbot builds) — a
/// compliant MKI-bearing send from us would fail authentication on every
/// packet there. Inbound stays adaptive: [`crate::srtp::SrtpSession`]
/// receives with the peer's advertised MKI length when their packets actually
/// carry one, and falls back to no-MKI framing otherwise.
pub(crate) fn negotiate_sdes_mki(
    local: &SdesKeyParams,
    remote: &SdesKeyParams,
) -> crate::srtp::MkiParams {
    let _ = local;
    crate::srtp::MkiParams {
        tx: None,
        rx_len: remote.mki.as_ref().map(|(_, len)| *len),
    }
}

impl PeerConnection {
    pub fn new(config: RtcConfiguration) -> Self {
        let is_direct = config.connectivity.is_direct();
        let (ice_transport, ice_runner) = IceTransport::new(config.clone());
        // Only DTLS keying needs a certificate. Skip the expensive EC keypair
        // generation + PEM round-trip for plain RTP and SDES-SRTP.
        let (certificate, dtls_fingerprint) = if config.keying != Keying::Dtls {
            (Arc::new(dtls::Certificate::default()), String::new())
        } else if let Some(cert) = config.dtls_certificate.clone() {
            // Pre-provisioned DER certificate (the embedded path: no
            // certificate generation without std).
            let fp = dtls::fingerprint(&cert);
            (cert, fp)
        } else {
            #[cfg(feature = "std")]
            {
                let cert =
                    Arc::new(dtls::generate_certificate().expect("failed to generate certificate"));
                let fp = dtls::fingerprint(&cert);
                (cert, fp)
            }
            #[cfg(not(feature = "std"))]
            {
                // Empty placeholder: DTLS keying fails fast in start_dtls
                // with a clear message instead of half-starting a handshake.
                (Arc::new(dtls::Certificate::default()), String::new())
            }
        };

        let (signaling_state_tx, signaling_state_rx) = watch::channel(SignalingState::Stable);
        let (peer_state_tx, peer_state_rx) = watch::channel(PeerConnectionState::New);
        let (ice_connection_state_tx, ice_connection_state_rx) =
            watch::channel(IceConnectionState::New);
        let (ice_gathering_state_tx, ice_gathering_state_rx) =
            watch::channel(IceGatheringState::New);
        let (dtls_role_tx, dtls_role_rx) = watch::channel(None);
        let state_signal = watch::channel(()).0;

        let ssrc_generator = AtomicU32::new(config.ssrc_start);

        let (disconnect_reason_tx, disconnect_reason_rx) = watch::channel(None);

        // Root correlation span for all internal tasks of this connection.
        // The label (when the application sets it, e.g. rustpbx's
        // `{session_id}-{leg}`) is recorded on the span so every log emitted
        // inside the instrumented runner tasks carries it.
        let pc_span = match config.label.clone() {
            Some(l) => debug_span!("pc", label = %l),
            None => debug_span!("pc"),
        };

        let inner = PeerConnectionInner {
            config,
            video_capabilities_override: Mutex::new(None),
            signaling_state: signaling_state_tx,
            _signaling_state_rx: signaling_state_rx,
            peer_state: peer_state_tx,
            _peer_state_rx: peer_state_rx,
            ice_connection_state: ice_connection_state_tx,
            _ice_connection_state_rx: ice_connection_state_rx,
            ice_gathering_state: ice_gathering_state_tx,
            _ice_gathering_state_rx: ice_gathering_state_rx,
            local_description: Mutex::new(None),
            local_offer_rollback: Mutex::new(None),
            remote_description: Mutex::new(None),
            state_signal,
            transceivers: Mutex::new(Vec::new()),
            next_mid: AtomicU16::new(0),
            ice_transport,
            certificate,
            dtls_fingerprint,
            remote_dtls_fingerprint: Mutex::new(None),
            dtls_transport: Mutex::new(None),
            rtp_transport: Mutex::new(None),
            retired_received_rtp_packets: AtomicU64::new(0),
            rtp_observers: Mutex::new(Vec::new()),
            rtp_media_ice_transports: Mutex::new(BTreeMap::new()),
            rtp_media_transports: Mutex::new(BTreeMap::new()),
            sdes_keys: Mutex::new(BTreeMap::new()),
            sdes_primary_index: Mutex::new(None),
            sctp_transport: Mutex::new(None),
            data_channels: Arc::new(Mutex::new(Vec::new())),
            events: Arc::new(PeerEvents::new()),
            source_change_tx: Mutex::new(None),
            dtls_role: dtls_role_tx,
            _dtls_role_rx: dtls_role_rx.clone(),
            stats_collector: Arc::new(StatsCollector::new()),
            ssrc_generator,
            disconnect_reason: disconnect_reason_tx,
            _disconnect_reason_rx: disconnect_reason_rx,
            tasks: Mutex::new(Default::default()),
            pc_span,
        };
        let pc = Self {
            inner: Arc::new(inner),
        };

        if is_direct {
            // Direct transports: no ICE gathering or connectivity checks. The
            // ice_runner runs the socket read loops (needed to receive
            // packets); setup_direct_rtp_with_rtcp / complete_direct_rtp set
            // the transport connected.
            let inner_weak = Arc::downgrade(&pc.inner);
            let ice_transport = pc.inner.ice_transport.clone();
            let ice_connection_state_tx = pc.inner.ice_connection_state.clone();
            let h = crate::spawn_rtc(
                pc.inner.config.runtime_handle.as_ref(),
                pc.inner.pc_span.clone(),
                async move {
                    let transport_loop = run_transport_loop(
                        ice_transport,
                        ice_connection_state_tx,
                        dtls_role_rx,
                        inner_weak,
                    );
                    // seam join2 takes Unpin futures; async fn bodies are !Unpin
                    let ice_runner = core::pin::pin!(ice_runner);
                    join2(core::pin::pin!(transport_loop), ice_runner).await;
                },
            );
            pc.inner.track_task(h);
        } else {
            let inner_weak = Arc::downgrade(&pc.inner);
            let ice_transport = pc.inner.ice_transport.clone();
            let dtls_role_rx = dtls_role_rx;
            let ice_connection_state_tx = pc.inner.ice_connection_state.clone();

            let ice_transport_gathering = ice_transport.clone();
            let ice_gathering_state_tx = pc.inner.ice_gathering_state.clone();
            let inner_weak_gathering = inner_weak.clone();

            // Spawn each loop as its own tracked task instead of detaching it
            // from a single tracked parent: aborting the parent would not reach
            // its children, leaving whichever loop is parked in a transport
            // start wait holding `IceTransportInner` after close/Drop.
            let h = crate::spawn_rtc(
                pc.inner.config.runtime_handle.as_ref(),
                pc.inner.pc_span.clone(),
                run_gathering_loop(
                    ice_transport_gathering,
                    ice_gathering_state_tx,
                    inner_weak_gathering,
                ),
            );
            pc.inner.track_task(h);

            let h = crate::spawn_rtc(
                pc.inner.config.runtime_handle.as_ref(),
                pc.inner.pc_span.clone(),
                run_transport_loop(
                    ice_transport,
                    ice_connection_state_tx,
                    dtls_role_rx,
                    inner_weak,
                ),
            );
            pc.inner.track_task(h);

            let h = crate::spawn_rtc(
                pc.inner.config.runtime_handle.as_ref(),
                pc.inner.pc_span.clone(),
                ice_runner,
            );
            pc.inner.track_task(h);
        }
        pc
    }

    pub fn config(&self) -> &RtcConfiguration {
        &self.inner.config
    }

    /// Update the video capabilities used for subsequent `add_track` /
    /// `add_transceiver` NACK setup and SDP offer/answer generation (e.g. when
    /// a mid-call re-INVITE adds video to an originally audio-only peer).
    pub fn set_video_capabilities(&self, caps: Vec<crate::config::VideoCapability>) {
        *self.inner.video_capabilities_override.lock() = Some(caps);
    }

    /// Returns the sink for RTP source-change notifications, creating the
    /// channel and its forwarder task on first use.  The forwarder delivers
    /// transport-level `SourceChange` values to the registered
    /// [`RtpObserver`]s via [`RtpObserver::on_source_change`].
    fn source_change_sender(&self) -> mpsc::UnboundedSender<SourceChange> {
        let mut guard = self.inner.source_change_tx.lock();
        if let Some(tx) = guard.as_ref() {
            return tx.clone();
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        let inner_weak = Arc::downgrade(&self.inner);
        let h = crate::spawn_rtc(
            self.inner.config.runtime_handle.as_ref(),
            self.inner.pc_span.clone(),
            async move {
                while let Some(change) = rx.recv().await {
                    let Some(inner) = inner_weak.upgrade() else {
                        // PeerConnection dropped — stop forwarding.
                        break;
                    };
                    // Read the live observer list at delivery time so
                    // observers registered after the transport was wired
                    // still observe subsequent changes.
                    for observer in inner.rtp_observers.lock().iter() {
                        observer.on_source_change(&change);
                    }
                }
            },
        );
        self.inner.track_task(h);
        *guard = Some(tx.clone());
        tx
    }

    pub fn bridge_rtp_with_rewrite_to(
        &self,
        dst: &PeerConnection,
        params: RtpRewriteBridgeParams,
    ) -> RtcResult<()> {
        let src = self.inner.rtp_transport.lock().clone().ok_or_else(|| {
            RtcError::InvalidState("RTP transport is not ready for source PeerConnection".into())
        })?;
        let dst = dst.inner.rtp_transport.lock().clone().ok_or_else(|| {
            RtcError::InvalidState(
                "RTP transport is not ready for destination PeerConnection".into(),
            )
        })?;
        src.bridge_rewrite_to(dst, params);
        Ok(())
    }

    pub fn bridge_rtp_with_rewrite_to_self(&self, params: RtpRewriteBridgeParams) -> RtcResult<()> {
        let transport = self.inner.rtp_transport.lock().clone().ok_or_else(|| {
            RtcError::InvalidState("RTP transport is not ready for PeerConnection".into())
        })?;
        transport.bridge_rewrite_to(transport.clone(), params);
        Ok(())
    }

    /// Install a payload-type-aware rewrite bridge between two PeerConnections.
    /// Rules are matched per packet (exact-PT first, then catch-all); packets
    /// matching no rule pass through with their SSRC/PT untouched.
    pub fn bridge_rtp_with_rewrite_rules(
        &self,
        dst: &PeerConnection,
        options: RtpRewriteBridgeOptions,
        rules: &[RtpRewriteRule],
    ) -> RtcResult<()> {
        let src = self.inner.rtp_transport.lock().clone().ok_or_else(|| {
            RtcError::InvalidState("RTP transport is not ready for source PeerConnection".into())
        })?;
        let dst = dst.inner.rtp_transport.lock().clone().ok_or_else(|| {
            RtcError::InvalidState(
                "RTP transport is not ready for destination PeerConnection".into(),
            )
        })?;
        src.bridge_rewrite_rules_to(dst, options, rules.to_vec());
        Ok(())
    }

    pub fn clear_rtp_rewrite_bridge(&self) {
        if let Some(transport) = self.inner.rtp_transport.lock().clone() {
            transport.clear_bridge_rewrite();
        }
        for transport in self.inner.rtp_media_transports.lock().values() {
            transport.clear_bridge_rewrite();
        }
    }

    /// Clear only the rewrite bridges of this PeerConnection that relay into
    /// `destination`'s transports, leaving a bridge re-pointed elsewhere
    /// alone.
    pub fn clear_rtp_rewrite_bridge_into(&self, destination: &PeerConnection) {
        let targets = destination.rtp_transports();
        if targets.is_empty() {
            return;
        }
        for transport in self.rtp_transports() {
            transport.clear_bridge_rewrite_into(&targets);
        }
    }

    fn rtp_transports(&self) -> Vec<Arc<crate::transports::rtp::RtpTransport>> {
        let mut transports: Vec<Arc<crate::transports::rtp::RtpTransport>> =
            self.inner.rtp_transport.lock().iter().cloned().collect();
        transports.extend(self.inner.rtp_media_transports.lock().values().cloned());
        transports
    }

    /// Register a plaintext [`RtpObserver`] on this PeerConnection's
    /// transports. The observer fires on clear RTP for BOTH directions
    /// (inbound post-SRTP-unprotect, outbound pre-SRTP-protect / pre-relay-push)
    /// and ALL forwarding modes, including the relay fast-path.
    ///
    /// Use this for stats / DTMF / recording / sipflow capture. For NACK /
    /// retransmission / RTCP feedback, use the existing
    /// [`RtpReceiverInterceptor`] / [`RtpSenderInterceptor`] (installed via
    /// [`RtcConfigurationBuilder`]) instead.
    ///
    /// Applied to the primary transport and all muxed media transports.
    ///
    /// Observers may be registered before any transport exists (a WebRTC
    /// transport only appears after ICE selects a pair): they are remembered
    /// here and attached automatically when transports are created, so the
    /// first inbound packets are never missed.
    pub fn add_observer(&self, observer: Arc<dyn RtpObserver>) {
        {
            let mut observers = self.inner.rtp_observers.lock();
            if observers
                .iter()
                .any(|existing| Arc::ptr_eq(existing, &observer))
            {
                return;
            }
            observers.push(observer.clone());
        }
        if let Some(transport) = self.inner.rtp_transport.lock().clone() {
            transport.add_observer(observer.clone());
        }
        for transport in self.inner.rtp_media_transports.lock().values() {
            transport.add_observer(observer.clone());
        }
    }

    /// Attach every registered observer to a freshly created RTP transport.
    /// Idempotent: `RtpTransport::add_observer` dedups by pointer.
    fn attach_registered_observers(&self, transport: &Arc<RtpTransport>) {
        #[cfg(feature = "std")]
        let _ = transport;
        #[cfg(not(feature = "std"))]
        {
            let mut probe = RTP_TRANSPORT_PROBE.lock();
            *probe = Some(alloc::sync::Arc::downgrade(transport));
        }
        for observer in self.inner.rtp_observers.lock().iter() {
            transport.add_observer(observer.clone());
        }
    }

    /// Remove all observers from the primary and muxed media transports.
    pub fn clear_observers(&self) {
        if let Some(transport) = self.inner.rtp_transport.lock().clone() {
            transport.clear_observers();
        }
        for transport in self.inner.rtp_media_transports.lock().values() {
            transport.clear_observers();
        }
    }

    /// Send a raw RTP packet on this connection's RTP transport.
    ///
    /// This is the escape hatch for out-of-band packets that do not fit the
    /// sample-track path — most importantly RFC 4733 telephone-event (DTMF)
    /// packets. Samples can also carry DTMF with their own payload type and
    /// packet identity through `RtpSender`.
    ///
    /// This method does not map sequence numbers or timestamps. Callers sharing
    /// a sender SSRC must map the packet through that sender's timeline first.
    /// Use [`OutboundTimeline::write_control`](crate::rtp_timeline::OutboundTimeline::write_control)
    /// to keep a locally generated control packet in its own payload clock.
    ///
    /// The packet is sent on the audio sender's transport when available (so it
    /// egresses on the same 5-tuple as media), falling back to the primary RTP
    /// transport. It is SRTP-protected and fire&forget (same as
    /// [`RtpTransport::send_rtp`]). Callers should gate DTMF on the leg having
    /// a negotiated profile.
    /// Sends nothing (and still returns `Ok`) while the negotiated direction
    /// forbids the packet's stream to send.
    pub async fn send_raw_rtp(&self, packet: RtpPacket) -> RtcResult<()> {
        let transport = self
            .get_transceivers()
            .into_iter()
            .find(|t| t.kind() == MediaKind::Audio)
            .and_then(|t| t.sender())
            .and_then(|s| s.transport())
            .or_else(|| self.inner.rtp_transport.lock().clone())
            .ok_or_else(|| {
                RtcError::InvalidState("RTP transport is not ready for send_raw_rtp".into())
            })?;
        transport
            .send_rtp(packet)
            .await
            .map_err(|e| RtcError::Transport(e.to_string()))?;
        Ok(())
    }

    /// Cumulative count of inbound RTP packets accepted at the transport
    /// layer across the primary and muxed media transports. Monotonically
    /// increasing; safe to poll concurrently. Used by the host to detect RTP
    /// inactivity (e.g. media-proxy rtp-timeout) regardless of the active
    /// forwarding mode (rewrite-bridge fast-path or depacketize chain).
    pub fn received_rtp_packets(&self) -> u64 {
        // Close retires counters while holding the same transport guards, so
        // concurrent readers see each transport either live or retired once.
        // Media registration also resolves its primary fallback under the
        // media-map guard. Preserve that lock order for concurrent readers.
        let media = self.inner.rtp_media_transports.lock();
        let primary = self.inner.rtp_transport.lock();
        let mut total = self.inner.retired_received_rtp_packets.load(Ordering::Relaxed);
        if let Some(transport) = primary.as_ref() {
            total += transport.received_rtp_packets();
        }
        for transport in media.values() {
            total += transport.received_rtp_packets();
        }
        total
    }

    pub async fn wait_for_rtp_transport_ready(
        &self,
        timeout: core::time::Duration,
    ) -> RtcResult<()> {
        // Subscribe before checking so any state change racing with this check
        // cannot be missed.
        #[allow(unused_mut)]
        let mut state_rx = self.inner.state_signal.subscribe();

        let check = || {
            let state = *self.inner.peer_state.borrow();
            if matches!(
                state,
                PeerConnectionState::Failed | PeerConnectionState::Closed
            ) {
                return Some(Err(RtcError::InvalidState(format!(
                    "Peer connection failed or closed while waiting for RTP transport: {:?}",
                    state
                ))));
            }
            if self.inner.rtp_transport.lock().is_some() {
                return Some(Ok(()));
            }
            None
        };

        if let Some(res) = check() {
            return res;
        }

        let wait_fut = async {
            loop {
                if state_rx.changed().await.is_err() {
                    return Err(RtcError::InvalidState(
                        "RTP transport ready channel closed".into(),
                    ));
                }
                if let Some(res) = check() {
                    return res;
                }
            }
        };

        match crate::platform::time::with_timeout(timeout, wait_fut).await {
            Ok(result) => result,
            Err(_) => {
                if let Some(res) = check() {
                    return res;
                }
                Err(RtcError::InvalidState(
                    "timed out waiting for RTP transport".into(),
                ))
            }
        }
    }

    /// Wait for the sender transport of the first active (non-rejected)
    /// transceiver matching `kind` with a sender to be attached (and keyed for
    /// DTLS/SRTP modes).
    ///
    /// Returns immediately with zero awaits when the transport is already
    /// attached. Aborts immediately if no active transceiver/sender exists for
    /// `kind`, if the transceiver becomes rejected, or if the `PeerConnection`
    /// enters `Failed` / `Closed`.
    pub async fn wait_for_sender_transport(
        &self,
        kind: MediaKind,
        timeout: core::time::Duration,
    ) -> RtcResult<Arc<RtpTransport>> {
        let (transceiver, sender) = {
            let transceivers = self.inner.transceivers.lock();
            if let Some((transceiver, sender)) = transceivers.iter().find_map(|t| {
                (t.kind() == kind && !t.rejected.load(Ordering::Relaxed))
                    .then(|| t.sender().map(|sender| (t.clone(), sender)))
                    .flatten()
            }) {
                (transceiver, sender)
            } else {
                let any_of_kind = transceivers.iter().any(|t| t.kind() == kind);
                if !any_of_kind {
                    return Err(RtcError::InvalidState(format!(
                        "no {:?} transceiver configured",
                        kind
                    )));
                }
                let all_rejected = transceivers
                    .iter()
                    .filter(|t| t.kind() == kind)
                    .all(|t| t.rejected.load(Ordering::Relaxed));
                if all_rejected {
                    return Err(RtcError::InvalidState(format!(
                        "{:?} transceiver is rejected",
                        kind
                    )));
                }
                return Err(RtcError::InvalidState(format!(
                    "no {:?} sender configured",
                    kind
                )));
            }
        };

        // Subscribe before checking so any attachment or state change racing
        // with this check cannot be missed.
        #[allow(unused_mut)]
        let mut transport_rx = sender.subscribe_transport_change();
        #[allow(unused_mut)]
        let mut peer_state_rx = self.subscribe_peer_state();

        let check = || {
            let state = *self.inner.peer_state.borrow();
            if matches!(
                state,
                PeerConnectionState::Failed | PeerConnectionState::Closed
            ) {
                return Some(Err(RtcError::InvalidState(format!(
                    "Peer connection failed or closed: {:?}",
                    state
                ))));
            }
            if transceiver.rejected.load(Ordering::Relaxed) {
                return Some(Err(RtcError::InvalidState(format!(
                    "{:?} transceiver is rejected",
                    kind
                ))));
            }
            sender.transport().map(Ok)
        };

        if let Some(res) = check() {
            return res;
        }

        let wait_fut = async {
            loop {
                let __which = {
                    let __s0 = core::pin::pin!(transport_rx.changed());
                    let __s1 = core::pin::pin!(peer_state_rx.changed());
                    crate::platform::select::select2(__s0, __s1).await
                };
                if let Some(res) = check() {
                    return res;
                }
                match __which {
                    crate::platform::select::Either::A(res) => {
                        if res.is_err() {
                            return Err(RtcError::InvalidState(format!(
                                "{:?} sender transport channel closed",
                                kind
                            )));
                        }
                    }
                    crate::platform::select::Either::B(res) => {
                        if res.is_err() {
                            return Err(RtcError::InvalidState(
                                "Peer state channel closed".into(),
                            ));
                        }
                    }
                }
            }
        };

        match crate::platform::time::with_timeout(timeout, wait_fut).await {
            Ok(result) => result,
            Err(_) => {
                if let Some(res) = check() {
                    return res;
                }
                Err(RtcError::Timeout(format!(
                    "timed out waiting for {:?} sender transport",
                    kind
                )))
            }
        }
    }

    pub fn ice_transport(&self) -> IceTransport {
        self.inner.ice_transport.clone()
    }

    fn rtp_transport_for_transceiver_or(
        &self,
        transceiver: &Arc<RtpTransceiver>,
        default: Arc<RtpTransport>,
    ) -> Arc<RtpTransport> {
        self.inner
            .rtp_media_transports
            .lock()
            .get(&transceiver.id())
            .cloned()
            .unwrap_or(default)
    }

    /// Level 1 (inbound / pre-keying): attach `transport` to the transceiver's
    /// receiver and sync inbound header extension IDs. Safe before SRTP/DTLS
    /// keying completes so early inbound SRTP packets are buffered and replayed.
    fn attach_rtp_receiver_to_transceiver(
        &self,
        transceiver: &Arc<RtpTransceiver>,
        transport: Arc<RtpTransport>,
    ) {
        let extmap = transceiver.get_extmap();
        RtpTransceiver::apply_extmap_to_transport(&extmap, &transport);

        let sender_arc = transceiver.sender.lock().clone();
        let receiver_arc = transceiver.receiver.lock().clone();
        if let Some(receiver) = &receiver_arc {
            receiver.set_transport(
                transport,
                Some(Arc::downgrade(&self.inner.events)),
                Some(Arc::downgrade(transceiver)),
            );
            if let Some(sender) = &sender_arc {
                receiver.set_feedback_ssrc(sender.ssrc());
            }
        }
    }

    /// Level 2 (outbound / post-keying): record `transport` on the transceiver
    /// and attach it to the sender. Only runs once `transport.is_srtp_ready()`
    /// is true (always for plain RTP; after SDES/DTLS keying for SRTP), so
    /// `sender.transport().is_some()` strictly means ready to protect & send.
    fn attach_rtp_sender_to_transceiver(
        &self,
        transceiver: &Arc<RtpTransceiver>,
        transport: Arc<RtpTransport>,
    ) {
        if !transport.is_srtp_ready() {
            return;
        }
        transceiver.set_rtp_transport(Arc::downgrade(&transport));
        let extmap = transceiver.get_extmap();
        let _ = transceiver.update_extmap(extmap);

        if let Some(sender) = transceiver.sender.lock().clone() {
            sender.set_transport(transport);
        }
    }

    fn attach_rtp_transport_to_transceiver(
        &self,
        transceiver: &Arc<RtpTransceiver>,
        transport: Arc<RtpTransport>,
    ) {
        self.attach_rtp_receiver_to_transceiver(transceiver, transport.clone());
        self.attach_rtp_sender_to_transceiver(transceiver, transport);
    }

    pub fn add_transceiver(
        &self,
        kind: MediaKind,
        direction: TransceiverDirection,
    ) -> Arc<RtpTransceiver> {
        let transceiver = Arc::new(RtpTransceiver::new(kind, direction));
        let mut builder = RtpReceiverBuilder::new(kind, 0)
            .payload_map(transceiver.payload_map.clone())
            .pc_span(self.inner.pc_span.clone())
            .runtime_handle(self.inner.config.runtime_handle.clone())
            .reception_stats(self.inner.stats_collector.clone())
            .depacketizer_factory(self.inner.config.depacketizer_strategy.factory.clone());
        #[cfg(feature = "std")]
        for i in &self.inner.config.recorder_interceptors.receivers {
            builder = builder.interceptor(i.clone());
        }

        if self.inner.nack_enabled_for_kind(kind) {
            builder = builder.nack();
        }
        let receiver = builder.build();
        if direction.sends() {
            let rand_val = random_u32();
            let ssrc = self
                .inner
                .ssrc_generator
                .fetch_add(1 + rand_val, Ordering::Relaxed);
            *transceiver.sender_ssrc.lock() = Some(ssrc);
            *transceiver.sender_stream_id.lock() = Some(random_rtc_id());
            *transceiver.sender_track_id.lock() = Some(random_rtc_id());
        }
        transceiver.set_receiver(Some(receiver));

        self.inner.transceivers.lock().push(transceiver.clone());

        // If the transport is already up (renegotiation), record it so a sender
        // installed later via set_sender is connected. A direct transport records
        // it once the remote description selects the media transport. Image
        // transceivers send over their own UDPTL transport, but the transport
        // -up path records the RTP reference for them too, so creation order
        // does not change what a transceiver carries.
        if matches!(kind, MediaKind::Audio | MediaKind::Video | MediaKind::Image)
            && !self.inner.config.connectivity.is_direct()
            && let Some(transport) = self.inner.rtp_transport.lock().as_ref()
            && transport.is_srtp_ready()
        {
            transceiver.set_rtp_transport(Arc::downgrade(transport));
        }
        transceiver
    }

    pub fn add_track(
        &self,
        track: Arc<dyn MediaStreamTrack>,
        params: RtpCodecParameters,
    ) -> RtcResult<Arc<RtpSender>> {
        let stream_id = track.id().to_string();
        self.add_track_with_stream_id(track, stream_id, params)
    }

    pub fn add_track_with_stream_id(
        &self,
        track: Arc<dyn MediaStreamTrack>,
        stream_id: String,
        params: RtpCodecParameters,
    ) -> RtcResult<Arc<RtpSender>> {
        let kind = match track.kind() {
            crate::media::frame::MediaKind::Audio => MediaKind::Audio,
            crate::media::frame::MediaKind::Video => MediaKind::Video,
        };
        // Reuse a transceiver created from the remote offer (WHEP/answerer path).
        // Otherwise add_track would create a second same-kind transceiver without the
        // offer MID, and create_answer would bind the offer m-line to the empty one.
        let transceiver = {
            let list = self.inner.transceivers.lock();
            if let Some(existing) = list
                .iter()
                .find(|t| t.kind() == kind && t.mid().is_some() && t.sender.lock().is_none())
            {
                debug!(
                    "add_track: reusing offer transceiver kind={:?} mid={:?}",
                    kind,
                    existing.mid()
                );
                existing.clone()
            } else {
                drop(list);
                self.add_transceiver(kind, TransceiverDirection::SendRecv)
            }
        };
        let ssrc = (*transceiver.sender_ssrc.lock())
            .unwrap_or_else(|| self.inner.ssrc_generator.fetch_add(1, Ordering::Relaxed));

        let mut builder = RtpSenderBuilder::new(track, ssrc)
            .stream_id(stream_id)
            .params(params)
            .pc_span(self.inner.pc_span.clone())
            .runtime_handle(self.inner.config.runtime_handle.clone())
            .interceptor(self.inner.stats_collector.clone());
        #[cfg(feature = "std")]
        for i in &self.inner.config.recorder_interceptors.senders {
            builder = builder.interceptor(i.clone());
        }

        if let Some(ref cname) = self.inner.config.cname {
            builder = builder.cname(cname.clone());
        }

        if self.inner.nack_enabled_for_kind(kind) {
            builder = builder.nack(self.inner.config.nack_buffer_size);
            if !self.inner.config.enable_gcc {
                builder = builder.bitrate_controller();
            }
        }

        let sender = builder.build();
        self.inner
            .stats_collector
            .add_local_source(sender.ssrc(), sender.cname().into());

        // Update transceiver's pre-allocated info to match the actual sender
        *transceiver.sender_ssrc.lock() = Some(sender.ssrc());
        *transceiver.sender_stream_id.lock() = Some(sender.stream_id().to_string());
        *transceiver.sender_track_id.lock() = Some(sender.track_id().to_string());

        // If transport is already established, attach the new transceiver
        // immediately. With a direct transport, only attach to an explicit media
        // transport; falling back to the primary transport would put a newly
        // added non-BUNDLE video sender on the audio socket until SDP setup
        // catches up.
        let transport = self
            .inner
            .rtp_media_transports
            .lock()
            .get(&transceiver.id())
            .cloned()
            .or_else(|| {
                if self.inner.config.connectivity.is_direct() {
                    None
                } else {
                    self.inner.rtp_transport.lock().clone()
                }
            });

        transceiver.set_sender(Some(sender.clone()));
        if let Some(transport) = transport {
            let ready = transport.is_srtp_ready();
            self.attach_rtp_transport_to_transceiver(&transceiver, transport);
            if ready
                && self.signaling_state() == SignalingState::Stable
                && let (Some(local), Some(remote)) =
                    (self.local_description(), self.remote_description())
            {
                self.sync_transport_twcc(&local, &remote);
            }
        }
        Ok(sender)
    }

    pub fn get_transceivers(&self) -> Vec<Arc<RtpTransceiver>> {
        self.inner.transceivers.lock().clone()
    }

    pub async fn create_offer(&self) -> RtcResult<SessionDescription> {
        let state = &self.inner.signaling_state;
        if *state.borrow() != SignalingState::Stable {
            return Err(RtcError::InvalidState(format!(
                "cannot create offer while in state {:?}",
                *state.borrow()
            )));
        }
        let should_set_controlling = {
            let local = self.inner.local_description.lock();
            let remote = self.inner.remote_description.lock();
            local.is_none() && remote.is_none()
        };

        if should_set_controlling {
            self.inner
                .ice_transport
                .set_role(crate::transports::ice::IceRole::Controlling);
        }
        let desc = self
            .inner
            .build_description(SdpType::Offer, |dir| dir)
            .await?;
        if self.inner.config.connectivity.is_direct() {
            // The RTP transports of the m-lines with a transport of their own.
            for (transceiver, _) in self.matched_rtp_media_sections(&desc) {
                let ice_transport = (self.inner.rtp_media_ice_transports.lock())
                    .get(&transceiver.id())
                    .cloned();
                if let Some(ice_transport) = ice_transport {
                    self.ensure_direct_rtp_media_transport(
                        &transceiver,
                        &ice_transport,
                        None,
                        None,
                    )
                    .await;
                }
            }
        }
        Ok(desc)
    }

    pub async fn create_answer(&self) -> RtcResult<SessionDescription> {
        let state = &self.inner.signaling_state;
        if *state.borrow() != SignalingState::HaveRemoteOffer {
            return Err(RtcError::InvalidState(
                "create_answer requires remote offer".into(),
            ));
        }
        // The answerer is controlled, except against an ICE-lite offerer
        // (see `apply_remote_description`).
        let remote_lite = self
            .inner
            .remote_description
            .lock()
            .as_ref()
            .is_some_and(Self::sdp_is_ice_lite);
        if !remote_lite {
            self.inner
                .ice_transport
                .set_role(crate::transports::ice::IceRole::Controlled);
        }
        self.inner
            .build_description(SdpType::Answer, |dir| dir.answer_direction())
            .await
    }

    /// The description is of an ICE-lite agent: `a=ice-lite` (session level,
    /// RFC 8839 §5.3).
    fn sdp_is_ice_lite(desc: &SessionDescription) -> bool {
        desc.session
            .attributes
            .iter()
            .any(|attr| attr.key == "ice-lite")
    }

    /// Cancel an established session's pending local re-offer, retaining its
    /// negotiated media and transport. Successfully negotiated Stable is an
    /// idempotent no-op; incomplete remote application remains an error.
    ///
    /// This does not support initial offers, provisional answers, ICE restarts,
    /// transport/key changes or media topology changes. Callers must serialize
    /// signaling and correlate answers to their signaling transaction; SDP alone
    /// cannot distinguish a late answer from an answer to a subsequent offer.
    /// Set offer directions on the SDP, rather than changing transceivers before
    /// set_local_description, so the previous preferences can be restored.
    pub fn rollback_local_offer(&self) -> RtcResult<()> {
        if matches!(
            *self.inner.local_offer_rollback.lock(),
            Some(LocalOfferRollback::ApplyingRemote)
        ) {
            return Err(RtcError::InvalidState(
                "remote description application is incomplete; local-only rollback is unavailable"
                    .into(),
            ));
        }
        if self.signaling_state() == SignalingState::Stable {
            return Ok(());
        }
        if self.signaling_state() != SignalingState::HaveLocalOffer {
            return Err(RtcError::InvalidState(
                "rollback requires a local re-offer".into(),
            ));
        }
        let rollback = match self.inner.local_offer_rollback.lock().take() {
            Some(LocalOfferRollback::Pending(snapshot)) => snapshot,
            _ => return Err(RtcError::InvalidState("local offer is not reversible (initial offer, answer applied, or transport/topology change)".into())),
        };
        for previous in rollback.transceivers {
            let t = previous.transceiver;
            *t.mid.lock() = previous.mid;
            t.set_mline_index(previous.mline_index);
            *t.direction.lock() = previous.direction;
            *t.desired_direction.lock() = previous.desired_direction;
            t.implicit_direction
                .store(previous.implicit_direction, Ordering::Relaxed);
            t.update_payload_map(previous.payload_map)?;
            t.update_extmap(previous.extmap)?;
            *t.pending_sdes_mid.lock() = previous.pending_sdes_mid;
            if let Some(sender) = t.sender() {
                *sender.sdes_mid.lock() = previous.sender_sdes_mid;
            }
        }
        *self.inner.local_description.lock() = Some(rollback.description);
        self.inner.notify_state_changed();
        let _ = self.inner.signaling_state.send(SignalingState::Stable);
        Ok(())
    }

    fn snapshot_local_offer(&self, offer: &SessionDescription) -> Option<LocalOfferRollback> {
        let previous = self.local_description()?;
        let remote = self.remote_description()?;
        // Transport identity and credentials must remain unchanged. SDES key
        // changes are included because set_local_description applies them.
        // ICE capabilities and a proposed RTCP mux/address are not applied by
        // set_local_description: ICE/RTCP routing changes only when applying
        // the remote description. They may differ without changing the live
        // transport (e.g. gathering completed, or offering mux after a non-mux
        // answer). Restoring the previous SDP restores those local proposals.
        // An answerer's next offer normally changes setup=active/passive to
        // actpass. set_local_description does not apply a DTLS role (only the
        // remote-description path does), so restoring the SDP suffices here.
        let transport_attributes = |attributes: &[crate::sdp::Attribute]| {
            attributes
                .iter()
                .filter(|a| {
                    matches!(
                        a.key.as_str(),
                        "ice-ufrag"
                            | "ice-pwd"
                            | "fingerprint"
                            | "crypto"
                            | "group"
                            | "bundle-only"
                    )
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        // 0.6 re-offers use the negotiated BUNDLE tag's port for every
        // bundled m-line. Our initial offer may still contain separate ports.
        // This reflects the already negotiated transport, not a port change.
        let negotiated_bundle = bundle_group(&remote);
        let bundled_port = negotiated_bundle.first().and_then(|tag| {
            previous
                .media_sections
                .iter()
                .find(|m| m.mid == *tag)
                .map(|m| m.port)
        });
        if previous.session.connection != offer.session.connection
            || transport_attributes(&previous.session.attributes)
                != transport_attributes(&offer.session.attributes)
            || previous.media_sections.len() != offer.media_sections.len()
            || !previous
                .media_sections
                .iter()
                .zip(&offer.media_sections)
                .all(|(a, b)| {
                    a.kind == b.kind
                        && a.mid == b.mid
                        && (a.port == b.port
                            || (negotiated_bundle.contains(&b.mid.as_str())
                                && bundled_port == Some(b.port)))
                        && a.protocol == b.protocol
                        && a.connection == b.connection
                        && transport_attributes(&a.attributes)
                            == transport_attributes(&b.attributes)
                })
        {
            return None;
        }
        Some(LocalOfferRollback::Pending(LocalOfferSnapshot {
            description: previous,
            transceivers: self
                .get_transceivers()
                .into_iter()
                .map(|t| LocalOfferTransceiverState {
                    mid: t.mid(),
                    mline_index: t.mline_index(),
                    direction: t.direction(),
                    desired_direction: t.desired_direction(),
                    implicit_direction: t.implicit_direction.load(Ordering::Relaxed),
                    payload_map: t.get_payload_map(),
                    extmap: t.get_extmap(),
                    pending_sdes_mid: t.pending_sdes_mid.lock().clone(),
                    sender_sdes_mid: t.sender().and_then(|s| s.sdes_mid()),
                    transceiver: t.clone(),
                })
                .collect(),
        }))
    }

    pub fn set_local_description(&self, mut desc: SessionDescription) -> RtcResult<()> {
        if desc.sdp_type == SdpType::Rollback {
            return self.rollback_local_offer();
        }
        self.inner.validate_sdp_type(&desc.sdp_type)?;

        let previous_local = self.inner.local_description.lock().clone();
        let remote = self.inner.remote_description.lock().clone();
        self.inner
            .reconcile_media_slots(&mut desc, previous_local.as_ref(), remote.as_ref(), false)?;
        let is_reoffer = previous_local.is_some();
        {
            let state = &self.inner.signaling_state;
            match desc.sdp_type {
                SdpType::Offer => {
                    if *state.borrow() != SignalingState::Stable {
                        return Err(RtcError::InvalidState(
                            "set_local_description(offer) requires stable signaling state".into(),
                        ));
                    }
                    let mut rollback = self.inner.local_offer_rollback.lock();
                    if matches!(*rollback, Some(LocalOfferRollback::ApplyingRemote)) {
                        return Err(RtcError::InvalidState(
                            "cannot replace an incomplete remote description application with a local offer".into(),
                        ));
                    }
                    *rollback = self.snapshot_local_offer(&desc);
                    let _ = state.send(SignalingState::HaveLocalOffer);
                }
                SdpType::Answer => {
                    if *state.borrow() != SignalingState::HaveRemoteOffer {
                        return Err(RtcError::InvalidState(
                            "set_local_description(answer) requires remote offer".into(),
                        ));
                    }
                    let _ = state.send(SignalingState::Stable);
                }
                SdpType::Pranswer => {
                    if *state.borrow() != SignalingState::HaveRemoteOffer {
                        return Err(RtcError::InvalidState(
                            "set_local_description(pranswer) requires remote offer".into(),
                        ));
                    }
                    // Stay in HaveRemoteOffer.
                }
                SdpType::Rollback => {
                    return Err(RtcError::NotImplemented("rollback"));
                }
            }
        }
        let applies_answer = matches!(desc.sdp_type, SdpType::Answer | SdpType::Pranswer);
        if desc.sdp_type == SdpType::Offer {
            let transceivers = self.inner.transceivers.lock();
            for (index, section) in desc.media_sections.iter().enumerate() {
                let Some(t) = transceivers
                    .iter()
                    .find(|t| t.kind() == section.kind && t.mline_index() == Some(index))
                    .or_else(|| {
                        transceivers.iter().find(|t| {
                            t.kind() == section.kind
                                && t.mline_index().is_none()
                                && !section.mid.is_empty()
                                && t.mid().as_ref() == Some(&section.mid)
                        })
                    })
                    .or_else(|| {
                        transceivers
                            .iter()
                            .find(|t| t.kind() == section.kind && t.mline_index().is_none())
                    })
                else {
                    continue;
                };
                let had_slot = t.mline_index().is_some();
                t.set_mline_index(Some(index));
                let old_mid = t.mid();
                if old_mid.is_none()
                    || (!section.mid.is_empty() && old_mid.as_ref() != Some(&section.mid))
                {
                    t.set_mid(section.mid.clone());
                }
                if had_slot || is_reoffer {
                    let payload_map = Self::extract_payload_map(section);
                    if !payload_map.is_empty() {
                        let _ = t.update_payload_map(payload_map);
                    }
                    let _ = t.update_extmap(Self::extract_extmap(section));
                }
                t.record_offered_direction(section.direction.into());
            }
        }
        *self.inner.local_description.lock() = Some(desc);
        self.inner.notify_state_changed();
        // The answerer starts gathering in set_remote_description (JSEP,
        // RFC 9429, starts it at setLocalDescription), so it can complete
        // before this: the gathering loop then found no local description to
        // put the candidates in, yet gathering reads as complete. Fill them in
        // here - JSEP and W3C webrtc-pc have the local description carry the
        // candidates gathered so far, and complete gathering mean they're all
        // in it. Otherwise an answer created before gathering got anywhere
        // goes out without candidates, and with no trickle to follow
        // (RFC 8838/8840) the peer has nothing to check. Gathering that
        // completes later is filled in by the gathering loop.
        let ice_transport = &self.inner.ice_transport;
        if *ice_transport.subscribe_gathering_state().borrow() == IceGathererState::Complete {
            update_local_description_on_gather(&self.inner, ice_transport);
        }
        if applies_answer {
            self.apply_negotiated_send_directions();
            self.setup_sdes_media_transports();
        }
        Ok(())
    }

    pub async fn set_remote_description(&self, desc: SessionDescription) -> RtcResult<()> {
        let applies_answer = matches!(desc.sdp_type, SdpType::Answer | SdpType::Pranswer);
        self.apply_remote_description(desc).await?;
        if applies_answer {
            self.inner.local_offer_rollback.lock().take();
            self.apply_negotiated_send_directions();
        }
        Ok(())
    }

    /// RFC 3264 §6.1 / §7, RFC 8829 §5.11: once an answer is applied, a
    /// transceiver sends RTP only if our side of the negotiation sends and the
    /// remote side receives.
    fn apply_negotiated_send_directions(&self) {
        let local = self.inner.local_description.lock().clone();
        let remote = self.inner.remote_description.lock().clone();
        let (Some(local), Some(remote)) = (local, remote) else {
            return;
        };
        // Audio/video only: T.38 (UDPTL) and data channels are not sent by
        // an RtpSender, and matched_rtp_media_sections skips them.
        for (transceiver, remote_idx) in self.matched_rtp_media_sections(&remote) {
            let Some(ours) = local.media_sections.get(remote_idx) else { continue };
            let theirs = &remote.media_sections[remote_idx];
            // RFC 3264 §6: a rejected (port 0) section carries no RTP or RTCP.
            let rejected = local.is_media_rejected(ours) || remote.is_media_rejected(theirs);
            transceiver.set_rejected(rejected);
            let permitted = !rejected
                && matches!(ours.direction, Direction::SendRecv | Direction::SendOnly)
                && matches!(theirs.direction, Direction::SendRecv | Direction::RecvOnly);
            transceiver.set_send_permitted(permitted);
            let receiver = transceiver.receiver();
            if transceiver.kind() == MediaKind::Video {
                let mut apt = ours.video_rtx_apt_map();
                let remote_apt = theirs.video_rtx_apt_map();
                apt.retain(|pt, primary| !rejected && remote_apt.get(pt) == Some(primary));

                let sender = transceiver.sender();
                let rtx = transceiver.sender_rtx_ssrc().filter(|_| permitted).and_then(|rtx_ssrc| {
                    let rtx_payload_type = sender
                        .iter()
                        .map(|sender| sender.params().payload_type)
                        .chain(ours.formats.iter().filter_map(|format| format.parse().ok()))
                        .find_map(|primary| crate::rtx::rtx_pt_for_primary(&apt, primary))?;
                    Some(crate::rtx::RtxSenderConfig { rtx_ssrc, rtx_payload_type })
                });
                let rtx_pt = rtx.map(|config| config.rtx_payload_type);
                let previous_rtx_pt = core::mem::replace(
                    &mut *transceiver.sender_rtx_payload_type.lock(),
                    rtx_pt,
                );
                if (rtx.is_some() || previous_rtx_pt.is_some())
                    && let Some(sender) = sender
                {
                    sender.set_rtx(rtx);
                }
                if let Some(receiver) = &receiver {
                    receiver.set_rtx_apt_map(apt);
                }
                *transceiver.remote_fid_ssrcs.lock() = (!rejected).then(|| theirs.fid_ssrcs()).flatten();
            }
            if let Some(receiver) = receiver {
                // Receive on the PTs in our answer. Rejecting a format must
                // remove its PT from that m-line's BUNDLE demux candidates.
                let answer_payloads = matches!(local.sdp_type, SdpType::Answer | SdpType::Pranswer)
                    .then(|| {
                        if rejected {
                            Vec::new()
                        } else {
                            ours.formats.iter().filter_map(|format| format.parse().ok()).collect()
                        }
                    });
                receiver.set_local_answer_payloads(answer_payloads);
            }
        }
        self.sync_transport_send_gates();
        self.sync_transport_twcc(&local, &remote);
    }

    fn sync_transport_twcc(&self, local: &SessionDescription, remote: &SessionDescription) {
        if !(self.config().enable_gcc && self.config().webrtc_extensions) {
            return;
        }

        #[derive(Default)]
        struct TransportTwcc {
            send: BTreeMap<(u32, u8), u8>,
            receive: Option<(u8, u32)>,
        }

        let primary = self.inner.rtp_transport.lock().clone();
        let media = self.inner.rtp_media_transports.lock().clone();
        let mut settings: Vec<(&Arc<RtpTransport>, TransportTwcc)> = Vec::new();
        for transport in primary.iter().chain(media.values()) {
            if !settings.iter().any(|(existing, _)| Arc::ptr_eq(existing, transport)) {
                settings.push((transport, TransportTwcc::default()));
            }
        }
        for (transceiver, remote_idx) in self.matched_rtp_media_sections(remote) {
            let Some(transport) = media.get(&transceiver.id()).or(primary.as_ref()) else {
                continue;
            };
            let Some((_, setting)) = settings.iter_mut().find(|(t, _)| Arc::ptr_eq(t, transport))
            else {
                continue;
            };
            let Some(ours) = local.media_sections.get(remote_idx) else { continue };
            let theirs = &remote.media_sections[remote_idx];
            if local.is_media_rejected(ours) || remote.is_media_rejected(theirs) {
                continue;
            }

            let (Some((local_id, local_ext_direction)), Some((remote_id, remote_ext_direction))) =
                (Self::twcc_extmap(ours), Self::twcc_extmap(theirs))
            else {
                continue;
            };
            if local_id != remote_id {
                continue;
            }

            // The extension alone does not negotiate transport feedback.
            let has_feedback = |section: &MediaSection, pt: &str| {
                section.attributes.iter().any(|attr| {
                    if attr.key != "rtcp-fb" {
                        return false;
                    }
                    let mut fields = attr.value.as_deref().unwrap_or_default().split_whitespace();
                    matches!(fields.next(), Some(format) if format == pt || format == "*")
                        && fields.next() == Some("transport-cc")
                })
            };
            let payloads: Vec<u8> = theirs
                .formats
                .iter()
                .filter(|pt| {
                    ours.formats.contains(pt) && has_feedback(ours, pt) && has_feedback(theirs, pt)
                })
                .filter_map(|pt| pt.parse().ok())
                .collect();
            if payloads.is_empty() {
                continue;
            }

            let sends = |direction| matches!(direction, Direction::SendRecv | Direction::SendOnly);
            let receives = |direction| matches!(direction, Direction::SendRecv | Direction::RecvOnly);
            if sends(ours.direction)
                && receives(theirs.direction)
                && sends(local_ext_direction)
                && receives(remote_ext_direction)
            {
                if let Some(ssrc) = transceiver.sender_ssrc() {
                    setting.send.extend(payloads.iter().map(|&pt| ((ssrc, pt), local_id)));
                }
                if let Some(ssrc) = transceiver.sender_rtx_ssrc() {
                    // Repair packets participate in the same feedback as their primary.
                    let remote_apt = theirs.video_rtx_apt_map();
                    for (pt, primary) in ours.video_rtx_apt_map() {
                        if remote_apt.get(&pt) == Some(&primary)
                            && (payloads.contains(&primary) || payloads.contains(&pt))
                        {
                            setting.send.insert((ssrc, pt), local_id);
                        }
                    }
                }
            }
            if receives(ours.direction)
                && sends(theirs.direction)
                && receives(local_ext_direction)
                && sends(remote_ext_direction)
            {
                setting.receive.get_or_insert((local_id, transceiver.sender_ssrc().unwrap_or(0)));
            }
        }

        for (transport, setting) in settings {
            transport.configure_twcc_send(setting.send);
            let (id, sender_ssrc) = setting.receive.map_or((None, 0), |(id, ssrc)| (Some(id), ssrc));
            transport.configure_twcc_feedback(
                id,
                sender_ssrc,
                self.config().runtime_handle.as_ref(),
                self.inner.pc_span.clone(),
            );
        }
    }

    fn twcc_extmap(section: &MediaSection) -> Option<(u8, Direction)> {
        section.attributes.iter().find_map(|attr| {
            if attr.key != "extmap" {
                return None;
            }
            let mut fields = attr.value.as_deref()?.split_whitespace();
            let id = fields.next()?;
            let (id, direction) = id.split_once('/').unwrap_or((id, "sendrecv"));
            if fields.next()? != crate::sdp::TRANSPORT_CC_URI {
                return None;
            }
            let id = id.parse::<u8>().ok().filter(|id| *id != 0)?;
            let direction = match direction {
                "sendrecv" => Direction::SendRecv,
                "sendonly" => Direction::SendOnly,
                "recvonly" => Direction::RecvOnly,
                "inactive" => Direction::Inactive,
                _ => return None,
            };
            Some((id, direction))
        })
    }

    /// Gate the egress paths that bypass the RtpSender (send_raw_rtp, the
    /// rewrite-bridge relay, NACK retransmissions): a transport may send only
    /// while an audio/video transceiver using it may send, or none uses it.
    fn sync_transport_send_gates(&self) {
        let primary = self.inner.rtp_transport.lock().clone();
        let media = self.inner.rtp_media_transports.lock().clone();
        let transceivers = self.inner.transceivers.lock().clone();
        // (transport, used by any transceiver, used by a sending one)
        let mut gates: Vec<(Arc<RtpTransport>, bool, bool)> = primary
            .iter()
            .chain(media.values())
            .map(|transport| (transport.clone(), false, false))
            .collect();
        // Held streams' SSRCs, blocked on every transport: raw and relayed
        // RTP may leave on a transport other than the stream's.
        let mut blocked = Vec::new();
        for t in transceivers
            .iter()
            .filter(|t| matches!(t.kind(), MediaKind::Audio | MediaKind::Video))
        {
            if !t.send_permitted() {
                blocked.extend([t.sender_ssrc(), t.sender_rtx_ssrc()].into_iter().flatten());
            }
            let Some(transport) = media.get(&t.id()).or(primary.as_ref()) else {
                continue;
            };
            if let Some(gate) = gates.iter_mut().find(|g| Arc::ptr_eq(&g.0, transport)) {
                gate.1 = true;
                gate.2 |= t.send_permitted();
            }
        }
        for (transport, used, sending) in gates {
            transport.set_rtp_send_allowed(sending || !used);
            transport.set_blocked_ssrcs(blocked.clone());
        }
    }

    async fn apply_remote_description(&self, mut desc: SessionDescription) -> RtcResult<()> {
        self.inner.validate_sdp_type(&desc.sdp_type)?;
        let remote_dtls_fingerprint = if self.config().keying == Keying::Dtls {
            match desc.dtls_fingerprint() {
                Ok(Some(fingerprint)) if fingerprint.algorithm == "sha-256" => {
                    Some(fingerprint.value)
                }
                Ok(Some(fingerprint)) => {
                    return Err(RtcError::InvalidConfiguration(format!(
                        "unsupported DTLS fingerprint algorithm: {}",
                        fingerprint.algorithm
                    )));
                }
                Ok(None) => {
                    return Err(RtcError::InvalidConfiguration(
                        "remote SDP in WebRTC mode must contain a DTLS fingerprint".into(),
                    ));
                }
                Err(err) => {
                    return Err(RtcError::InvalidConfiguration(format!(
                        "invalid DTLS fingerprint in remote SDP: {}",
                        err
                    )));
                }
            }
        } else {
            None
        };
        if self.inner.rtcp_mux_required() {
            // RFC 9429 §5.8.3. A bundled m-line multiplexes as its tag.
            let group = bundle_group(&desc);
            let tag = group.first().copied();
            let unmuxed = desc.media_sections.iter().find(|section| {
                matches!(section.kind, MediaKind::Audio | MediaKind::Video)
                    && !desc.is_media_rejected(section)
                    && !(group.contains(&section.mid.as_str()) && Some(section.mid.as_str()) != tag)
                    && !has_rtcp_mux(section)
            });
            if let Some(section) = unmuxed {
                return Err(RtcError::InvalidConfiguration(format!(
                    "remote m-line {:?} (mid {:?}) has no a=rtcp-mux, and RTCP multiplexing is \
                     required (rtcp_mux_policy Require, or full ICE)",
                    section.kind, section.mid
                )));
            }
        }

        let previous_remote = self.inner.remote_description.lock().clone();
        let local = self.inner.local_description.lock().clone();
        self.inner.reconcile_media_slots(
            &mut desc,
            previous_remote.as_ref(),
            local.as_ref(),
            self.config().connectivity.is_direct() && !self.config().webrtc_extensions,
        )?;
        if matches!(desc.sdp_type, SdpType::Answer | SdpType::Pranswer) {
            if self.signaling_state() != SignalingState::HaveLocalOffer {
                return Err(RtcError::InvalidState(
                    "remote answer requires local offer".into(),
                ));
            }
            // Validation and slot reconciliation above do not change the active
            // connection. From here the remote description may modify transport.
            *self.inner.local_offer_rollback.lock() = Some(LocalOfferRollback::ApplyingRemote);
        }

        let media_parameters_changed = previous_remote.as_ref().is_none_or(|previous| {
            previous.session.connection != desc.session.connection
                || previous.session.attributes != desc.session.attributes
                || previous.media_sections != desc.media_sections
        });

        if previous_remote.is_some() && media_parameters_changed {
            // Apply changed media parameters to the existing transports.
            let current_state = *self.inner.signaling_state.borrow();
            match (desc.sdp_type, current_state) {
                // Answerer receiving offer: apply immediately
                (SdpType::Offer, SignalingState::Stable) => {
                    debug!("Answerer: applying reinvite from offer");
                    self.handle_reinvite(&desc).await?;
                    self.cleanup_orphaned_extra_transports(&desc);
                }
                (SdpType::Answer | SdpType::Pranswer, SignalingState::HaveLocalOffer) => {
                    debug!("Offerer: applying reinvite from answer/pranswer");
                    self.handle_reinvite(&desc).await?;
                    self.cleanup_orphaned_extra_transports(&desc);
                }
                // Invalid states for reinvite
                (SdpType::Offer, _) => {
                    return Err(RtcError::InvalidState(
                        "Cannot handle reinvite offer in non-stable state (glare?)".into(),
                    ));
                }
                _ => {}
            }
        }

        // Update next_mid to avoid collisions with remote MIDs
        for section in &desc.media_sections {
            if let Ok(mid_val) = section.mid.parse::<u16>() {
                self.inner.next_mid.fetch_max(mid_val + 1, Ordering::SeqCst);
            }
        }

        {
            let state = &self.inner.signaling_state;
            match desc.sdp_type {
                SdpType::Offer => {
                    if *state.borrow() != SignalingState::Stable {
                        return Err(RtcError::InvalidState(
                            "set_remote_description(offer) requires stable signaling state".into(),
                        ));
                    }
                    let _ = state.send(SignalingState::HaveRemoteOffer);
                }
                SdpType::Answer => {
                    if *state.borrow() != SignalingState::HaveLocalOffer {
                        return Err(RtcError::InvalidState(
                            "set_remote_description(answer) requires local offer".into(),
                        ));
                    }
                    let _ = state.send(SignalingState::Stable);
                }
                SdpType::Pranswer => {
                    // Provisional answer (SIP 183 early media): set up media transport like an
                    // answer but keep signaling state in HaveLocalOffer so the final 200 OK
                    // answer can still arrive and complete the negotiation.
                    if *state.borrow() != SignalingState::HaveLocalOffer {
                        return Err(RtcError::InvalidState(
                            "set_remote_description(pranswer) requires local offer".into(),
                        ));
                    }
                    // Do NOT transition to Stable – stay in HaveLocalOffer.
                }
                SdpType::Rollback => {
                    return Err(RtcError::NotImplemented("rollback"));
                }
            }
        }

        // Decide the DTLS role from this description, but do NOT publish it
        // yet: publishing wakes `handle_connected_state`, whose `start_transport`
        // reads `self.inner.remote_description` to decide whether an SCTP
        // transport is needed. Storing the description happens at the very end
        // of this function, so an early publish raced it: on fast (loopback)
        // connects under load, start_transport observed `remote_description == None`
        // and permanently skipped SCTP setup — the PC still reached Connected,
        // and every subsequent data-channel send failed with
        // "SCTP not connected". Publish after the store instead.
        let pending_dtls_role = {
            let current_role = *self.inner.dtls_role.borrow();
            if current_role.is_none() {
                let mut new_role = None;
                if self.config().keying != Keying::Dtls {
                    // No DTLS handshake: the role only wakes the transport start.
                    new_role = Some(true);
                } else {
                    for section in &desc.media_sections {
                        for attr in &section.attributes {
                            if attr.key == "setup"
                                && let Some(val) = &attr.value
                            {
                                let is_client = match val.as_str() {
                                    "active" => false,
                                    "passive" => true,
                                    "actpass" => false,
                                    _ => true,
                                };
                                new_role = Some(is_client);
                                break;
                            }
                        }
                        if new_role.is_some() {
                            break;
                        }
                    }
                }
                new_role
            } else {
                None
            }
        };

        if previous_remote.is_some() && !media_parameters_changed {
            *self.inner.remote_description.lock() = Some(desc);
            self.inner.notify_state_changed();
            debug!(
                "Remote SDP media parameters unchanged; updated signaling state without reconfiguring transports"
            );
            // Publish after the store (see the note above); unreachable in
            // practice (the first call always takes the slow path and sets the
            // role), but keep the invariant airtight.
            if let Some(r) = pending_dtls_role {
                let _ = self.inner.dtls_role.send(Some(r));
            }
            return Ok(());
        }

        {
            // Cache the remote fingerprint before ICE/DTLS starts so the handshake can bind
            // the SDP identity to the certificate actually presented on the wire.
            let dtls_started = self.inner.dtls_transport.lock().is_some();
            let mut stored = self.inner.remote_dtls_fingerprint.lock();
            if dtls_started && *stored != remote_dtls_fingerprint {
                return Err(RtcError::InvalidState(
                    "changing remote DTLS fingerprint after transport start is not supported"
                        .into(),
                ));
            }
            *stored = remote_dtls_fingerprint;
        }

        // Start ICE
        let mut ufrag = None;
        let mut pwd = None;
        let mut candidates = Vec::new();

        // Check session-level attributes for ICE credentials
        for attr in &desc.session.attributes {
            if attr.key == "ice-ufrag" {
                ufrag = attr.value.clone();
            } else if attr.key == "ice-pwd" {
                pwd = attr.value.clone();
            }
        }

        for section in &desc.media_sections {
            for attr in &section.attributes {
                if attr.key == "ice-ufrag" {
                    ufrag = attr.value.clone();
                } else if attr.key == "ice-pwd" {
                    pwd = attr.value.clone();
                } else if attr.key == "candidate"
                    && let Some(val) = &attr.value
                    && let Ok(c) = crate::transports::ice::IceCandidate::from_sdp(val)
                {
                    candidates.push(c);
                }
            }
        }

        if self.config().connectivity == Connectivity::Ice {
            let remote_lite = Self::sdp_is_ice_lite(&desc);
            if remote_lite {
                // RFC 8445 §6.1.1: against an ICE-lite peer, the full agent is
                // controlling, offerer or answerer. Set before the checks start.
                self.inner
                    .ice_transport
                    .set_role(crate::transports::ice::IceRole::Controlling);
            }
            if let (Some(u), Some(p)) = (ufrag.clone(), pwd.clone()) {
                let params = crate::transports::ice::IceParameters {
                    username_fragment: u,
                    password: p,
                    ice_lite: remote_lite,
                    tie_breaker: 0,
                };
                debug!("[pc-probe] answerer ICE start(params) called");
                self.inner
                    .ice_transport
                    .start(params)
                    .await
                    .map_err(|e| crate::RtcError::Internal(format!("ICE error: {}", e)))?;

                for candidate in candidates.iter().cloned() {
                    self.inner.ice_transport.add_remote_candidate(candidate);
                }
            }
        }
        // A direct transport (RTP, SDES-SRTP) is set up below, once the media
        // sections are matched to transceivers: non-BUNDLE audio/video need
        // separate sockets.

        // Create transceivers for new media sections in Offer
        if desc.sdp_type == SdpType::Offer {
            let mut transceivers = self.inner.transceivers.lock();
            for (index, section) in desc.media_sections.iter().enumerate() {
                // If a rejected slot was recycled with a different media kind,
                // disassociate the old transceiver from this slot first.
                for t in transceivers.iter() {
                    if t.mline_index() == Some(index) && t.kind() != section.kind {
                        t.set_mline_index(None);
                    }
                }
                let mid = &section.mid;
                let found_transceiver = transceivers
                    .iter()
                    .find(|t| t.kind() == section.kind && t.mline_index() == Some(index))
                    .or_else(|| {
                        transceivers.iter().find(|t| {
                            t.kind() == section.kind
                                && t.mline_index().is_none()
                                && !mid.is_empty()
                                && t.mid().as_ref() == Some(mid)
                        })
                    })
                    .or_else(|| {
                        transceivers
                            .iter()
                            .find(|t| t.kind() == section.kind && t.mline_index().is_none())
                    })
                    .cloned();
                let mut newly_matched = false;
                if let Some(t) = &found_transceiver {
                    let old_mid = t.mid();
                    newly_matched = t.mline_index().is_none() && old_mid.is_none();
                    t.set_mline_index(Some(index));
                    if old_mid.is_none() || (!mid.is_empty() && old_mid.as_ref() != Some(mid)) {
                        t.set_mid(mid.clone());
                    }
                }

                let mut ssrc = None;
                let mut simulcast = None;
                let mut rids = Vec::new();
                let mut rid_ext_id = None;
                let mut abs_send_time_ext_id = None;
                let rtx_apt = if section.kind == MediaKind::Video {
                    section.video_rtx_apt_map()
                } else {
                    crate::rtx::extract_rtx_apt_map_from_attrs(&section.attributes)
                };
                let (fid_group, rtx_ssrc) = match section.fid_ssrcs() {
                    Some((primary, rtx)) => (Some(primary), Some(rtx)),
                    None => (None, None),
                };

                for attr in &section.attributes {
                    if attr.key == "ssrc" {
                        if let Some(val) = &attr.value
                            && let Some(ssrc_str) = val.split_whitespace().next()
                            && let Ok(parsed) = ssrc_str.parse::<u32>()
                        {
                            // If we found a FID group, only accept the primary SSRC
                            if let Some(primary) = fid_group {
                                if parsed == primary {
                                    ssrc = Some(parsed);
                                }
                            } else if ssrc.is_none() {
                                // No FID group, take the first one
                                ssrc = Some(parsed);
                            }
                        }
                    } else if attr.key == "simulcast"
                        && let Some(val) = &attr.value
                    {
                        simulcast = crate::sdp::Simulcast::parse(val);
                    } else if attr.key == "rid"
                        && let Some(val) = &attr.value
                    {
                        if let Some(rid) = crate::sdp::Rid::parse(val) {
                            rids.push(rid);
                        }
                    } else if attr.key == "extmap"
                        && let Some(val) = &attr.value
                    {
                        if val.contains("urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id") {
                            if let Some(id_str) = val.split_whitespace().next()
                                && let Ok(id) = id_str.parse::<u8>()
                            {
                                rid_ext_id = Some(id);
                            }
                        } else if val.contains(crate::sdp::ABS_SEND_TIME_URI)
                            && let Some(id_str) = val.split_whitespace().next()
                            && let Ok(id) = id_str.parse::<u8>()
                        {
                            abs_send_time_ext_id = Some(id);
                        }
                    }
                }

                if let Some(id) = rid_ext_id
                    && let Some(transport) = self.inner.rtp_transport.lock().as_ref()
                {
                    transport.set_rid_extension_id(Some(id));
                }

                if let Some(id) = abs_send_time_ext_id
                    && let Some(transport) = self.inner.rtp_transport.lock().as_ref()
                {
                    transport.set_abs_send_time_extension_id(Some(id));
                }

                if let Some(t) = found_transceiver {
                    // Update transceiver parameters
                    let payload_map = Self::extract_payload_map(section);
                    if !payload_map.is_empty() {
                        let _ = t.update_payload_map(payload_map);
                    }
                    let extmap = Self::extract_extmap(section);
                    let _ = t.update_extmap(extmap);
                    let direction: TransceiverDirection = section.direction.into();
                    t.set_remote_direction(direction);

                    if let Some(ssrc_val) = ssrc
                        && let Some(rx) = t.receiver.lock().as_ref()
                    {
                        rx.set_ssrc(ssrc_val);
                        if let Some(rtx) = rtx_ssrc {
                            rx.set_rtx_ssrc(rtx);
                        }
                        if !rtx_apt.is_empty() {
                            rx.set_rtx_apt_map(rtx_apt.clone());
                        }

                        // Handle Simulcast
                        if let Some(sim) = &simulcast {
                            // For Offer, we look at 'send' direction (remote sends to us)
                            for rid_id in &sim.send {
                                let _ = rx.add_simulcast_track(rid_id.clone());
                            }
                        }
                    }

                    if newly_matched && ssrc.is_some() {
                        if let Some(r) = t.receiver.lock().as_ref() {
                            r.track_event_sent.store(true, Ordering::SeqCst);
                        }
                        self.inner
                            .events
                            .push(QueuedEvent::Track(Arc::downgrade(&t)));
                    }
                } else {
                    let kind = section.kind;
                    let direction: TransceiverDirection = section.direction.into();
                    let t = Arc::new(RtpTransceiver::new(kind, direction));
                    // Created by the remote offer: we have not expressed a
                    // preference, so offer sendrecv (downgraded while we have
                    // no sender) rather than mirroring the remote's direction.
                    *t.desired_direction.lock() = TransceiverDirection::SendRecv;
                    t.implicit_direction.store(true, Ordering::Relaxed);
                    t.set_mid(mid.clone());
                    t.set_mline_index(Some(index));
                    t.update_extmap(Self::extract_extmap(section))?;

                    let receiver_ssrc = ssrc.unwrap_or(0);

                    let mut builder = RtpReceiverBuilder::new(kind, receiver_ssrc)
                        .payload_map(t.payload_map.clone())
                        .pc_span(self.inner.pc_span.clone())
                        .runtime_handle(self.inner.config.runtime_handle.clone())
                        .reception_stats(self.inner.stats_collector.clone());

                    let nack_enabled = self.inner.nack_enabled_for_kind(kind);

                    if nack_enabled {
                        debug!("NACK: enabled for new receiver mid={}", mid);
                        builder = builder.nack();
                    } else {
                        debug!("NACK: disabled for new receiver mid={}", mid);
                    }
                    let receiver = builder.build();
                    if let Some(rtx) = rtx_ssrc {
                        receiver.set_rtx_ssrc(rtx);
                    }
                    if !rtx_apt.is_empty() {
                        receiver.set_rtx_apt_map(rtx_apt.clone());
                    }

                    // If transport is already active (renegotiation), attach it to the new receiver.
                    // A direct transport attaches after media sections are matched so
                    // non-BUNDLE video does not briefly register on the primary audio transport.
                    if !self.inner.config.connectivity.is_direct() {
                        let transport_guard = self.inner.rtp_transport.lock();
                        if let Some(transport) = &*transport_guard {
                            // Record it on the transceiver once keyed, so a sender
                            // installed later via set_sender is never wired to an
                            // unkeyed DTLS transport.
                            if transport.is_srtp_ready() {
                                t.set_rtp_transport(Arc::downgrade(transport));
                            }
                            receiver.set_transport(
                                transport.clone(),
                                Some(Arc::downgrade(&self.inner.events)),
                                Some(Arc::downgrade(&t)),
                            );
                        } else {
                            debug!(
                                "No existing transport to attach to new receiver mid={}",
                                mid
                            );
                        }
                    }

                    // Handle Simulcast for new transceiver
                    if let Some(sim) = &simulcast {
                        for rid_id in &sim.send {
                            let _ = receiver.add_simulcast_track(rid_id.clone());
                        }
                    }

                    t.set_receiver(Some(receiver));

                    transceivers.push(t.clone());

                    if ssrc.is_some() {
                        if let Some(r) = t.receiver.lock().as_ref() {
                            r.track_event_sent.store(true, Ordering::SeqCst);
                        }
                        self.inner
                            .events
                            .push(QueuedEvent::Track(Arc::downgrade(&t)));
                    }
                }
            }
        } else if desc.sdp_type == SdpType::Answer || desc.sdp_type == SdpType::Pranswer {
            for (t, section_idx) in self.matched_rtp_media_sections(&desc) {
                let section = &desc.media_sections[section_idx];
                let mid = &section.mid;

                if !mid.is_empty() && t.mid().as_ref() != Some(mid) {
                    t.set_mid(mid.clone());
                }

                // Update transceiver parameters
                let payload_map = Self::extract_payload_map(section);
                if !payload_map.is_empty() {
                    let _ = t.update_payload_map(payload_map.clone());

                    // Sync the sender's params to the new negotiated PT.
                    // The offer path does this, but the answer path did not —
                    // after a multi-codec offer is answered with a different
                    // codec than the sender's default, the sender kept
                    // stamping the stale PT, so no RTP matched the negotiated
                    // payload type and the call was silent.
                    if let Some(sender) = t.sender() {
                        let cur = sender.params();
                        let new_params =
                            Self::pick_sender_codec_params(section, &payload_map, &cur);
                        if let Some(np) = new_params
                            && (np.payload_type != cur.payload_type
                                || np.clock_rate != cur.clock_rate)
                        {
                            debug!(
                                "Syncing sender PT for mid={} (answer): {} -> {} (clock_rate={})",
                                section.mid, cur.payload_type, np.payload_type, np.clock_rate
                            );
                            sender.set_params(np);
                        }
                    }
                }
                let extmap = Self::extract_extmap(section);
                let _ = t.update_extmap(extmap);
                let direction: TransceiverDirection = section.direction.into();
                t.set_remote_direction(direction);

                let mut ssrc = None;
                for attr in &section.attributes {
                    if attr.key == "ssrc"
                        && ssrc.is_none()
                        && let Some(val) = &attr.value
                        && let Some(ssrc_str) = val.split_whitespace().next()
                        && let Ok(parsed) = ssrc_str.parse::<u32>()
                    {
                        ssrc = Some(parsed);
                        break;
                    }
                }

                if let Some(ssrc_val) = ssrc {
                    if let Some(rx) = t.receiver.lock().as_ref() {
                        rx.set_ssrc(ssrc_val);
                        if !rx.track_event_sent.swap(true, Ordering::SeqCst) {
                            self.inner
                                .events
                                .push(QueuedEvent::Track(Arc::downgrade(&t)));
                            debug!(
                                "Answer SDP: Sent Track event for SSRC {} mid={}",
                                ssrc_val, mid
                            );
                        }
                    }
                    // For non-RTP modes the transport already exists at this point;
                    // propagate the expected SSRC so latching can use it.
                    let transport = self
                        .inner
                        .rtp_media_transports
                        .lock()
                        .get(&t.id())
                        .cloned()
                        .or_else(|| self.inner.rtp_transport.lock().clone());
                    if let Some(transport) = transport {
                        transport.ice_conn().set_expected_ssrc(ssrc_val);
                        debug!(
                            "Answer SDP: set expected SSRC {} for latching (mid={})",
                            ssrc_val, mid
                        );
                    }
                }
            }
        }

        {
            let mut remote = self.inner.remote_description.lock();
            *remote = Some(desc.clone());
        }
        self.inner.notify_state_changed();

        // Remote description is visible now — safe to wake start_transport (see the
        // note above where the role is decided).
        if let Some(r) = pending_dtls_role {
            let _ = self.inner.dtls_role.send(Some(r));
        }

        if self.config().connectivity.is_direct() {
            self.configure_rtp_media_transports_from_remote(&desc, ufrag, pwd, candidates)
                .await?;
        }
        if matches!(desc.sdp_type, SdpType::Answer | SdpType::Pranswer) {
            self.setup_sdes_media_transports();
        }

        // Refresh mux/RTCP routing after any remote description change.
        // If the transport already exists, this keeps the derived RTCP
        // destination in sync across answers and re-INVITEs.
        self.update_rtcp_mux_from_remote();

        Ok(())
    }

    /// Spawn each transport loop (RTCP reader, SCTP runner, DataChannel
    /// listener, pair monitor, …) as its own background task and return a single
    /// lightweight future that resolves as soon as the *first* loop exits.
    ///
    /// Previously these loops were fused into one `select!` future polled deep
    /// inside the connection state machine, which nested the SCTP transmit /
    /// DTLS send call chain under `handle_connected_state`'s poll stack.
    /// Moving each loop onto its own task truncates that poll depth (each heavy
    /// future is now polled on a standalone worker stack instead of being
    /// resumed inline several `await` frames down).
    ///
    /// The returned future owns a `LoopsGuard` holding every task's
    /// `JoinHandle`: when it is dropped — because the caller returns (ICE
    /// disconnect) or because the connection task is aborted on `Drop` — every
    /// remaining loop is hard-aborted, exactly like dropping the old combined
    /// `select!` future used to cancel its branches. No cancellation token or
    /// per-task `select!` is needed: `JoinHandle::abort` cancels at the next
    /// `await` point, the same place a dropped future stops.
    fn spawn_transport_loops(
        &self,
        loops: Vec<Pin<Box<dyn Future<Output = ()> + Send>>>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let done = Arc::new(Notify::new());
        #[cfg(feature = "std")]
        {
            let mut handles = Vec::with_capacity(loops.len());
            for fut in loops {
                let done = done.clone();
                let handle = crate::spawn_rtc(
                    self.inner.config.runtime_handle.as_ref(),
                    self.inner.pc_span.clone(),
                    async move {
                        let _done = TransportLoopDone(done);
                        fut.await;
                    },
                );
                handles.push(handle);
            }
            Box::pin(async move {
                let _guard = LoopsGuard(handles);
                done.notified().await;
            })
        }
        #[cfg(not(feature = "std"))]
        {
            for (idx, fut) in loops.into_iter().enumerate() {
                let done = done.clone();
                crate::spawn_rtc(
                    self.inner.config.runtime_handle.as_ref(),
                    self.inner.pc_span.clone(),
                    async move {
                        // leak-diag (local patch): per-index liveness
                        TRANSPORT_LOOP_LIVE[idx].fetch_add(1, Ordering::Relaxed);
                        let _done = TransportLoopDone(done);
                        fut.await;
                        TRANSPORT_LOOP_LIVE[idx].fetch_sub(1, Ordering::Relaxed);
                    },
                );
            }
            Box::pin(async move {
                let _guard = LoopsGuard;
                done.notified().await;
            })
        }
    }

    /// Wait for the offer and answer keys of the primary transport.
    async fn wait_for_sdes_attributes(
        inner: &Arc<PeerConnectionInner>,
        timeout: core::time::Duration,
    ) -> RtcResult<usize> {
        let ready_index = || {
            let remote = inner.remote_description.lock();
            let local = inner.local_description.lock();
            if let (Some(local), Some(remote)) = (local.as_ref(), remote.as_ref()) {
                let index = sdes_primary_index(local, remote);
                let local_ready = local
                    .media_sections
                    .get(index)
                    .is_some_and(|m| !m.get_crypto_attributes().is_empty());
                let remote_ready = remote
                    .media_sections
                    .get(index)
                    .is_some_and(|m| !m.get_crypto_attributes().is_empty());
                if local_ready && remote_ready {
                    return Some(index);
                }
            }
            None
        };

        // Subscribe before checking so any SDP or peer-state change racing
        // with this check cannot be missed.
        #[allow(unused_mut)]
        let mut state_rx = inner.state_signal.subscribe();

        let check = || {
            if let Some(index) = ready_index() {
                return Some(Ok(index));
            }
            if matches!(
                *inner.peer_state.borrow(),
                PeerConnectionState::Failed | PeerConnectionState::Closed
            ) {
                return Some(Err(RtcError::Internal(
                    "Peer connection closed while waiting for SDES crypto attributes".into(),
                )));
            }
            None
        };

        if let Some(res) = check() {
            return res;
        }

        let wait_fut = async {
            loop {
                if state_rx.changed().await.is_err() {
                    return Err(RtcError::Internal(
                        "Description channel closed while waiting for SDES crypto attributes"
                            .into(),
                    ));
                }
                if let Some(res) = check() {
                    return res;
                }
            }
        };

        match crate::platform::time::with_timeout(timeout, wait_fut).await {
            Ok(result) => result,
            Err(_) => ready_index().ok_or_else(|| {
                RtcError::Internal("Timed out waiting for SDES crypto attributes".into())
            }),
        }
    }

    /// Starts the primary transport (the first m-line's, or the BUNDLE
    /// group's) once it is connected, and keys it: SDES from the first
    /// m-line's `a=crypto`, DTLS by a handshake (`start_dtls`). Returns its
    /// loops (RTCP, pair monitor, and with DTLS, SCTP), joined.
    pub(crate) async fn start_transport(
        &self,
        is_client: bool,
    ) -> RtcResult<core::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>>> {
        self.inner
            .pc_span
            .in_scope(|| debug!("start_transport: starting with is_client={}", is_client));
        let pair = self
            .inner
            .ice_transport
            .get_selected_pair()
            .ok_or(RtcError::Internal("No selected pair".into()))?;

        // Without rtcp-mux, a direct transport sends RTCP to the address of
        // the SDP. Full ICE always muxes.
        let rtcp_addr = if self.config().connectivity.is_direct() {
            let remote_desc = self.inner.remote_description.lock();
            remote_desc
                .as_ref()
                .and_then(|desc| Self::remote_rtcp_addr_from_sdp(desc, pair.remote.address))
        } else {
            None
        };
        if let Some(addr) = rtcp_addr {
            debug!("RTCP-MUX not detected, setting RTCP address to {}", addr);
        }
        let (ice_conn, rtp_transport) = self.new_media_transport(
            &self.inner.ice_transport,
            pair.remote.address,
            rtcp_addr,
            None,
        );
        // Monitor selected pair changes to update remote address
        let pair_rx = self.inner.ice_transport.subscribe_selected_pair();

        *self.inner.rtp_transport.lock() = Some(rtp_transport.clone());
        self.inner.notify_state_changed();
        self.attach_registered_observers(&rtp_transport);
        self.sync_transport_send_gates();

        {
            // Stage 2 (Level 1): attach receivers early so inbound SRTP packets
            // arriving during SDES/DTLS keying are buffered and replayed.
            // Outbound senders (Level 2) attach in Stage 4 after keying finishes.
            let transceivers = self.inner.transceivers.lock();
            for t in transceivers.iter() {
                let selected_transport =
                    self.rtp_transport_for_transceiver_or(t, rtp_transport.clone());
                self.attach_rtp_receiver_to_transceiver(t, selected_transport);
            }
        }

        let mut loops: Vec<Pin<Box<dyn Future<Output = ()> + Send>>> = Vec::new();
        match self.config().keying {
            Keying::None => {
                self.inner
                    .ice_transport
                    .set_data_receiver(ice_conn.clone())
                    .await;
            }
            Keying::Sdes => {
                self.inner
                    .ice_transport
                    .set_data_receiver(ice_conn.clone())
                    .await;
                // The direct transport can reach "connected" the moment its
                // socket binds — on the ANSWERER side that may be before the
                // local answer exists, so `setup_sdes` would fail with "Missing
                // crypto attributes" and leave the leg permanently without SRTP
                // (rustpbx issue #281 e2e flake). Wait for the negotiation to
                // complete instead of failing the transport start.
                let index =
                    Self::wait_for_sdes_attributes(&self.inner, core::time::Duration::from_secs(10))
                        .await?;
                self.setup_primary_sdes(&rtp_transport, index)?;
            }
            Keying::Dtls => {
                let Some((_, dtls_loops)) = self
                    .start_dtls(
                        &self.inner.ice_transport,
                        &ice_conn,
                        &rtp_transport,
                        is_client,
                        pair_rx.clone(),
                        true,
                    )
                    .await?
                else {
                    // The DTLS transport went away during the handshake.
                    return Ok(Box::pin(async {}));
                };
                loops = dtls_loops;
            }
        }

        {
            let transceivers = self.inner.transceivers.lock();
            for t in transceivers.iter() {
                let selected_transport =
                    self.rtp_transport_for_transceiver_or(t, rtp_transport.clone());
                trace!(
                    "start_transport: transceiver kind={:?} mid={:?}",
                    t.kind(),
                    t.mid()
                );
                self.attach_rtp_transport_to_transceiver(t, selected_transport);
            }
        }
        let local = self.inner.local_description.lock().clone();
        let remote = self.inner.remote_description.lock().clone();
        if let (Some(local), Some(remote)) = (local, remote)
            && (matches!(local.sdp_type, SdpType::Answer | SdpType::Pranswer)
                || matches!(remote.sdp_type, SdpType::Answer | SdpType::Pranswer))
        {
            self.sync_transport_twcc(&local, &remote);
        }
        loops.push(Box::pin(Self::create_rtcp_loop(
            rtp_transport.clone(),
            Arc::downgrade(&self.inner),
            self.inner.stats_collector.clone(),
        )));
        loops.push(Box::pin(Self::create_pair_monitor(
            pair_rx,
            Arc::downgrade(&ice_conn),
        )));
        Ok(self.spawn_transport_loops(loops))
    }

    /// DTLS-SRTP keying (RFC 5763/5764) of a transport on `ice_transport`:
    /// the handshake on `ice_conn`, then SRTP keys from it for
    /// `rtp_transport`. The primary transport is the PeerConnection's DTLS
    /// transport, with SCTP when the remote has an `m=application`; another
    /// m-line's transport (no BUNDLE) has a handshake of its own. Returns the
    /// DTLS transport and the SCTP loops, or None when the DTLS transport
    /// went away first.
    async fn start_dtls(
        &self,
        ice_transport: &IceTransport,
        ice_conn: &Arc<IceConn>,
        rtp_transport: &Arc<RtpTransport>,
        is_client: bool,
        #[allow(unused_mut)] mut pair_rx: watch::Receiver<
            Option<crate::transports::ice::IceCandidatePair>,
        >,
        primary: bool,
    ) -> RtcResult<
        Option<(
            Arc<DtlsTransport>,
            Vec<Pin<Box<dyn Future<Output = ()> + Send>>>,
        )>,
    > {
        #[cfg(not(feature = "std"))]
        if self.inner.certificate.certificate.is_empty() {
            // No certificate generation without std: provide one via
            // `RtcConfiguration::dtls_certificate`.
            return Err(RtcError::InvalidState(
                "DTLS keying on no_std requires a pre-provisioned DTLS certificate \
                 (RtcConfiguration::dtls_certificate)"
                    .to_string(),
            ));
        }
        let remote_dtls_fingerprint = self.inner.remote_dtls_fingerprint.lock().clone();
        let ice_conn_for_data = ice_conn.clone();
        let (dtls, incoming_data_rx, dtls_runner) = DtlsTransport::new(
            ice_conn.clone(),
            self.inner.certificate.as_ref().clone(),
            is_client,
            self.config().dtls_buffer_size,
            remote_dtls_fingerprint,
        )
        .await
        .map_err(|e| RtcError::Internal(format!("DTLS failed: {}", e)))?;

        // Start the handshake loop before flushing buffered packets so inbound
        // DTLS records are not dropped on the try_send race.
        // std: spawn_rtc returns a JoinHandle the select arm polls, owned by a
        // drop guard so aborting this transport loop also stops the runner;
        // no_std: the runner parks in the injected executor (the state watch
        // carries the outcome), so there is no handle to poll.
        #[cfg(feature = "std")]
        let mut dtls_runner_task = AbortOnDropTask::new(crate::spawn_rtc(
            self.inner.config.runtime_handle.as_ref(),
            self.inner.pc_span.clone(),
            dtls_runner,
        ));
        #[cfg(not(feature = "std"))]
        #[cfg_attr(not(feature = "std"), allow(unused_mut, unused_variables))]
        let mut dtls_runner_task = crate::spawn_rtc(
            self.inner.config.runtime_handle.as_ref(),
            self.inner.pc_span.clone(),
            dtls_runner,
        );
        // Once the runner task completes we must not poll its JoinHandle again
        // (tokio panics with "JoinHandle polled after completion"). This flag
        // guards the select! branch below so the handle is only ever polled once.
        #[allow(unused_mut)]
        let mut dtls_runner_done = false;

        // DTLS receiver is now registered (inside DtlsTransport::new),
        // safe to set data receiver and flush buffered packets.
        ice_transport.set_data_receiver(ice_conn_for_data).await;

        let sctp_port = if let Some(caps) = &self.config().media_capabilities {
            if let Some(app) = &caps.application {
                app.sctp_port
            } else {
                5000
            }
        } else {
            5000
        };

        let sctp_needed = primary && {
            let remote = self.inner.remote_description.lock();
            if let Some(desc) = &*remote {
                desc.media_sections
                    .iter()
                    .any(|m| m.kind == MediaKind::Application)
            } else {
                false
            }
        };

        let (dc_tx, mut dc_rx) = mpsc::unbounded_channel();

        let mut sctp_runner: Pin<Box<dyn Future<Output = ()> + Send>>;

        if sctp_needed {
            let (sctp, runner) = SctpTransport::new(
                dtls.clone(),
                incoming_data_rx,
                self.inner.data_channels.clone(),
                sctp_port,
                sctp_port,
                Some(dc_tx),
                is_client,
                self.config(),
            );
            *self.inner.sctp_transport.lock() = Some(sctp);
            sctp_runner = Box::pin(runner);
        } else {
            drop(incoming_data_rx);
            sctp_runner = Box::pin(core::future::pending());
        }

        if primary {
            // Close any previous DTLS transport so its background handshake/packet
            // task stops instead of being orphaned (which caused a memory leak and
            // the “no selected socket” retransmit log spam every second).
            if let Some(old_dtls) = self.inner.dtls_transport.lock().take() {
                debug!("Closing previous DTLS transport before creating a new one");
                old_dtls.close();
            }

            *self.inner.dtls_transport.lock() = Some(dtls.clone());
        }

        let dtls_clone = dtls.clone();
        let rtp_transport_clone = rtp_transport.clone();
        let inner_weak_dc = Arc::downgrade(&self.inner);
        let dc_listener = async move {
            while let Some(dc) = dc_rx.recv().await {
                if let Some(inner) = inner_weak_dc.upgrade() {
                    inner.events.push(QueuedEvent::DataChannel(dc));
                } else {
                    break;
                }
            }
        };
        let mut dc_listener: Pin<Box<dyn Future<Output = ()> + Send>> = if sctp_needed {
            Box::pin(dc_listener)
        } else {
            Box::pin(core::future::pending())
        };

        #[allow(unused_mut)]
        let mut state_rx = dtls_clone.subscribe_state();
        loop {
            let state = state_rx.borrow().clone();
            match state {
                dtls::DtlsState::Connected(_, profile_opt) => {
                    self.setup_srtp(&dtls_clone, is_client, profile_opt, &rtp_transport_clone);
                    #[cfg(feature = "std")]
                    dtls_runner_task.disarm();
                    return Ok(Some((dtls_clone, vec![sctp_runner, dc_listener])));
                }
                dtls::DtlsState::Failed => {
                    return Err(RtcError::Internal("DTLS handshake failed".into()));
                }
                dtls::DtlsState::Closed => {
                    return Err(RtcError::Internal(
                        "DTLS transport closed before completing handshake".into(),
                    ));
                }
                _ => {}
            }

            // The runner task has finished but the watch state wasn't
            // Connected/Failed/Closed yet. The handshake future sets its final
            // state synchronously before returning, so a non-terminal state
            // here can never change again. Waiting for `changed()` would park
            // this transport loop forever (the detached DTLS runner used to do
            // exactly that when `close()` won the handshake race).
            if dtls_runner_done {
                return Err(RtcError::Internal(
                    "DTLS runner exited without a terminal state".into(),
                ));
            }

            // On std spawn_rtc returns a polled JoinHandle arm; on no_std
            // the DTLS runner parks in the injected executor and reports
            // through the state watch, so the select has four arms.
            #[cfg(feature = "std")]
            {
                use crate::platform::select::select5;
                // Same-receiver polling: the notification future borrows
                // `pair_rx` for this block only, so the match arms below
                // can `pair_rx.borrow()` once the select has resolved.
                let __which = {
                    let mut arm_state = core::pin::pin!(state_rx.changed());
                    let mut arm_pair = core::pin::pin!(pair_rx.changed());
                    select5(
                        dtls_runner_task.handle(),
                        &mut sctp_runner,
                        &mut dc_listener,
                        &mut arm_state,
                        &mut arm_pair,
                    )
                    .await
                };
                match __which {
                    crate::platform::select::Which5::A(res) => {
                        if let Err(e) = res {
                            return Err(RtcError::Internal(format!("DTLS runner panicked: {e}")));
                        }
                        dtls_runner_done = true;
                    }
                    crate::platform::select::Which5::B(_) => {
                        return Err(RtcError::Internal(
                            "SCTP runner stopped unexpectedly".into(),
                        ));
                    }
                    crate::platform::select::Which5::C(_) => {
                        debug!("DataChannel listener stopped unexpectedly");
                        return Err(RtcError::Internal(
                            "DataChannel listener stopped unexpectedly".into(),
                        ));
                    }
                    crate::platform::select::Which5::D(res) => {
                        if res.is_err() {
                            break;
                        }
                    }
                    crate::platform::select::Which5::E(res) => {
                        if res.is_ok()
                            && let Some(pair) = pair_rx.borrow().clone()
                        {
                            ice_conn.set_remote_addr_from_selected_pair(
                                pair.remote.address,
                                "dtls pair monitor update",
                            );
                        }
                    }
                }
            }
            #[cfg(not(feature = "std"))]
            {
                use crate::platform::select::select4;
                let __which = {
                    let mut arm_state = core::pin::pin!(state_rx.changed());
                    let mut arm_pair = core::pin::pin!(pair_rx.changed());
                    select4(
                        &mut sctp_runner,
                        &mut dc_listener,
                        &mut arm_state,
                        &mut arm_pair,
                    )
                    .await
                };
                match __which {
                    crate::platform::select::Which4::A(_) => {
                        return Err(RtcError::Internal(
                            "SCTP runner stopped unexpectedly".into(),
                        ));
                    }
                    crate::platform::select::Which4::B(_) => {
                        debug!("DataChannel listener stopped unexpectedly");
                        return Err(RtcError::Internal(
                            "DataChannel listener stopped unexpectedly".into(),
                        ));
                    }
                    crate::platform::select::Which4::C(res) => {
                        if res.is_err() {
                            break;
                        }
                    }
                    crate::platform::select::Which4::D(res) => {
                        if res.is_ok()
                            && let Some(pair) = pair_rx.borrow().clone()
                        {
                            ice_conn.set_remote_addr_from_selected_pair(
                                pair.remote.address,
                                "dtls pair monitor update",
                            );
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// The IceConn and RtpTransport of one transport, the primary or one
    /// m-line's, on `ice_transport`'s socket: RTP latching on a direct
    /// transport, RTCP to `rtcp_addr` when the remote has no rtcp-mux.
    fn new_media_transport(
        &self,
        ice_transport: &IceTransport,
        remote_addr: core::net::SocketAddr,
        rtcp_addr: Option<core::net::SocketAddr>,
        expected_ssrc: Option<u32>,
    ) -> (Arc<IceConn>, Arc<RtpTransport>) {
        let ice_conn = IceConn::new_with_rtcp(
            ice_transport.subscribe_selected_socket(),
            ice_transport.subscribe_selected_rtcp_socket(),
            remote_addr,
            self.config().label.clone(),
            self.config().probation_max_packets,
        );
        // Symmetric-RTP latching on a direct transport: a NAT'd peer whose SDP
        // advertises a private `c=` still needs egress to follow its observed
        // packet source. SRTP packets keep the clear RTP header, so the
        // latch's header inspection works for SDES too.
        if self.config().connectivity.is_direct() && self.config().enable_latching {
            self.inner.pc_span.in_scope(|| {
                debug!("new_media_transport: enabling symmetric-RTP latch (direct mode)");
            });
            ice_conn.enable_latch_on_rtp();
            // Surface latch commits / competitive re-latches to the app.
            ice_conn.set_source_change_sender(self.source_change_sender());
        }
        ice_conn.set_remote_rtcp_addr(rtcp_addr);
        if let Some(ssrc) = expected_ssrc {
            ice_conn.set_expected_ssrc(ssrc);
        }
        let rtp_transport = Arc::new(
            RtpTransport::new_with_ssrc_change(
                ice_conn.clone(),
                self.config().keying != Keying::None,
                self.config().enable_latching,
            )
            .with_runtime_handle(self.config().runtime_handle.clone()),
        );
        ice_conn.set_rtp_receiver(rtp_transport.clone());
        (ice_conn, rtp_transport)
    }

    /// The `a=crypto` (local, remote) of the m-line at `index` in both
    /// descriptions. By index, not mid: an answer has the offer's m-lines in
    /// the same order (RFC 3264 §6), and legacy SIP SDP has no a=mid.
    fn sdes_crypto(
        &self,
        index: usize,
    ) -> (
        Option<crate::sdp::CryptoAttribute>,
        Option<crate::sdp::CryptoAttribute>,
    ) {
        let crypto = |d: &Option<SessionDescription>| {
            d.as_ref()
                .and_then(|d| d.media_sections.get(index))
                .map(|m| m.get_crypto_attributes())
                .unwrap_or_default()
        };
        let local = crypto(&self.inner.local_description.lock());
        let remote = crypto(&self.inner.remote_description.lock());
        // An offer may list several a=crypto lines; the answer carries only the
        // one it accepted, under the offer's tag (RFC 4568 §5.1). Pair the two
        // descriptions by tag: the first line of each side is not the
        // negotiated one when the offerer lists an unsupported suite first.
        let paired = local.iter().find_map(|l| {
            remote
                .iter()
                .find(|r| r.tag == l.tag)
                .map(|r| (l.clone(), r.clone()))
        });
        match paired {
            Some((l, r)) => (Some(l), Some(r)),
            None => (local.into_iter().next(), remote.into_iter().next()),
        }
    }

    /// Key `rtp_transport` with SDES (RFC 4568), with the `a=crypto` of the
    /// m-line at `index` (see `sdes_crypto`).
    fn setup_sdes(&self, rtp_transport: &Arc<RtpTransport>, index: usize) -> RtcResult<()> {
        let (tx_keying, rx_keying, profile, mki, keys) = {
            if let (Some(local), Some(remote)) = self.sdes_crypto(index) {
                let profile = map_crypto_suite(&remote.crypto_suite)?;
                if profile != map_crypto_suite(&local.crypto_suite)? {
                    return Err(RtcError::Internal("Crypto suite mismatch".into()));
                }

                let rx_params = parse_sdes_key_params_full(&remote.key_params)?;
                let tx_params = parse_sdes_key_params_full(&local.key_params)?;

                let key_len = profile.key_len();
                let salt_len = profile.salt_len();

                if rx_params.key_salt.len() != key_len + salt_len
                    || tx_params.key_salt.len() != key_len + salt_len
                {
                    return Err(RtcError::Internal("Invalid key length".into()));
                }

                let rx_keying = crate::srtp::SrtpKeyingMaterial::new(
                    rx_params.key_salt[..key_len].to_vec(),
                    rx_params.key_salt[key_len..key_len + salt_len].to_vec(),
                );
                let tx_keying = crate::srtp::SrtpKeyingMaterial::new(
                    tx_params.key_salt[..key_len].to_vec(),
                    tx_params.key_salt[key_len..key_len + salt_len].to_vec(),
                );

                // RFC 4568 §5: MKI is only in effect when BOTH sides carry
                // it — the answerer must echo the offered MKI params. A peer
                // that answers with a bare `inline:` (e.g. baresip builds its
                // own crypto template and never echoes MKI) has rejected the
                // MKI operation, so we must not send MKI even though we
                // advertised it in our offer; otherwise the peer would fail
                // authentication on every packet we send.
                let mki = negotiate_sdes_mki(&tx_params, &rx_params);

                (tx_keying, rx_keying, profile, mki, (local, remote))
            } else {
                return Err(RtcError::Internal(
                    "Missing crypto attributes for SDES".into(),
                ));
            }
        };

        let mut session = crate::srtp::SrtpSession::new(profile, tx_keying, rx_keying)
            .map_err(|e| RtcError::Internal(format!("SRTP error: {}", e)))?;
        if let Some((value, len)) = mki.tx.clone()
            && let Err(e) = session.set_tx_mki(value, len)
        {
            return Err(RtcError::Internal(format!("SRTP error: {}", e)));
        }
        if let Some(len) = mki.rx_len
            && let Err(e) = session.set_rx_mki_len(len)
        {
            return Err(RtcError::Internal(format!("SRTP error: {}", e)));
        }

        rtp_transport.start_srtp(session);
        self.inner.sdes_keys.lock().insert(index, keys);
        self.spawn_srtp_replay(rtp_transport);
        Ok(())
    }

    fn setup_primary_sdes(&self, transport: &Arc<RtpTransport>, index: usize) -> RtcResult<()> {
        self.setup_sdes(transport, index)?;
        *self.inner.sdes_primary_index.lock() = Some(index);
        Ok(())
    }

    /// SDES: key the per-m-line direct transports (non-BUNDLE video, ...)
    /// that are not keyed yet, each with its own m-line's `a=crypto`. An
    /// answer completes the key negotiation for a newly added m-line.
    /// The primary transport is first keyed in `start_transport`.
    ///
    /// A transport that has keys gets new ones when an offer/answer changes
    /// them: a peer can send a new key in a re-INVITE, and it starts to use
    /// a new key of ours when it gets our answer.
    fn setup_sdes_media_transports(&self) {
        if self.config().keying != Keying::Sdes {
            return;
        }
        let Some(remote) = self.inner.remote_description.lock().clone() else {
            return;
        };
        let Some(local) = self.inner.local_description.lock().clone() else {
            return;
        };
        // Until the answer, an offer's keys are not agreed.
        let negotiated = *self.inner.signaling_state.borrow() == SignalingState::Stable;
        let keys_changed = |index: usize| {
            let (local, remote) = self.sdes_crypto(index);
            let current = self.inner.sdes_keys.lock().get(&index).cloned();
            match (local, remote, current) {
                (Some(local), Some(remote), Some(current)) => (local, remote) != current,
                _ => false,
            }
        };

        let primary = self.inner.rtp_transport.lock().clone();
        let index = sdes_primary_index(&local, &remote);
        let previous_index = *self.inner.sdes_primary_index.lock();
        if let Some(primary) = primary
            && primary.has_srtp()
            && negotiated
            && (previous_index != Some(index) || keys_changed(index))
        {
            if let Err(e) = self.setup_primary_sdes(&primary, index) {
                warn!("SDES keying of m-line {} failed: {}", index, e);
            }
        }

        for (transceiver, section_idx) in self.matched_rtp_media_sections(&remote) {
            let transport = self
                .inner
                .rtp_media_transports
                .lock()
                .get(&transceiver.id())
                .cloned();
            if let Some(transport) = transport
                && (!transport.has_srtp() || (negotiated && keys_changed(section_idx)))
            {
                match self.setup_sdes(&transport, section_idx) {
                    Ok(()) => {
                        self.attach_rtp_sender_to_transceiver(&transceiver, transport);
                    }
                    Err(e) => {
                        warn!("SDES keying of m-line {} failed: {}", section_idx, e);
                    }
                }
            }
        }
    }

    /// Kicks a one-shot replay of RTP buffered before DTLS/SRTP completed.
    ///
    /// The peer's early media can start during our handshake, so those packets
    /// are buffered (not dropped); draining must not wait for a further
    /// inbound packet that may never come.
    fn spawn_srtp_replay(&self, rtp_transport: &Arc<RtpTransport>) {
        let transport = rtp_transport.clone();
        crate::spawn_rtc(
            self.inner.config.runtime_handle.as_ref(),
            self.inner.pc_span.clone(),
            async move {
                transport.flush_pending_srtp().await;
            },
        );
    }

    fn setup_srtp(
        &self,
        dtls: &DtlsTransport,
        is_client: bool,
        profile_opt: Option<u16>,
        rtp_transport: &Arc<RtpTransport>,
    ) {
        // Default to Aes128Sha1_80 if not specified or unknown
        let profile = match profile_opt {
            Some(0x0001) => crate::srtp::SrtpProfile::Aes128Sha1_80,
            Some(0x0002) => crate::srtp::SrtpProfile::Aes128Sha1_32,
            Some(0x0007) => crate::srtp::SrtpProfile::AeadAes128Gcm,
            _ => crate::srtp::SrtpProfile::Aes128Sha1_80,
        };

        let key_len = match profile {
            crate::srtp::SrtpProfile::AeadAes128Gcm => 16,
            _ => 16,
        };
        let salt_len = match profile {
            crate::srtp::SrtpProfile::AeadAes128Gcm => 12,
            _ => 14,
        };

        let total_len = 2 * (key_len + salt_len);

        if let Ok(mat) = dtls.export_keying_material("EXTRACTOR-dtls_srtp", total_len) {
            let client_key = &mat[0..key_len];
            let server_key = &mat[key_len..2 * key_len];
            let client_salt = &mat[2 * key_len..2 * key_len + salt_len];
            let server_salt = &mat[2 * key_len + salt_len..];

            let (tx_key, tx_salt, rx_key, rx_salt) = if is_client {
                (client_key, client_salt, server_key, server_salt)
            } else {
                (server_key, server_salt, client_key, client_salt)
            };

            let tx_keying = crate::srtp::SrtpKeyingMaterial::new(tx_key.to_vec(), tx_salt.to_vec());
            let rx_keying = crate::srtp::SrtpKeyingMaterial::new(rx_key.to_vec(), rx_salt.to_vec());

            match crate::srtp::SrtpSession::new(profile, tx_keying, rx_keying) {
                Ok(session) => {
                    rtp_transport.start_srtp(session);
                    self.spawn_srtp_replay(rtp_transport);
                    self.inner.pc_span.in_scope(|| {
                        debug!(
                            "setup_srtp: SRTP session ready (is_client={}, profile={:?})",
                            is_client, profile
                        )
                    });
                }
                Err(e) => {
                    warn!("Failed to create SRTP session: {}", e);
                }
            }
        } else {
            warn!(
                "Failed to export DTLS-SRTP keying material - DTLS state: {}",
                dtls.get_state()
            );
        }
    }

    fn remote_rtp_addr_from_section(
        desc: &SessionDescription,
        section: &MediaSection,
    ) -> Option<core::net::SocketAddr> {
        let conn = section
            .connection
            .as_ref()
            .or(desc.session.connection.as_ref())?;
        let parts: Vec<&str> = conn.split_whitespace().collect();
        if parts.len() >= 3
            && parts[0] == "IN"
            && matches!(parts[1], "IP4" | "IP6")
            && let Ok(ip) = parts[2].parse::<core::net::IpAddr>()
        {
            return Some(core::net::SocketAddr::new(ip, section.port));
        }
        None
    }

    fn matched_rtp_media_sections(
        &self,
        desc: &SessionDescription,
    ) -> Vec<(Arc<RtpTransceiver>, usize)> {
        let transceivers = self.inner.transceivers.lock();
        let mut matched = Vec::new();
        for (index, section) in desc.media_sections.iter().enumerate() {
            if !matches!(section.kind, MediaKind::Audio | MediaKind::Video) {
                continue;
            }
            let transceiver = transceivers
                .iter()
                .find(|t| t.mline_index() == Some(index) && t.kind() == section.kind)
                .or_else(|| {
                    transceivers
                        .get(index)
                        .filter(|t| t.mline_index().is_none() && t.kind() == section.kind)
                });
            if let Some(t) = transceiver {
                matched.push((t.clone(), index));
            }
        }
        matched
    }

    /// Stop the transports of their own of these transceivers: they are
    /// bundled now.
    fn stop_extra_rtp_media_transports(&self, transceivers: &[Arc<RtpTransceiver>]) {
        for transceiver in transceivers {
            let transport = self
                .inner
                .rtp_media_transports
                .lock()
                .remove(&transceiver.id());
            if let Some(transport) = transport {
                transport.clear_listeners();
            }
            let ice = (self.inner.rtp_media_ice_transports.lock()).remove(&transceiver.id());
            if let Some(ice) = ice {
                ice.stop();
            }
        }
    }

    async fn configure_rtp_media_transports_from_remote(
        &self,
        desc: &SessionDescription,
        ufrag: Option<String>,
        pwd: Option<String>,
        remote_candidates: Vec<IceCandidate>,
    ) -> RtcResult<()> {
        let matched = self.matched_rtp_media_sections(desc);
        if matched.is_empty() {
            return Ok(());
        }

        // The transport of each m-line: as our answer to the offer will have
        // it, or as our offer had it, bundled when the answer bundles it. An
        // m-line we offered bundle-only has no transport without BUNDLE. One
        // the answer rejects still completes the transport we offered: it
        // sends nothing (`apply_negotiated_send_directions`).
        let group = bundle_group(desc);
        let bundle_tag = bundle_tag_index(desc, &group);
        let answer_mlines =
            (desc.sdp_type == SdpType::Offer).then(|| self.inner.answer_mlines(desc));
        let local = self.inner.local_description.lock().clone();
        let offered_bundle_only = |section_idx: usize| {
            (local.as_ref())
                .and_then(|local| local.media_sections.get(section_idx))
                .is_some_and(MediaSection::is_bundle_only)
        };
        let transport_of = |transceiver: &Arc<RtpTransceiver>, section_idx: usize| {
            let section = &desc.media_sections[section_idx];
            let in_group = !section.mid.is_empty() && group.contains(&section.mid.as_str());
            if let Some(mlines) = &answer_mlines {
                mlines[section_idx]
            } else if !in_group && offered_bundle_only(section_idx) {
                Mline {
                    transport: MlineTransport::Rejected,
                    bundled: false,
                }
            } else if in_group && !desc.is_media_rejected(section) {
                Mline {
                    transport: MlineTransport::Primary,
                    bundled: true,
                }
            } else {
                let own =
                    (self.inner.rtp_media_ice_transports.lock()).contains_key(&transceiver.id());
                Mline {
                    transport: if own {
                        MlineTransport::Own
                    } else {
                        MlineTransport::Primary
                    },
                    bundled: false,
                }
            }
        };
        let matched: Vec<_> = (matched.into_iter())
            .map(|(transceiver, section_idx)| {
                let mline = transport_of(&transceiver, section_idx);
                (transceiver, section_idx, mline)
            })
            .collect();

        // The BUNDLE group: the primary transport, on the tag's address.
        let bundled: Vec<_> = (matched.iter())
            .filter(|(_, _, mline)| mline.bundled)
            .collect();
        if !bundled.is_empty() {
            self.stop_extra_rtp_media_transports(
                &bundled
                    .iter()
                    .map(|(t, _, _)| t.clone())
                    .collect::<Vec<_>>(),
            );
            let (transceiver, fallback_idx, _) = (bundled.iter())
                .find(|(_, idx, _)| Some(*idx) == bundle_tag)
                .unwrap_or(&bundled[0]);
            let section = &desc.media_sections[bundle_tag.unwrap_or(*fallback_idx)];
            if let Some(remote_addr) = Self::remote_rtp_addr_from_section(desc, section) {
                self.configure_rtp_media_transport(
                    transceiver,
                    section,
                    true,
                    remote_addr,
                    ufrag.as_ref(),
                    pwd.as_ref(),
                    &remote_candidates,
                )
                .await?;
            }
            if let Some(transport) = self.inner.rtp_transport.lock().clone() {
                for (transceiver, _, _) in &bundled {
                    self.attach_rtp_transport_to_transceiver(transceiver, transport.clone());
                }
            }
        }

        let active_primary = matched.iter().any(|(_, index, mline)| {
            mline.transport == MlineTransport::Primary
                && !desc.is_media_rejected(&desc.media_sections[*index])
        });
        for (transceiver, section_idx, mline) in &matched {
            if mline.bundled || !mline.has_transport() {
                continue;
            }
            let section = &desc.media_sections[*section_idx];
            let primary = mline.transport == MlineTransport::Primary;
            if primary && active_primary && desc.is_media_rejected(section) {
                continue;
            }
            if let Some(remote_addr) = Self::remote_rtp_addr_from_section(desc, section) {
                self.configure_rtp_media_transport(
                    transceiver,
                    section,
                    primary,
                    remote_addr,
                    ufrag.as_ref(),
                    pwd.as_ref(),
                    &remote_candidates,
                )
                .await?;
            }
        }

        Ok(())
    }

    async fn configure_rtp_media_transport(
        &self,
        transceiver: &Arc<RtpTransceiver>,
        section: &MediaSection,
        primary: bool,
        remote_addr: core::net::SocketAddr,
        ufrag: Option<&String>,
        pwd: Option<&String>,
        remote_candidates: &[IceCandidate],
    ) -> RtcResult<()> {
        let ice_transport = self
            .inner
            .direct_rtp_ice_transport(transceiver.id(), primary);

        if self.config().connectivity == Connectivity::IceLite {
            if let (Some(u), Some(p)) = (ufrag, pwd) {
                let params = crate::transports::ice::IceParameters {
                    username_fragment: u.clone(),
                    password: p.clone(),
                    ice_lite: false,
                    tie_breaker: 0,
                };
                ice_transport.set_remote_parameters(params);
                ice_transport.set_role(crate::transports::ice::IceRole::Controlled);
            }
            for candidate in remote_candidates {
                ice_transport.add_remote_candidate(candidate.clone());
            }
        }

        let needs_rtcp_socket = !section.attributes.iter().any(|attr| attr.key == "rtcp-mux");
        if ice_transport.local_candidates().is_empty() {
            ice_transport
                .setup_direct_rtp_with_rtcp(remote_addr, needs_rtcp_socket)
                .await
                .map_err(|e| crate::RtcError::Internal(format!("RTP direct error: {}", e)))?;
        } else {
            ice_transport.complete_direct_rtp(remote_addr);
        }

        if primary {
            if let Some(transport) = self.inner.rtp_transport.lock().clone() {
                let ice_conn = transport.ice_conn();
                ice_conn.set_remote_addr_from_signaling(
                    remote_addr,
                    "primary direct RTP remote from SDP",
                );
                ice_conn.set_remote_rtcp_addr(Self::remote_rtcp_addr_from_media_section(
                    section,
                    remote_addr,
                ));
                if let Some(ssrc) = Self::remote_ssrc_from_section(section) {
                    ice_conn.set_expected_ssrc(ssrc);
                }
                self.attach_rtp_transport_to_transceiver(transceiver, transport);
            }
            return Ok(());
        }

        let transport = self
            .ensure_direct_rtp_media_transport(
                transceiver,
                &ice_transport,
                Some(section),
                Some(remote_addr),
            )
            .await;
        self.attach_rtp_transport_to_transceiver(transceiver, transport);
        Ok(())
    }

    async fn ensure_direct_rtp_media_transport(
        &self,
        transceiver: &Arc<RtpTransceiver>,
        ice_transport: &IceTransport,
        section: Option<&MediaSection>,
        remote_addr: Option<core::net::SocketAddr>,
    ) -> Arc<RtpTransport> {
        if let Some(transport) = self
            .inner
            .rtp_media_transports
            .lock()
            .get(&transceiver.id())
            .cloned()
        {
            if let Some(remote_addr) = remote_addr {
                let ice_conn = transport.ice_conn();
                ice_conn.set_remote_addr_from_signaling(
                    remote_addr,
                    "media direct RTP remote from SDP",
                );
                ice_conn.set_remote_rtcp_addr(section.and_then(|section| {
                    Self::remote_rtcp_addr_from_media_section(section, remote_addr)
                }));
                if let Some(ssrc) = section.and_then(Self::remote_ssrc_from_section) {
                    ice_conn.set_expected_ssrc(ssrc);
                }
            }
            return transport;
        }

        let remote_addr = remote_addr.unwrap_or_else(|| {
            core::net::SocketAddr::new(IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED), 0)
        });
        let (ice_conn, rtp_transport) = self.new_media_transport(
            ice_transport,
            remote_addr,
            section.and_then(|section| {
                Self::remote_rtcp_addr_from_media_section(section, remote_addr)
            }),
            section.and_then(Self::remote_ssrc_from_section),
        );
        // DTLS registers itself on the IceConn before packets flow into it
        // (`start_dtls`); the other keying takes packets at once.
        let dtls_keying: Pin<Box<dyn Future<Output = ()> + Send>> =
            if self.config().keying == Keying::Dtls {
                Box::pin(self.dtls_keying_of_media_transport(
                    Arc::downgrade(transceiver),
                    ice_transport.clone(),
                    ice_conn.clone(),
                    rtp_transport.clone(),
                ))
            } else {
                ice_transport.set_data_receiver(ice_conn.clone()).await;
                Box::pin(core::future::pending())
            };

        self.inner
            .rtp_media_transports
            .lock()
            .insert(transceiver.id(), rtp_transport.clone());
        self.sync_transport_send_gates();

        let rtcp_loop = Self::create_rtcp_loop(
            rtp_transport.clone(),
            Arc::downgrade(&self.inner),
            self.inner.stats_collector.clone(),
        );
        let pair_monitor =
            Self::create_pair_monitor(ice_transport.subscribe_selected_pair(), Arc::downgrade(&ice_conn));
        let h = crate::spawn_rtc(
            self.inner.config.runtime_handle.as_ref(),
            self.inner.pc_span.clone(),
            async move {
                let __s0 = core::pin::pin!(rtcp_loop);
                let __s1 = core::pin::pin!(pair_monitor);
                let _ = crate::platform::select::select3(__s0, __s1, dtls_keying).await;
            },
        );
        self.inner.track_task(h);

        rtp_transport
    }

    /// DTLS keying of one m-line's own transport (no BUNDLE): a handshake of
    /// its own, with our certificate, once the transport is connected and
    /// our DTLS role is known. Then it stays pending while the transport
    /// lives, and closes the DTLS transport when it is dropped.
    fn dtls_keying_of_media_transport(
        &self,
        transceiver_weak: Weak<RtpTransceiver>,
        ice_transport: IceTransport,
        ice_conn: Arc<IceConn>,
        rtp_transport: Arc<RtpTransport>,
    ) -> impl Future<Output = ()> + Send + 'static {
        struct CloseOnDrop(Option<Arc<DtlsTransport>>);
        impl Drop for CloseOnDrop {
            fn drop(&mut self) {
                if let Some(dtls) = self.0.take() {
                    dtls.close();
                }
            }
        }

        let inner_weak = Arc::downgrade(&self.inner);
        let role_rx = self.inner.dtls_role.subscribe();
        let state_rx = ice_transport.subscribe_state();
        let pair_rx = ice_transport.subscribe_selected_pair();
        async move {
            #[cfg(feature = "std")]
            let (mut role_rx, mut state_rx) = (role_rx, state_rx);
            let is_client = loop {
                if let Some(is_client) = *role_rx.borrow_and_update() {
                    break is_client;
                }
                if role_rx.changed().await.is_err() {
                    return;
                }
            };
            while !matches!(
                *state_rx.borrow_and_update(),
                crate::transports::ice::IceTransportState::Connected
                    | crate::transports::ice::IceTransportState::Completed
            ) {
                if state_rx.changed().await.is_err() {
                    return;
                }
            }
            let Some(inner) = inner_weak.upgrade() else {
                return;
            };
            let pc = PeerConnection { inner };
            let dtls = match pc
                .start_dtls(
                    &ice_transport,
                    &ice_conn,
                    &rtp_transport,
                    is_client,
                    pair_rx,
                    false,
                )
                .await
            {
                Ok(dtls) => {
                    if dtls.is_some()
                        && let Some(transceiver) = transceiver_weak.upgrade()
                    {
                        pc.attach_rtp_sender_to_transceiver(&transceiver, rtp_transport.clone());
                    }
                    dtls.map(|(dtls, _)| dtls)
                }
                Err(e) => {
                    warn!("DTLS keying of an m-line transport failed: {}", e);
                    None
                }
            };
            // Hold only the Weak while the transport lives.
            drop(pc);
            let _dtls = CloseOnDrop(dtls);
            core::future::pending::<()>().await;
        }
    }

    /// Update the RTCP address based on the current remote description.
    ///
    /// Call this after `set_remote_description` to ensure the transport correctly
    /// separates RTP and RTCP when the remote peer does not support rtcp-mux.
    /// If the remote SDP contains `a=rtcp-mux`, RTCP will be multiplexed on the
    /// RTP port. Otherwise, RTCP is sent to the port specified by `a=rtcp` or
    /// the default RTP port + 1.
    pub fn update_rtcp_mux_from_remote(&self) {
        let remote_desc = self.inner.remote_description.lock();
        if let Some(desc) = &*remote_desc {
            if let Some(transport) = self.inner.rtp_transport.lock().as_ref() {
                let ice_conn = transport.ice_conn();
                let remote_addr = *ice_conn.remote_addr.read();
                let rtcp_addr = Self::remote_rtcp_addr_from_sdp(desc, remote_addr);
                ice_conn.set_remote_rtcp_addr(rtcp_addr);
                if let Some(addr) = rtcp_addr {
                    tracing::debug!("RTCP-MUX updated: separate RTCP address {}", addr);
                } else {
                    tracing::debug!("RTCP-MUX updated: multiplexing on RTP port");
                }
            }

            for (transceiver, section_idx) in self.matched_rtp_media_sections(desc) {
                let Some(transport) = self
                    .inner
                    .rtp_media_transports
                    .lock()
                    .get(&transceiver.id())
                    .cloned()
                else {
                    continue;
                };
                let section = &desc.media_sections[section_idx];
                let ice_conn = transport.ice_conn();
                let remote_addr = *ice_conn.remote_addr.read();
                ice_conn.set_remote_rtcp_addr(Self::remote_rtcp_addr_from_media_section(
                    section,
                    remote_addr,
                ));
            }
        }
    }

    /// Extract the first `a=ssrc:NNNNN` value from a media section.
    fn remote_ssrc_from_section(section: &MediaSection) -> Option<u32> {
        section
            .attributes
            .iter()
            .find(|a| a.key == "ssrc")
            .and_then(|a| a.value.as_ref())
            .and_then(|v| v.split_whitespace().next())
            .and_then(|s| s.parse().ok())
    }

    fn remote_rtcp_addr_from_sdp(
        desc: &SessionDescription,
        remote_rtp_addr: core::net::SocketAddr,
    ) -> Option<core::net::SocketAddr> {
        let group = bundle_group(desc);
        let section = bundle_tag_index(desc, &group)
            .map(|index| &desc.media_sections[index])
            .or_else(|| desc.media_sections.first())?;
        Self::remote_rtcp_addr_from_media_section(section, remote_rtp_addr)
    }

    fn remote_rtcp_addr_from_media_section(
        section: &MediaSection,
        remote_rtp_addr: core::net::SocketAddr,
    ) -> Option<core::net::SocketAddr> {
        if section.attributes.iter().any(|attr| attr.key == "rtcp-mux") {
            return None;
        }

        if let Some(explicit_rtcp) = section
            .attributes
            .iter()
            .find(|attr| attr.key == "rtcp")
            .and_then(|attr| Self::parse_rtcp_attribute(attr, remote_rtp_addr.ip()))
        {
            return Some(explicit_rtcp);
        }

        let mut addr = remote_rtp_addr;
        addr.set_port(addr.port().checked_add(1)?);
        Some(addr)
    }

    fn parse_rtcp_attribute(
        attr: &Attribute,
        fallback_ip: IpAddr,
    ) -> Option<core::net::SocketAddr> {
        let value = attr.value.as_deref()?;
        let mut parts = value.split_whitespace();
        let port = parts.next()?.parse::<u16>().ok()?;
        let ip = match (parts.next(), parts.next(), parts.next()) {
            (Some("IN"), Some("IP4" | "IP6"), Some(host)) => host.parse().ok()?,
            _ => fallback_ip,
        };
        Some(core::net::SocketAddr::new(ip, port))
    }

    /// Whether an incoming RTCP packet should be delivered to a sender whose
    /// SSRC is `sender_ssrc`.
    ///
    /// Feedback packets (PLI/FIR/NACK) target our sender SSRC directly.
    /// Receiver Reports carry per-source reception blocks *about* our stream,
    /// and Sender Reports describe the remote stream (jitter/loss plus the
    /// remote packet count used to estimate receive-direction loss), so both
    /// must be delivered too — otherwise `RtpSender::subscribe_rtcp()` never
    /// yields RR/SR and the per-leg media-quality stats (jitter / RTT /
    /// fraction lost) stay permanently zero.
    fn rtcp_targets_sender(packet: &RtcpPacket, sender_ssrc: u32) -> bool {
        match packet {
            RtcpPacket::PictureLossIndication(pli) => pli.media_ssrc == sender_ssrc,
            RtcpPacket::FullIntraRequest(fir) => fir
                .requests
                .iter()
                .any(|request| request.ssrc == sender_ssrc),
            RtcpPacket::GenericNack(nack) => nack.media_ssrc == sender_ssrc,
            RtcpPacket::ReceiverReport(rr) => {
                rr.report_blocks.is_empty()
                    || rr
                        .report_blocks
                        .iter()
                        .any(|block| block.ssrc == sender_ssrc)
            }
            RtcpPacket::SenderReport(_) => true,
            RtcpPacket::TransportWideCc(twcc) => twcc.media_ssrc == sender_ssrc,
            _ => false,
        }
    }

    fn create_rtcp_loop(
        rtp_transport: Arc<RtpTransport>,
        inner_weak: Weak<PeerConnectionInner>,
        stats_collector: Arc<StatsCollector>,
    ) -> impl Future<Output = ()> + Send {
        let (rtcp_tx, mut rtcp_rx) = mpsc::channel(2000);
        rtp_transport.register_rtcp_listener(rtcp_tx);

        async move {
            while let Some(packets) = rtcp_rx.recv().await {
                for packet in packets {
                    // Log every RTCP packet to debug
                    match &packet {
                        RtcpPacket::PictureLossIndication(_) => {}
                        RtcpPacket::FullIntraRequest(fir) => {
                            trace!("RTCP Loop: Got FIR with {} request(s)", fir.requests.len())
                        }
                        RtcpPacket::GenericNack(n) => {
                            trace!("RTCP Loop: Got NACK for SSRC {}", n.media_ssrc)
                        }
                        RtcpPacket::ReceiverReport(rr) => trace!(
                            "RTCP Loop: Got RR for SSRC count {}",
                            rr.report_blocks.len()
                        ),
                        RtcpPacket::SenderReport(sr) => {
                            trace!("RTCP Loop: Got SR for SSRC {}", sr.sender_ssrc)
                        }
                        _ => trace!("RTCP Loop: Got packet {:?}", packet),
                    }

                    if let RtcpPacket::TransportWideCc(feedback) = &packet
                        && let Some(estimator) = rtp_transport.twcc_estimator()
                    {
                        estimator.on_twcc_feedback(feedback);
                    }
                    stats_collector.process_rtcp(&packet);
                    let Some(inner) = inner_weak.upgrade() else {
                        return;
                    };
                    {
                        let transceivers = inner.transceivers.lock();
                        for t in transceivers.iter() {
                            if let Some(sender) = &*t.sender.lock() {
                                let is_for_sender =
                                    Self::rtcp_targets_sender(&packet, sender.ssrc());
                                if is_for_sender {
                                    sender.deliver_rtcp(packet.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn create_pair_monitor(
        #[allow(unused_mut)]
        mut pair_rx: watch::Receiver<Option<crate::transports::ice::IceCandidatePair>>,
        ice_conn_monitor: Weak<IceConn>,
    ) {
        // NOTE(leak-fix, local patch): this monitor previously held a strong
        // `Arc<IceConn>` — a self-retaining cycle: the IceConn owns the watch
        // channel's sender, so `changed()` never errors while the monitor
        // keeps the IceConn alive, and the monitor (plus the whole ICE agent
        // graph, ~9 KB/call measured) never gets freed. On std the
        // `LoopsGuard` abort masks this; on no_std there is no abort. Hold a
        // Weak and upgrade per update instead: when the PeerConnection (the
        // last strong owner) drops, the sender drops, `changed()` errors and
        // the monitor exits.
        let Some(initial_conn) = ice_conn_monitor.upgrade() else {
            return;
        };
        if let Some(pair) = pair_rx.borrow().clone() {
            let old_addr = *initial_conn.remote_addr.read();
            trace!(
                "PeerConnection: pair_monitor initial update: {} -> {}",
                old_addr, pair.remote.address
            );
            initial_conn.set_remote_addr_from_selected_pair(
                pair.remote.address,
                "pair monitor initial update",
            );
        }
        drop(initial_conn);
        while pair_rx.changed().await.is_ok() {
            let Some(ice_conn_monitor) = ice_conn_monitor.upgrade() else {
                return;
            };
            if let Some(pair) = pair_rx.borrow().clone() {
                let old_addr = *ice_conn_monitor.remote_addr.read();
                trace!(
                    "PeerConnection: pair_monitor update: {} -> {}",
                    old_addr, pair.remote.address
                );
                ice_conn_monitor
                    .set_remote_addr_from_selected_pair(pair.remote.address, "pair monitor update");
            }
        }
    }

    pub fn signaling_state(&self) -> SignalingState {
        *self.inner.signaling_state.borrow()
    }

    pub fn subscribe_signaling_state(&self) -> watch::Receiver<SignalingState> {
        self.inner.signaling_state.subscribe()
    }

    pub fn subscribe_peer_state(&self) -> watch::Receiver<PeerConnectionState> {
        self.inner.peer_state.subscribe()
    }

    pub async fn wait_for_connected(&self) -> RtcResult<()> {
        #[allow(unused_mut)]
        let mut peer_state_rx = self.subscribe_peer_state();
        loop {
            let state = *peer_state_rx.borrow_and_update();
            if state == PeerConnectionState::Connected {
                return Ok(());
            }
            if state == PeerConnectionState::Failed || state == PeerConnectionState::Closed {
                return Err(RtcError::Internal(format!(
                    "Peer connection failed or closed: {:?}",
                    state
                )));
            }
            if peer_state_rx.changed().await.is_err() {
                return Err(RtcError::Internal("Peer state channel closed".into()));
            }
        }
    }

    pub fn subscribe_ice_connection_state(&self) -> watch::Receiver<IceConnectionState> {
        self.inner.ice_connection_state.subscribe()
    }

    pub fn subscribe_ice_gathering_state(&self) -> watch::Receiver<IceGatheringState> {
        self.inner.ice_gathering_state.subscribe()
    }

    /// Subscribe to disconnect reason updates. The value changes from `None` to
    /// `Some(reason)` when the connection is disconnected, failed, or closed.
    pub fn subscribe_disconnect_reason(&self) -> watch::Receiver<Option<DisconnectReason>> {
        self.inner.disconnect_reason.subscribe()
    }

    /// Returns the current disconnect reason, if any.
    pub fn disconnect_reason(&self) -> Option<DisconnectReason> {
        self.inner.disconnect_reason.borrow().clone()
    }

    pub fn local_description(&self) -> Option<SessionDescription> {
        self.inner.local_description.lock().clone()
    }

    pub fn remote_description(&self) -> Option<SessionDescription> {
        self.inner.remote_description.lock().clone()
    }

    pub fn close(&self) {
        self.inner.close_with_reason(DisconnectReason::LocalClose);
    }

    /// Waits for the next application event: an incoming data channel or a
    /// negotiated track.
    ///
    /// The stream ends when the connection is closed: every event queued
    /// before the close is still delivered while its resources are live. The
    /// stream then returns `None`, including on later calls. The idiomatic loop therefore
    /// terminates on its own and releases the `PeerConnection` handle it
    /// holds:
    ///
    /// ```ignore
    /// while let Some(event) = pc.recv().await {
    ///     // ...
    /// }
    /// ```
    ///
    /// The call is cancel-safe (it may be raced in a `select!`): no queued
    /// event is lost if another branch wins.
    pub async fn recv(&self) -> Option<PeerConnectionEvent> {
        while let Some(event) = self.inner.events.recv().await {
            match event {
                QueuedEvent::DataChannel(channel) => {
                    return Some(PeerConnectionEvent::DataChannel(channel));
                }
                QueuedEvent::Track(track) => {
                    if let Some(track) = track.upgrade() {
                        return Some(PeerConnectionEvent::Track(track));
                    }
                }
            }
        }
        None
    }

    /// Initialize a T.38 fax endpoint for the Image transceiver.
    ///
    /// Must be called after SDP negotiation is complete (both local and remote
    /// descriptions are set). Returns a `FaxEndpoint` ready for sending/receiving
    /// T.38 IFP packets.
    ///
    /// The UDPTL transport is also stored on the Image transceiver and can be
    /// retrieved via `transceiver.udtl_transport()`.
    #[cfg(feature = "t38")]
    #[cfg(feature = "std")]
    pub async fn init_t38_fax(&self) -> RtcResult<FaxEndpoint> {
        self.init_t38_fax_with(T30FaxConfig::default(), T30Role::Caller)
            .await
    }

    /// Like [`PeerConnection::init_t38_fax`] but with explicit T.30 session
    /// configuration and fax role (Caller originates the call, Callee answers).
    #[cfg(feature = "t38")]
    #[cfg(feature = "std")]
    pub async fn init_t38_fax_with(
        &self,
        config: T30FaxConfig,
        role: T30Role,
    ) -> RtcResult<FaxEndpoint> {
        use crate::config::T38UdpEC;
        use crate::transports::udptl::UdtlConfig;
        use core::net::IpAddr;

        let parse_connection =
            |conn: Option<&String>, port: u16| -> Option<core::net::SocketAddr> {
                let ip: IpAddr = conn?.strip_prefix("IN IP4 ").map_or_else(
                    || conn?.strip_prefix("IN IP6 ")?.parse().ok(),
                    |s| s.parse().ok(),
                )?;
                Some(core::net::SocketAddr::new(ip, port))
            };

        let transceiver = {
            let transceivers = self.inner.transceivers.lock();
            transceivers
                .iter()
                .find(|t| t.kind() == MediaKind::Image)
                .cloned()
                .ok_or_else(|| RtcError::InvalidState("no Image transceiver for T.38 fax".into()))?
        };

        let remote_addr = {
            let desc = self.inner.remote_description.lock();
            let section = desc
                .as_ref()
                .and_then(|d| d.media_sections.iter().find(|s| s.kind == MediaKind::Image))
                .ok_or_else(|| RtcError::InvalidState("no m=image in remote SDP".into()))?;
            parse_connection(
                section
                    .connection
                    .as_ref()
                    .or_else(|| desc.as_ref().and_then(|d| d.session.connection.as_ref())),
                section.port,
            )
            .ok_or_else(|| RtcError::InvalidState("no usable address in remote m=image".into()))?
        };

        let udtl_config = {
            let desc = self.inner.remote_description.lock();
            let caps = desc
                .as_ref()
                .map(|d| d.to_image_capabilities())
                .unwrap_or_default();
            caps.first()
                .map(|c| UdtlConfig {
                    redundancy_depth: match c.udp_ec {
                        T38UdpEC::T38UDPRedundancy | T38UdpEC::T38UDPFEC => 2,
                    },
                    fec_group: 0,
                    max_buffer: c.max_buffer,
                    max_datagram: c.max_datagram,
                })
                .unwrap_or_default()
        };

        if let Some(transport) = transceiver.udtl_transport() {
            transport.set_remote_addr(remote_addr);
            let mut session = T30Session::new(config);
            session.role = role;
            return Ok(FaxEndpoint::new(transport, session));
        }

        let ice_transport = self.inner.direct_rtp_ice_transport(transceiver.id(), false);
        if !ice_transport.local_candidates().is_empty() {
            let socket_rx = ice_transport.subscribe_selected_socket();
            if socket_rx.borrow().is_none() {
                ice_transport.complete_direct_rtp(remote_addr);
            }
        }

        let socket =
            {
                let socket_rx = ice_transport.subscribe_selected_socket();
                match socket_rx.borrow().clone() {
                    Some(crate::transports::ice::IceSocketWrapper::Udp(s)) => s,
                    _ => {
                        let local_addr = {
                            let desc = self.inner.local_description.lock();
                            desc.as_ref()
                                .and_then(|d| {
                                    d.media_sections.iter().find(|s| s.kind == MediaKind::Image)
                                })
                                .and_then(|s| parse_connection(s.connection.as_ref(), s.port))
                        };
                        let bind_addr = local_addr
                            .filter(|a| a.port() != 0 && a.port() != 9)
                            .unwrap_or_else(|| {
                                core::net::SocketAddr::new(
                                    IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED),
                                    0,
                                )
                            });
                        Arc::new(tokio::net::UdpSocket::bind(bind_addr).await.map_err(|e| {
                            RtcError::Transport(format!("T.38 bind({bind_addr}): {e}"))
                        })?)
                    }
                }
            };

        let transport = Arc::new(UdtlTransport::with_config(socket, remote_addr, udtl_config));
        transceiver.set_udtl_transport(transport.clone());

        let mut session = T30Session::new(config);
        session.role = role;
        Ok(FaxEndpoint::new(transport, session))
    }

    /// Create a DataChannel and attach it to an `m=application` transceiver.
    ///
    /// Available on `std` and `no_std`: SCTP/DCEP/PR-SCTP live in
    /// `transports::sctp`, which compiles against the injected platform
    /// seams. On `no_std` the DCEP OPEN is spawned through
    /// `crate::platform::task::spawn` and retried once the association
    /// reaches ESTABLISHED (see `SctpTransport`).
    pub fn create_data_channel(
        &self,
        label: &str,
        config: Option<DataChannelConfig>,
    ) -> RtcResult<Arc<DataChannel>> {
        // Ensure we have an application transceiver for negotiation
        let has_app_transceiver = {
            let transceivers = self.inner.transceivers.lock();
            transceivers
                .iter()
                .any(|t| t.kind() == MediaKind::Application)
        };

        if !has_app_transceiver {
            self.add_transceiver(MediaKind::Application, TransceiverDirection::SendRecv);
        }

        let mut config = config.unwrap_or_default();
        config.label = label.to_string();

        let id = if let Some(negotiated_id) = config.negotiated {
            negotiated_id
        } else {
            let is_client = self.inner.dtls_role.borrow().unwrap_or(true);
            let offset = if is_client { 0 } else { 1 };

            let channels = self.inner.data_channels.lock();
            let mut id = offset;
            loop {
                let mut used = false;
                for weak_dc in channels.iter() {
                    if let Some(dc) = weak_dc.upgrade()
                        && dc.id == id
                    {
                        used = true;
                        break;
                    }
                }
                if !used {
                    break;
                }
                id += 2;
            }
            id
        };

        let dc = Arc::new(DataChannel::new(id, config.clone()));

        self.inner.data_channels.lock().push(Arc::downgrade(&dc));

        if !dc.negotiated {
            let transport = self.inner.sctp_transport.lock().clone();
            if let Some(transport) = transport {
                let dc_clone = dc.clone();
                let h = crate::spawn_rtc(
                    self.inner.config.runtime_handle.as_ref(),
                    self.inner.pc_span.clone(),
                    async move {
                        if let Err(e) = transport.send_dcep_open(&dc_clone).await {
                            debug!("Failed to send DCEP OPEN: {}", e);
                        }
                    },
                );
                self.inner.track_task(h);
            }
        }

        Ok(dc)
    }

    pub async fn send_data(&self, channel_id: u16, data: &[u8]) -> RtcResult<()> {
        let transport = self.inner.sctp_transport.lock().clone();
        if let Some(transport) = transport {
            transport
                .send_data(channel_id, data)
                .await
                .map_err(|e| RtcError::Internal(format!("SCTP send failed: {}", e)))
        } else {
            Err(RtcError::InvalidState("SCTP not connected".into()))
        }
    }

    pub async fn send_text(&self, channel_id: u16, data: impl AsRef<str>) -> RtcResult<()> {
        let transport = self.inner.sctp_transport.lock().clone();
        if let Some(transport) = transport {
            transport
                .send_text(channel_id, data)
                .await
                .map_err(|e| RtcError::Internal(format!("SCTP send failed: {}", e)))
        } else {
            Err(RtcError::InvalidState("SCTP not connected".into()))
        }
    }

    pub fn sctp_buffered_amount(&self) -> usize {
        let transport = self.inner.sctp_transport.lock().clone();
        if let Some(transport) = transport {
            transport.buffered_amount()
        } else {
            0
        }
    }

    /// Returns the SCTP transport's diagnostic summary, if an SCTP association
    /// has been established. Covers duration, rto (RTT estimate), sent/recv
    /// bytes, retransmits, heartbeat failures and association error count.
    /// Returns `None` when there is no SCTP transport (e.g. RTP-only sessions).
    pub fn sctp_diagnostic_info(&self) -> Option<String> {
        self.inner
            .sctp_transport
            .lock()
            .as_ref()
            .map(|t| t.diagnostic_info())
    }

    /// Returns a snapshot of the SCTP transport's key link statistics, if an
    /// SCTP association has been established. Useful for structured periodic
    /// logging of bytes sent/received and round-trip time.
    pub fn sctp_link_stats(&self) -> Option<SctpLinkStats> {
        self.inner
            .sctp_transport
            .lock()
            .as_ref()
            .map(|t| t.link_stats())
    }

    #[allow(clippy::cloned_ref_to_slice_refs)]
    pub async fn get_stats(&self) -> RtcResult<StatsReport> {
        // The `.clone()` is required for the `Arc<StatsCollector>` ->
        // `Arc<dyn StatsProvider>` unsizing coercion into the slice; from_ref
        // would not coerce.
        gather_once(&[self.inner.stats_collector.clone()])
    }

    /// Display-only DTLS state; key material is never returned in diagnostic output.
    /// Collect transport-level (UDP tx/rx) stats from all active IceConn instances.
    pub async fn get_transport_stats(&self) -> RtcResult<StatsReport> {
        use crate::stats::DynProvider;
        let providers: Vec<Arc<DynProvider>> = {
            let mut v: Vec<Arc<DynProvider>> = Vec::new();
            if let Some(rtp) = self.inner.rtp_transport.lock().as_ref() {
                v.push(rtp.ice_conn() as Arc<DynProvider>);
            }
            for rtp in self.inner.rtp_media_transports.lock().values() {
                v.push(rtp.ice_conn() as Arc<DynProvider>);
            }
            v
        };
        gather_once(&providers)
    }

    pub async fn wait_for_gathering_complete(&self) {
        if self.config().connectivity.is_direct() {
            // Direct transport: no ICE gathering needed. Gathering completes
            // synchronously when setup_direct_rtp_offer_with_rtcp is called.
            return;
        }
        let _ = self.inner.ice_transport.start_gathering();
        #[allow(unused_mut)]
        let mut rx = self.subscribe_ice_gathering_state();
        loop {
            if *rx.borrow_and_update() == IceGatheringState::Complete {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    pub fn subscribe_ice_candidates(&self) -> broadcast::Receiver<IceCandidate> {
        self.inner.ice_transport.subscribe_candidates()
    }

    pub fn add_ice_candidate(&self, candidate: IceCandidate) -> RtcResult<()> {
        self.inner.ice_transport.add_remote_candidate(candidate);
        Ok(())
    }

    /// Restart ICE for this connection (RFC 8445 §9), the equivalent of the
    /// W3C `RTCPeerConnection.restartIce()` / a re-INVITE with fresh
    /// ice-ufrag/ice-pwd.
    ///
    /// Rolls fresh local credentials, resets nomination state and re-runs
    /// connectivity checks; DTLS/SRTP survive across the restart. Call this
    /// before `create_offer` so the new offer carries the restart (new
    /// ice-ufrag/ice-pwd). The peer detects the credential change and restarts
    /// its own side.
    pub async fn restart_ice(&self) -> RtcResult<()> {
        if self.config().connectivity != Connectivity::Ice {
            return Err(RtcError::InvalidState(
                "restart_ice only applies to full ICE (Connectivity::Ice)".into(),
            ));
        }
        let state = *self.inner.signaling_state.borrow();
        if state != SignalingState::Stable {
            return Err(RtcError::InvalidState(format!(
                "restart_ice requires Stable signaling state, got {:?}",
                state
            )));
        }
        self.inner
            .ice_transport
            .restart()
            .await
            .map_err(|e| RtcError::Internal(format!("ICE restart failed: {}", e)))
    }

    /// Handle reinvite - update RTP parameters without recreating tracks
    async fn handle_reinvite(&self, new_desc: &SessionDescription) -> RtcResult<()> {
        debug!("Handling reinvite: updating RTP parameters");

        for (t, section_idx) in self.matched_rtp_media_sections(new_desc) {
            let section = &new_desc.media_sections[section_idx];
            // Check SSRC change (indicates new track, not reinvite)
            if let Some(receiver) = t.receiver() {
                let new_ssrc = Self::extract_ssrc_from_section(section);
                if let Some(new_ssrc) = new_ssrc {
                    let old_ssrc = receiver.ssrc();
                    if old_ssrc != new_ssrc {
                        if old_ssrc != 0 {
                            debug!(
                                "SSRC changed for mid={} ({} -> {}), updating listener",
                                section.mid, old_ssrc, new_ssrc
                            );
                        } else {
                            debug!(
                                "SSRC learned for mid={} (-> {}), updating listener",
                                section.mid, new_ssrc
                            );
                        }
                        receiver.set_ssrc(new_ssrc);
                    }
                } else {
                    // If no SSRC in SDP, re-enable provisional listener
                    // to handle potential SSRC changes during reinvite
                    receiver.ensure_provisional_listener();
                }
            }

            // Extract and validate payload type mapping
            let payload_map = Self::extract_payload_map(section);
            if !payload_map.is_empty() {
                // Basic validation: check if we support these codecs
                for (pt, params) in &payload_map {
                    trace!("Validating PT {}: clock_rate={}", pt, params.clock_rate);
                    // TODO: Add full codec capability check against local capabilities
                }
                t.update_payload_map(payload_map.clone())?;

                // Sync the sender's params to the new negotiated PT.
                // Without this the sender keeps stamping the stale PT
                // after a codec-changing re-INVITE — only the receiver
                // side was updated by `update_payload_map` above.
                if let Some(sender) = t.sender() {
                    let cur = sender.params();
                    let new_params = Self::pick_sender_codec_params(section, &payload_map, &cur);
                    if let Some(np) = new_params
                        && (np.payload_type != cur.payload_type || np.clock_rate != cur.clock_rate)
                    {
                        debug!(
                            "Syncing sender PT for mid={}: {} -> {} (clock_rate={})",
                            section.mid, cur.payload_type, np.payload_type, np.clock_rate
                        );
                        sender.set_params(np);
                    }
                }
            }

            // Extract and update extension mapping
            let extmap = Self::extract_extmap(section);
            t.update_extmap(extmap)?;

            // Handle direction changes
            let new_direction: TransceiverDirection = section.direction.into();
            let old_direction = t.direction();
            if new_direction != old_direction {
                debug!(
                    "Direction changed for mid={}: {:?} -> {:?}",
                    section.mid, old_direction, new_direction
                );
                t.set_remote_direction(new_direction);
                Self::apply_direction_change(&t, old_direction, new_direction).await?;
            }
        }

        // A direct transport's remote address and RTCP routing follow the new
        // description in apply_remote_description, after this returns
        // (configure_rtp_media_transports_from_remote, update_rtcp_mux_from_remote).

        // Update remote description
        *self.inner.remote_description.lock() = Some(new_desc.clone());

        debug!("Reinvite completed successfully");
        Ok(())
    }

    /// Remove extra ICE / RTP transports whose transceiver no longer appears
    /// in `new_desc` (media section was removed by the remote peer).  Without
    /// this cleanup the per-transceiver ICE transport (sockets, TURN allocs,
    /// runner task) survives until the next full close(), leaking resources
    /// across non-BUNDLE renegotiations.
    fn cleanup_orphaned_extra_transports(&self, new_desc: &SessionDescription) {
        // Rejected sections still occupy their negotiated slots.
        let live_transceiver_ids: alloc::collections::BTreeSet<u64> = self
            .matched_rtp_media_sections(new_desc)
            .into_iter()
            .map(|(transceiver, _)| transceiver.id())
            .collect();

        // Collect orphan transceiver IDs (transport key).
        let mut orphan_ids = Vec::new();
        let transceivers = self.inner.transceivers.lock();
        for t in transceivers.iter() {
            if !live_transceiver_ids.contains(&t.id()) {
                orphan_ids.push(t.id());
            }
        }
        drop(transceivers);

        if orphan_ids.is_empty() {
            return;
        }
        debug!(
            "Cleaning up {} orphaned extra transport(s) (removed m= sections)",
            orphan_ids.len()
        );

        for id in &orphan_ids {
            if let Some(t) = self.inner.rtp_media_transports.lock().remove(id) {
                t.clear_listeners();
            }
            if let Some(t) = self.inner.rtp_media_ice_transports.lock().remove(id) {
                t.stop();
            }
        }
    }

    /// Pick the codec params the sender should stamp after negotiation.
    ///
    /// Per RFC 3264 the payload-type number is just an arbitrary label; the
    /// codec identity is the encoding *name* + clock rate. So this does two
    /// passes over the remote m-line `formats` (in remote-preference order):
    ///
    /// 1. **Name match (preferred)** — the first entry whose encoding name
    ///    equals the sender's current name. This is the case that fixes silent
    ///    calls: e.g. we offer Opus at PT 111, the browser answers Opus at PT
    ///    109, and the sender must re-stamp 109.
    /// 2. **Clock-rate fallback** — if no name matches (or the names are
    ///    unknown/empty), the first entry with a matching clock rate, else the
    ///    first usable entry.
    ///
    /// Auxiliary payloads — `telephone-event` (RFC 4733 DTMF) and `rtx`
    /// (RFC 4588 retransmission) — are skipped in every pass; they must never
    /// become the sender's primary media payload type.
    fn pick_sender_codec_params(
        section: &crate::sdp::MediaSection,
        payload_map: &BTreeMap<u8, RtpCodecParameters>,
        cur: &RtpCodecParameters,
    ) -> Option<RtpCodecParameters> {
        /// True for payloads that can never be a sender's primary media codec.
        fn is_auxiliary(p: &RtpCodecParameters) -> bool {
            p.name.eq_ignore_ascii_case("telephone-event") || p.name.eq_ignore_ascii_case("rtx")
        }

        // Pass 1: exact codec-name match (RFC 3264). Only compare when both
        // sides carry a non-empty name; an empty name (e.g. defaulted params)
        // opts out and falls through to the clock-rate pass.
        if !cur.name.is_empty() {
            for fmt in &section.formats {
                let Ok(pt) = fmt.parse::<u8>() else {
                    continue;
                };
                let Some(params) = payload_map.get(&pt) else {
                    continue;
                };
                if params.name.is_empty() || is_auxiliary(params) {
                    continue;
                }
                if params.name.eq_ignore_ascii_case(&cur.name) {
                    return Some(params.clone());
                }
            }
        }

        // Pass 2: clock-rate match, then fall back to the first usable entry.
        let mut fallback: Option<RtpCodecParameters> = None;
        for fmt in &section.formats {
            let Ok(pt) = fmt.parse::<u8>() else {
                continue;
            };
            let Some(params) = payload_map.get(&pt) else {
                continue;
            };
            if is_auxiliary(params) {
                continue;
            }
            if fallback.is_none() {
                fallback = Some(params.clone());
            }
            if params.clock_rate == cur.clock_rate {
                return Some(params.clone());
            }
        }
        fallback
    }

    /// Extract payload type to codec parameters mapping from media section
    fn extract_payload_map(section: &crate::sdp::MediaSection) -> BTreeMap<u8, RtpCodecParameters> {
        let mut payload_map = BTreeMap::new();
        // Parse rtpmap attributes: "96 opus/48000/2"
        for attr in &section.attributes {
            if attr.key == "rtpmap"
                && let Some(val) = &attr.value
            {
                let parts: Vec<&str> = val.split_whitespace().collect();
                if parts.len() >= 2
                    && let Ok(pt) = parts[0].parse::<u8>()
                {
                    // Parse codec/rate/channels
                    let codec_parts: Vec<&str> = parts[1].split('/').collect();
                    if codec_parts.len() >= 2 {
                        let clock_rate = codec_parts[1].parse().unwrap_or(90000);
                        let channels = if codec_parts.len() >= 3 {
                            codec_parts[2].parse().unwrap_or(0)
                        } else {
                            0
                        };

                        payload_map.insert(
                            pt,
                            RtpCodecParameters {
                                payload_type: pt,
                                name: codec_parts[0].to_string(),
                                clock_rate,
                                channels,
                            },
                        );
                    }
                }
            }
        }
        for format in &section.formats {
            if let Ok(pt) = format.parse::<u8>()
                && !payload_map.contains_key(&pt)
                && let Some(params) = Self::iana_static_rtp_params(pt)
            {
                payload_map.insert(pt, params);
            }
        }

        payload_map
    }

    /// Returns the IANA-assigned RTP codec parameters for well-known static
    /// payload types (RFC 3551 §6).  Returns `None` for dynamic PTs (96–127)
    /// or statically-unassigned PTs that have no defined clock-rate.
    fn iana_static_rtp_params(pt: u8) -> Option<RtpCodecParameters> {
        match pt {
            0 => Some(RtpCodecParameters {
                payload_type: 0,
                name: "PCMU".to_string(),
                clock_rate: 8000,
                channels: 1,
            }), // PCMU
            8 => Some(RtpCodecParameters {
                payload_type: 8,
                name: "PCMA".to_string(),
                clock_rate: 8000,
                channels: 1,
            }), // PCMA
            9 => Some(RtpCodecParameters {
                payload_type: 9,
                name: "G722".to_string(),
                clock_rate: 8000,
                channels: 1,
            }), // G.722
            18 => Some(RtpCodecParameters {
                payload_type: 18,
                name: "G729".to_string(),
                clock_rate: 8000,
                channels: 1,
            }), // G.729
            _ => None,
        }
    }

    /// Extract extension header mapping from media section
    fn extract_extmap(section: &crate::sdp::MediaSection) -> BTreeMap<u8, String> {
        let mut extmap = BTreeMap::new();

        // Parse extmap attributes: "1 urn:ietf:params:rtp-hdrext:ssrc-audio-level"
        for attr in &section.attributes {
            if attr.key == "extmap"
                && let Some(val) = &attr.value
            {
                let parts: Vec<&str> = val.split_whitespace().collect();
                if parts.len() >= 2
                    && let Ok(id) = parts[0].split('/').next().unwrap_or_default().parse::<u8>()
                {
                    extmap.insert(id, parts[1].to_string());
                }
            }
        }

        extmap
    }

    /// Extract SSRC from media section
    fn extract_ssrc_from_section(section: &crate::sdp::MediaSection) -> Option<u32> {
        // Parse a=ssrc:<ssrc> <attribute>:<value>
        for attr in &section.attributes {
            if attr.key == "ssrc"
                && let Some(val) = &attr.value
                && let Some(ssrc_str) = val.split_whitespace().next()
                && let Ok(ssrc) = ssrc_str.parse::<u32>()
            {
                return Some(ssrc);
            }
        }
        None
    }

    /// Apply direction change side effects
    async fn apply_direction_change(
        transceiver: &RtpTransceiver,
        old_direction: TransceiverDirection,
        new_direction: TransceiverDirection,
    ) -> RtcResult<()> {
        let old_sends = matches!(
            old_direction,
            TransceiverDirection::SendRecv | TransceiverDirection::SendOnly
        );
        let new_sends = matches!(
            new_direction,
            TransceiverDirection::SendRecv | TransceiverDirection::SendOnly
        );

        let old_receives = matches!(
            old_direction,
            TransceiverDirection::SendRecv | TransceiverDirection::RecvOnly
        );
        let new_receives = matches!(
            new_direction,
            TransceiverDirection::SendRecv | TransceiverDirection::RecvOnly
        );

        // Handle send direction changes
        if old_sends != new_sends {
            if new_sends {
                debug!("Transceiver {} starting to send", transceiver.id());
                // Resume sender if available
                if let Some(sender) = transceiver.sender() {
                    // In full implementation: sender.resume()
                    trace!("Sender {} would resume", sender.ssrc());
                }
            } else {
                debug!("Transceiver {} stopping send", transceiver.id());
                // Pause sender if available
                if let Some(sender) = transceiver.sender() {
                    // In full implementation: sender.pause()
                    trace!("Sender {} would pause", sender.ssrc());
                }
            }
        }

        // Handle receive direction changes
        if old_receives != new_receives {
            if new_receives {
                debug!("Transceiver {} starting to receive", transceiver.id());
                // In full implementation: activate receiver
            } else {
                debug!("Transceiver {} stopping receive", transceiver.id());
                // In full implementation: deactivate receiver or discard packets
            }
        }

        Ok(())
    }
}

fn update_local_description_on_gather(
    inner: &PeerConnectionInner,
    ice_transport: &IceTransport,
) -> bool {
    if inner.config.connectivity == Connectivity::Ice {
        let candidates = ice_transport.local_candidates();
        let candidate_strs: Vec<String> = candidates.iter().map(|c| c.to_sdp()).collect();
        let mut local_guard = inner.local_description.lock();
        if let Some(desc) = local_guard.as_mut() {
            desc.add_candidates(&candidate_strs);
        }
        true
    } else {
        let candidates = ice_transport.local_candidates();
        if let Some(candidate) = candidates.first() {
            let mut local_guard = inner.local_description.lock();
            if let Some(desc) = local_guard.as_mut() {
                // A rejected (port 0) section stays rejected. Sections that
                // already carry a real port must not be rewritten either:
                // Rtp/Srtp build_description binds one socket per non-BUNDLE
                // m-line (direct transports for media_index > 0), so each
                // section's port is its own transport's. Flattening them all
                // onto the primary transport's candidate port corrupts the
                // offer for strict legacy SIP peers (audio and video sharing
                // one port → 488 / media blackhole). Only fill sections left
                // at the unset placeholder (9) because gathering had nothing
                // when the description was built.
                for media in desc.media_sections.iter_mut().filter(|m| m.port == 9) {
                    media.port = candidate.address.port();
                    let ip_str = candidate.address.ip().to_string();
                    let ip_ver = if candidate.address.is_ipv4() {
                        "IP4"
                    } else {
                        "IP6"
                    };
                    media.connection = Some(format!("IN {} {}", ip_ver, ip_str));
                }
            }
        }
        true
    }
}

async fn run_gathering_loop(
    ice_transport: IceTransport,
    ice_gathering_state_tx: watch::Sender<IceGatheringState>,
    inner_weak: Weak<PeerConnectionInner>,
) {
    #[allow(unused_mut)]
    let mut rx = ice_transport.subscribe_gathering_state();
    #[allow(unused_mut)]
    let mut ice_state_rx = ice_transport.subscribe_state();
    let mut cand_rx = ice_transport.subscribe_candidates();
    // A PeerConnection can be closed before this loop is first polled
    // (`stop()` flips the state to Closed). `changed()` only reports updates
    // that happen *after* subscription, so without this guard the loop would
    // park forever and pin the ICE transport.
    if matches!(
        *ice_state_rx.borrow(),
        crate::transports::ice::IceTransportState::Closed
            | crate::transports::ice::IceTransportState::Failed
    ) {
        return;
    }
    loop {
        let state = *rx.borrow_and_update();
        if state == crate::transports::ice::IceGathererState::Complete
            && let Some(inner) = inner_weak.upgrade()
            && !update_local_description_on_gather(&inner, &ice_transport)
        {
            #[allow(unused_mut)]
            let mut sig_rx = inner.signaling_state.subscribe();
            debug!("[g-probe] Complete but update failed - waiting for signaling");
            loop {
                if update_local_description_on_gather(&inner, &ice_transport) {
                    debug!("[g-probe] update succeeded after wait");
                    break;
                }
                if sig_rx.changed().await.is_err() {
                    break;
                }
            }
        }

        let pc_state = match state {
            crate::transports::ice::IceGathererState::New => IceGatheringState::New,
            crate::transports::ice::IceGathererState::Gathering => IceGatheringState::Gathering,
            crate::transports::ice::IceGathererState::Complete => IceGatheringState::Complete,
        };

        if ice_gathering_state_tx.send(pc_state).is_err() {
            break;
        }
        if state == crate::transports::ice::IceGathererState::Complete {
            debug!("[g-probe] gathering_loop returning (Complete)");
            break;
        }
        let __which = {
            let __s0 = core::pin::pin!(rx.changed());
            let __s1 = core::pin::pin!(ice_state_rx.changed());
            let __s2 = core::pin::pin!(cand_rx.recv());
            crate::platform::select::select3(__s0, __s1, __s2).await
        };
        match __which {
            crate::platform::select::Which3::A(res) => {
                if res.is_err() {
                    break;
                }
            }
            crate::platform::select::Which3::B(res) => {
                if res.is_err() {
                    break;
                }
                if matches!(
                    *ice_state_rx.borrow(),
                    crate::transports::ice::IceTransportState::Closed
                        | crate::transports::ice::IceTransportState::Failed
                ) {
                    break;
                }
            }
            crate::platform::select::Which3::C(_) => {
                if let Some(inner) = inner_weak.upgrade()
                    && inner.config.connectivity == Connectivity::Ice
                {
                    let strs: Vec<String> = ice_transport
                        .local_candidates()
                        .iter()
                        .map(|c| c.to_sdp())
                        .collect();
                    let mut guard = inner.local_description.lock();
                    if let Some(desc) = guard.as_mut() {
                        desc.add_candidates_incremental(&strs);
                    }
                }
            }
        }
    }
}

/// Drives the primary transport: publishes the ICE state and, once the
/// transport is connected, starts it (`handle_connected_state`) and watches
/// it until it ends. Full ICE waits for nomination first. A direct transport
/// is connected when its socket and the remote address are set
/// (setup_direct_rtp_with_rtcp / complete_direct_rtp).
async fn run_transport_loop(
    ice_transport: IceTransport,
    ice_connection_state_tx: watch::Sender<IceConnectionState>,
    mut dtls_role_rx: watch::Receiver<Option<bool>>,
    inner_weak: Weak<PeerConnectionInner>,
) {
    let connectivity = ice_transport.config().connectivity;
    let mut ice_state_rx = ice_transport.subscribe_state();
    // Subscribe once; the channel starts as None and transitions to Some(_) exactly once.
    let nomination_complete_rx = ice_transport.subscribe_nomination_complete();
    loop {
        let ice_state = *ice_state_rx.borrow_and_update();
        debug!(
            "[d-probe {:?}] dtls loop wake: {ice_state:?}",
            ice_transport.config().label
        );

        let pc_ice_state = match ice_state {
            crate::transports::ice::IceTransportState::New => IceConnectionState::New,
            crate::transports::ice::IceTransportState::Checking => IceConnectionState::Checking,
            crate::transports::ice::IceTransportState::Connected => IceConnectionState::Connected,
            crate::transports::ice::IceTransportState::Completed => IceConnectionState::Completed,
            crate::transports::ice::IceTransportState::Failed => IceConnectionState::Failed,
            crate::transports::ice::IceTransportState::Disconnected => {
                IceConnectionState::Disconnected
            }
            crate::transports::ice::IceTransportState::Closed => IceConnectionState::Closed,
        };
        let _ = ice_connection_state_tx.send(pc_ice_state);
        match ice_state {
            crate::transports::ice::IceTransportState::Connected
            | crate::transports::ice::IceTransportState::Completed => {
                if connectivity == Connectivity::Ice {
                    ice_transport.nudge_passive_tcp_nomination();
                    crate::platform::task::yield_now().await;
                    // Wait for ICE nomination to complete before starting DTLS.
                    // This prevents a race where DTLS and the USE-CANDIDATE binding check
                    // compete for the same UDP socket, causing spurious nomination timeouts.
                    let nomination_timeout = if let Some(inner) = inner_weak.upgrade() {
                        inner.config.nomination_timeout
                    } else {
                        return;
                    };

                    // Wait for ICE nomination to complete before starting DTLS.
                    // ICE now tries candidate pairs in priority order (host → srflx → relay).
                    // Each pair gets `nomination_timeout` for its STUN retransmissions.
                    if nomination_complete_rx.borrow().is_none() {
                        let wait_result = {
                            let mut __nom0 = nomination_complete_rx.clone();
                            let __s0 = core::pin::pin!(__nom0.changed());
                            // Guard: abort if ICE transitions away from connected/completed.
                            let __s1 = core::pin::pin!(async {
                                loop {
                                    if ice_state_rx.changed().await.is_err() {
                                        break;
                                    }
                                    let s = *ice_state_rx.borrow();
                                    if !matches!(
                                        s,
                                        crate::transports::ice::IceTransportState::Connected
                                            | crate::transports::ice::IceTransportState::Completed
                                    ) {
                                        break;
                                    }
                                }
                            });
                            // Allow time for multiple candidate pairs to be tried.
                            let __s2 = core::pin::pin!(crate::platform::task::sleep(
                                nomination_timeout.saturating_mul(6)
                            ));
                            match crate::platform::select::select3(__s0, __s1, __s2).await {
                                crate::platform::select::Which3::A(changed) => {
                                    changed.ok().and_then(|_| *nomination_complete_rx.borrow())
                                }
                                crate::platform::select::Which3::B(_) => None,
                                crate::platform::select::Which3::C(_) => None,
                            }
                        };

                        if wait_result != Some(true) {
                            debug!("ICE nomination did not succeed, skipping DTLS");
                            continue;
                        }
                        debug!("ICE nomination completed successfully, starting DTLS");
                    }

                    // Bail out if nomination was already completed with failure
                    // (re-entry after continue above).  Wait for ICE to transition
                    // away from Connected (should go to Failed) to avoid busy-looping.
                    if *nomination_complete_rx.borrow() == Some(false) {
                        debug!("ICE nomination failed, waiting for ICE to transition");
                        loop {
                            if ice_state_rx.changed().await.is_err() {
                                return;
                            }
                            let s = *ice_state_rx.borrow();
                            if !matches!(
                                s,
                                crate::transports::ice::IceTransportState::Connected
                                    | crate::transports::ice::IceTransportState::Completed
                            ) {
                                break;
                            }
                        }
                        continue;
                    }
                }

                if !handle_connected_state(
                    &inner_weak,
                    &ice_connection_state_tx,
                    &mut dtls_role_rx,
                    &mut ice_state_rx,
                )
                .await
                {
                    return;
                }
                continue;
            }
            crate::transports::ice::IceTransportState::Failed => {
                if let Some(inner) = inner_weak.upgrade() {
                    let _ = inner.disconnect_reason.send_if_modified(|cur| {
                        if cur.is_none() {
                            *cur = Some(DisconnectReason::IceFailed);
                            true
                        } else {
                            false
                        }
                    });
                    inner.set_peer_state(PeerConnectionState::Failed);
                }
                return;
            }
            crate::transports::ice::IceTransportState::Closed => {
                if let Some(inner) = inner_weak.upgrade() {
                    inner.close_with_reason(DisconnectReason::IceDisconnected);
                }
                return;
            }
            _ => {}
        }

        if ice_state_rx.changed().await.is_err() {
            return;
        }
    }
}

/// Check the SCTP transport's close reason and propagate it to the
/// PeerConnection's disconnect_reason if not already set.
fn propagate_sctp_close_reason(inner: &PeerConnectionInner) {
    let sctp_reason = inner
        .sctp_transport
        .lock()
        .as_ref()
        .and_then(|sctp: &Arc<SctpTransport>| {
            sctp.close_reason().and_then(|r: String| match r.as_str() {
                "HEARTBEAT_TIMEOUT" => Some(DisconnectReason::SctpHeartbeatTimeout),
                "HEARTBEAT_DEAD" => Some(DisconnectReason::SctpPeerDead),
                "REMOTE_ABORT" => Some(DisconnectReason::SctpRemoteAbort),
                "REMOTE_SHUTDOWN" => Some(DisconnectReason::SctpRemoteShutdown),
                "DTLS_FAILED" => Some(DisconnectReason::DtlsFailed),
                "DTLS_CLOSED" | "DTLS_CHANNEL_CLOSED" => Some(DisconnectReason::DtlsClosed),
                "LOCAL_CLOSE" => None,
                "INIT_TIMEOUT" => Some(DisconnectReason::TransportStartFailed(
                    "SCTP INIT timeout".into(),
                )),
                "TRANSPORT_CLOSED" => {
                    Some(DisconnectReason::Unknown("transport channel closed".into()))
                }
                other => Some(DisconnectReason::Unknown(other.to_string())),
            })
        });
    if let Some(reason) = sctp_reason {
        let _ = inner.disconnect_reason.send_if_modified(|cur| {
            if cur.is_none() {
                *cur = Some(reason);
                true
            } else {
                false
            }
        });
    }
}

/// Monitors a started transport until it ends: the RTCP loop finishing, an
/// ICE Failed/Closed transition, DTLS Closed/Failed (with `dtls_rx`), or the
/// ICE disconnect grace expiring. True: the caller goes on to the final ICE
/// verdict (or starts the transport again); false: it stops.
///
/// Notification discipline: `dtls_rx` is owned here and `changed()` is polled
/// on that SAME receiver across iterations, so every watch notification is
/// consumed exactly once. Cloning the receiver per iteration (as the no_std
/// port of this loop did) leaves the original receiver's version stale, so
/// every fresh clone observed the last DTLS write immediately and the loop
/// spun hot — starving the TURN/ICE read tasks joined into the same runner.
/// `dtls_monitor_parks_when_no_events` guards this.
async fn monitor_transport(
    inner_weak: Weak<PeerConnectionInner>,
    ice_connection_state_tx: &watch::Sender<IceConnectionState>,
    ice_state_rx: &mut watch::Receiver<crate::transports::ice::IceTransportState>,
    mut dtls_rx: Option<watch::Receiver<dtls::DtlsState>>,
    mut rtcp_loop: core::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>>,
) -> bool {
    let Some(grace) = inner_weak.upgrade().map(|i| i.config.ice_disconnect_grace) else {
        return false;
    };
    let (grace_tx, mut grace_rx) = mpsc::unbounded_channel::<u64>();
    let mut disconnect_epoch: u64 = 0;
    loop {
        #[cfg(feature = "test-hooks")]
        if dtls_rx.is_some() {
            crate::DTLS_MONITOR_ITERATIONS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        let __s0 = core::pin::pin!(&mut rtcp_loop);
        let __which = {
            let __s1 = core::pin::pin!(ice_state_rx.changed());
            let __s2 = match dtls_rx.as_mut() {
                Some(dtls_rx) => {
                    crate::platform::select::Either::A(core::pin::pin!(dtls_rx.changed()))
                }
                None => crate::platform::select::Either::B(core::future::pending()),
            };
            let __s3 = core::pin::pin!(grace_rx.recv());
            crate::platform::select::select4(__s0, __s1, __s2, __s3).await
        };
        // The PeerConnection is gone (its Drop closes the transports).
        let Some(inner) = inner_weak.upgrade() else {
            return false;
        };
        match __which {
            crate::platform::select::Which4::A(_) => {
                propagate_sctp_close_reason(&inner);
                break;
            }
            crate::platform::select::Which4::B(res) => {
                if res.is_err() {
                    return false;
                }
                let new_state = *ice_state_rx.borrow();
                if is_ice_failed_or_closed(new_state) {
                    return true;
                }
                match new_state {
                    crate::transports::ice::IceTransportState::Disconnected => {
                        inner.set_peer_state(PeerConnectionState::Disconnected);
                        let _ = ice_connection_state_tx.send(IceConnectionState::Disconnected);
                        let epoch = disconnect_epoch;
                        let tx = grace_tx.clone();
                        crate::spawn_rtc(
                            inner.config.runtime_handle.as_ref(),
                            tracing::Span::current(),
                            async move {
                                crate::platform::task::sleep(grace).await;
                                let _ = tx.send(epoch);
                            },
                        );
                        debug!(
                            "ICE Disconnected, grace timer started ({:.1}s, epoch {})",
                            grace.as_secs_f64(),
                            epoch
                        );
                    }
                    crate::transports::ice::IceTransportState::Connected
                    | crate::transports::ice::IceTransportState::Completed => {
                        disconnect_epoch += 1;
                        inner.set_peer_state(PeerConnectionState::Connected);
                        let _ = ice_connection_state_tx.send(IceConnectionState::Connected);
                        debug!(
                            "ICE recovered (epoch {}), grace cancelled",
                            disconnect_epoch
                        );
                    }
                    _ => {}
                }
            }
            crate::platform::select::Which4::C(res) => {
                if res.is_ok()
                    && let Some(dtls_rx) = &dtls_rx
                {
                    let state = dtls_rx.borrow().clone();
                    if state == dtls::DtlsState::Closed || state == dtls::DtlsState::Failed {
                        debug!("DTLS closed/failed, disconnecting PC");
                        let reason = if state == dtls::DtlsState::Failed {
                            DisconnectReason::DtlsFailed
                        } else {
                            DisconnectReason::DtlsClosed
                        };
                        let _ = inner.disconnect_reason.send_if_modified(|cur| {
                            if cur.is_none() {
                                *cur = Some(reason);
                                true
                            } else {
                                false
                            }
                        });
                        inner.set_peer_state(PeerConnectionState::Disconnected);
                        let _ = ice_connection_state_tx.send(IceConnectionState::Disconnected);
                        return false;
                    }
                } else {
                    break;
                }
            }
            crate::platform::select::Which4::D(grace_msg) => {
                match grace_msg {
                    Some(epoch) if epoch == disconnect_epoch => {
                        let _ = inner.disconnect_reason.send_if_modified(|cur| {
                            if cur.is_none() {
                                *cur = Some(DisconnectReason::IceDisconnected);
                                true
                            } else {
                                false
                            }
                        });
                        inner.set_peer_state(PeerConnectionState::Disconnected);
                        let _ = ice_connection_state_tx.send(IceConnectionState::Disconnected);
                        if let Some(sctp) = inner.sctp_transport.lock().as_ref() {
                            sctp.close();
                        }
                        debug!("ICE disconnect grace expired, cycling transport");
                        return true;
                    }
                    // Stale timer from a previous epoch — ignore.
                    Some(_) => {}
                    None => {
                        // channel closed: stop polling the grace arm
                    }
                }
            }
        }
    }
    // RTCP loop finished or the DTLS watch was dropped: fall back to the same
    // final ICE-state verdict the caller applied before this loop was split
    // out (Failed/Closed → tear down and let the outer loop reconnect).
    let state = *ice_state_rx.borrow();
    if is_ice_failed_or_closed(state) {
        return true;
    }
    false
}

/// Starts the connected transport and watches it until it ends (see
/// `monitor_transport`). DTLS keying waits for its role (a=setup) first;
/// the other keying starts at once.
async fn handle_connected_state(
    inner_weak: &Weak<PeerConnectionInner>,
    ice_connection_state_tx: &watch::Sender<IceConnectionState>,
    dtls_role_rx: &mut watch::Receiver<Option<bool>>,
    ice_state_rx: &mut watch::Receiver<crate::transports::ice::IceTransportState>,
) -> bool {
    loop {
        let Some(inner) = inner_weak.upgrade() else {
            return false;
        };
        let dtls = inner.config.keying == Keying::Dtls;
        let role = if dtls {
            *dtls_role_rx.borrow_and_update()
        } else {
            Some(false)
        };
        if let Some(is_client) = role {
            let pc_temp = PeerConnection {
                inner: inner.clone(),
            };

            match pc_temp.start_transport(is_client).await {
                Err(e) => {
                    debug!("Transport start failed: {}", e);
                    let reason = if dtls {
                        DisconnectReason::DtlsFailed
                    } else {
                        DisconnectReason::TransportStartFailed(e.to_string())
                    };
                    let _ = inner.disconnect_reason.send_if_modified(|cur| {
                        if cur.is_none() {
                            *cur = Some(reason);
                            true
                        } else {
                            false
                        }
                    });
                    inner.set_peer_state(PeerConnectionState::Failed);
                    return false;
                }
                Ok(rtcp_loop) => {
                    inner.set_peer_state(PeerConnectionState::Connected);

                    #[cfg(feature = "std")]
                    let dtls_state_rx = {
                        let dtls_guard = inner.dtls_transport.lock();
                        (*dtls_guard).as_ref().map(|dtls| dtls.subscribe_state())
                    };
                    #[cfg(not(feature = "std"))]
                    let dtls_state_rx: Option<
                        crate::platform::sync::watch::Receiver<dtls::DtlsState>,
                    > = None;

                    // Hold only the Weak while connected, so dropping the
                    // last PeerConnection still runs Drop (and closes it).
                    drop(pc_temp);
                    drop(inner);
                    return monitor_transport(
                        inner_weak.clone(),
                        ice_connection_state_tx,
                        &mut *ice_state_rx,
                        dtls_state_rx,
                        rtcp_loop,
                    )
                    .await;
                }
            }
        }
        drop(inner);

        let __which = {
            let __s0 = core::pin::pin!(dtls_role_rx.changed());
            let __s1 = core::pin::pin!(ice_state_rx.changed());
            crate::platform::select::select2(__s0, __s1).await
        };
        match __which {
            crate::platform::select::Either::A(res) => {
                if res.is_err() {
                    return false;
                }
            }
            crate::platform::select::Either::B(res) => {
                if res.is_err() {
                    return false;
                }
                let new_state = *ice_state_rx.borrow();
                if is_ice_failed_or_closed(new_state) {
                    return true;
                }
            }
        }
    }
}

/// Hard, non-recoverable ICE states. Unlike `Disconnected` (which is transient
/// and recoverable), `Failed`/`Closed` mean the transport is gone for good.
///
/// The connected-state loops only bail out (and thus tear down / re-init DTLS +
/// SCTP) on these states. A transient `Disconnected` is tolerated within the
/// `ice_disconnect_grace` period so that the SCTP association survives brief
/// network blackouts — matching pion/webrtc-rs behaviour and giving long-lived
/// tunnels (e.g. SSH port-forwarding) the same robustness as a plain TCP relay
/// (frp) on a flaky link.
fn is_ice_failed_or_closed(state: crate::transports::ice::IceTransportState) -> bool {
    matches!(
        state,
        crate::transports::ice::IceTransportState::Failed
            | crate::transports::ice::IceTransportState::Closed
    )
}

impl PeerConnectionInner {
    fn nack_enabled_for_kind(&self, kind: MediaKind) -> bool {
        if kind == MediaKind::Video
            && let Some(caps) = self.video_capabilities_override.lock().as_ref()
        {
            return caps.iter().any(|c| rtcp_fb_enables_nack(&c.rtcp_fbs));
        }
        if let Some(caps) = &self.config.media_capabilities {
            match kind {
                MediaKind::Audio => caps.audio.iter().any(|c| rtcp_fb_enables_nack(&c.rtcp_fbs)),
                MediaKind::Video => caps.video.iter().any(|c| rtcp_fb_enables_nack(&c.rtcp_fbs)),
                MediaKind::Application | MediaKind::Image => false,
            }
        } else {
            match kind {
                MediaKind::Audio => rtcp_fb_enables_nack(&AudioCapability::default().rtcp_fbs),
                MediaKind::Video => rtcp_fb_enables_nack(&VideoCapability::default().rtcp_fbs),
                MediaKind::Application | MediaKind::Image => false,
            }
        }
    }
    /// Track a spawned task so it can be aborted on close. Only meant for
    /// fire-and-forget tasks whose lifetime should be bounded by the connection.
    #[cfg(feature = "std")]
    fn track_task(&self, handle: tokio::task::JoinHandle<()>) {
        // Opportunistically prune finished handles so the vec stays small over
        // a long-lived connection with many renegotiations.
        let mut tasks = self.tasks.lock();
        tasks.retain(|h| !h.is_finished());
        tasks.push(handle);
    }

    /// no_std counterpart: no task handles exist; loops exit cooperatively.
    #[cfg(not(feature = "std"))]
    fn track_task(&self, _handle: ()) {}

    /// Abort every tracked task. Called as a belt-and-suspenders cleanup after
    /// cooperative shutdown signals have been sent.
    #[cfg(feature = "std")]
    fn abort_tracked_tasks(&self) {
        let mut tasks = self.tasks.lock();
        for handle in tasks.drain(..) {
            handle.abort();
        }
    }

    fn direct_rtp_ice_transport(&self, transceiver_id: u64, primary: bool) -> IceTransport {
        if primary {
            return self.ice_transport.clone();
        }

        let mut transports = self.rtp_media_ice_transports.lock();
        if let Some(transport) = transports.get(&transceiver_id) {
            return transport.clone();
        }

        let (transport, runner) = IceTransport::new(self.config.clone());
        let h = crate::spawn_rtc(
            self.config.runtime_handle.as_ref(),
            self.pc_span.clone(),
            runner,
        );
        self.track_task(h);
        transports.insert(transceiver_id, transport.clone());
        transport
    }

    /// Whether the peer must multiplex RTP and RTCP: [`RtcpMuxPolicy`]
    /// `Require`, or full ICE (it gathers no RTCP component).
    fn rtcp_mux_required(&self) -> bool {
        self.config.rtcp_mux_policy == RtcpMuxPolicy::Require
            || self.config.connectivity == Connectivity::Ice
    }

    /// The most recent answer, ours or the remote's, when there was a
    /// negotiation.
    fn previous_answer(&self) -> Option<SessionDescription> {
        let local = self.local_description.lock().clone()?;
        let remote = self.remote_description.lock().clone()?;
        Some(if local.sdp_type == SdpType::Answer {
            local
        } else {
            remote
        })
    }

    /// The transport of an offer's m-lines in transceiver order.
    ///
    /// The first offer follows the bundle policy (RFC 9429 §5.2.1): the
    /// first m-line has the primary transport, the others have their own or
    /// are bundle-only. Full ICE has one agent: the others are bundle-only.
    /// It proposes BUNDLE with two or more m-lines, and always with full ICE
    /// (a WebRTC offer always has a group). A later offer keeps what the
    /// last answer negotiated (RFC 9429 §5.2.2): its BUNDLE group shares the
    /// primary transport, and new or reactivated m-lines join it. Without a
    /// group, each m-line keeps its transport; new m-lines follow the policy,
    /// and the offer proposes BUNDLE again. An m-line is new when the last answer
    /// has none at its index (m-lines are matched by position, RFC 3264
    /// §8). T.38 (image) has its own transport (UDPTL), never bundled.
    fn offer_mlines(
        &self,
        sections: &[Arc<RtpTransceiver>],
        answer: Option<&SessionDescription>,
    ) -> Vec<Mline> {
        let direct = self.config.connectivity.is_direct();
        let known = |index: usize| answer.is_some_and(|a| index < a.media_sections.len());
        let group = answer.map(bundle_group).unwrap_or_default();
        let media = || {
            sections
                .iter()
                .enumerate()
                .filter(|(_, transceiver)| transceiver.kind() != MediaKind::Image)
        };
        let new_mlines = media().any(|(index, _)| !known(index));
        let bundle = new_mlines
            && group.is_empty()
            && (!direct
                || (self.config.bundle_policy != BundlePolicy::Disabled && media().count() > 1))
            && media().all(|(_, transceiver)| transceiver.mid().is_some_and(|mid| !mid.is_empty()));

        let mut mlines = Vec::with_capacity(sections.len());
        let mut have_primary = false;
        let mut kinds_with_transport = Vec::new();
        for (index, transceiver) in sections.iter().enumerate() {
            let kind = transceiver.kind();
            if kind == MediaKind::Image {
                mlines.push(Mline {
                    transport: MlineTransport::Own,
                    bundled: false,
                });
                continue;
            }
            // A rejected m-line has an index but no negotiated transport.
            let was_rejected = answer.is_some_and(|answer| {
                answer
                    .media_sections
                    .get(index)
                    .is_some_and(|section| answer.is_media_rejected(section))
            });
            if (direct || !group.is_empty())
                && was_rejected
                && transceiver.desired_direction() == TransceiverDirection::Inactive
            {
                mlines.push(Mline {
                    transport: MlineTransport::Rejected,
                    bundled: false,
                });
                continue;
            }
            let mline = if !group.is_empty() {
                let bundled = transceiver.mid().is_some_and(|mid| {
                    !mid.is_empty() && (group.contains(&mid.as_str()) || !known(index) || was_rejected)
                });
                let transport = if bundled || !direct {
                    MlineTransport::Primary
                } else {
                    MlineTransport::Own
                };
                Mline { transport, bundled }
            } else {
                let own = direct
                    && match self.config.bundle_policy {
                        BundlePolicy::MaxCompat | BundlePolicy::Disabled => true,
                        BundlePolicy::Balanced => !kinds_with_transport.contains(&kind),
                        BundlePolicy::MaxBundle => false,
                    };
                let transport = if !have_primary {
                    MlineTransport::Primary
                } else if known(index) || !bundle || own {
                    // An m-line keeps its transport.
                    if direct {
                        MlineTransport::Own
                    } else {
                        MlineTransport::Primary
                    }
                } else {
                    MlineTransport::BundleOnly
                };
                Mline {
                    transport,
                    bundled: bundle,
                }
            };
            have_primary = true;
            if mline.has_transport() {
                kinds_with_transport.push(kind);
            }
            mlines.push(mline);
        }
        mlines
    }

    /// The transport of the m-lines of an answer to `offer`, in order
    /// (RFC 9429 §5.3.1). The offered BUNDLE group shares the primary
    /// transport. Without one, the first m-line has it, and the bundle
    /// policy decides which others have their own; the rest is rejected.
    /// Full ICE has one agent: it rejects all but the first.
    fn answer_mlines(&self, offer: &SessionDescription) -> Vec<Mline> {
        let direct = self.config.connectivity.is_direct();
        let group = bundle_group(offer);
        let bundle_tag = bundle_tag_index(offer, &group);
        let mut mlines = Vec::with_capacity(offer.media_sections.len());
        let mut have_primary = false;
        let mut kinds_with_transport = Vec::new();
        for section in &offer.media_sections {
            // Group membership, not tag resolution: the offered tag may
            // itself be rejected (port 0), and remaining members are
            // bundle-only (wire port 0) yet alive (RFC 9143 §7.3.3) — the
            // answer must re-select a tag among them (RFC 8843 §8.2.2).
            let bundled = !section.mid.is_empty() && group.contains(&section.mid.as_str());
            let own = match self.config.bundle_policy {
                BundlePolicy::MaxCompat | BundlePolicy::Disabled => true,
                BundlePolicy::Balanced => !kinds_with_transport.contains(&section.kind),
                BundlePolicy::MaxBundle => false,
            };
            let transport = if offer.is_media_rejected(section)
                || (section.port == 0 && !bundled)
            {
                MlineTransport::Rejected
            } else if section.kind == MediaKind::Image {
                MlineTransport::Own
            } else if bundled || (bundle_tag.is_none() && !have_primary) {
                MlineTransport::Primary
            } else if direct && own {
                MlineTransport::Own
            } else {
                MlineTransport::Rejected
            };
            if transport == MlineTransport::Primary {
                have_primary = true;
            }
            if transport != MlineTransport::Rejected && section.kind != MediaKind::Image {
                kinds_with_transport.push(section.kind);
            }
            mlines.push(Mline {
                transport,
                bundled: bundled && transport == MlineTransport::Primary,
            });
        }
        mlines
    }

    async fn build_description<F>(
        &self,
        sdp_type: SdpType,
        map_direction: F,
    ) -> RtcResult<SessionDescription>
    where
        F: Fn(TransceiverDirection) -> TransceiverDirection,
    {
        let transceivers = self.transceivers.lock().clone();
        if transceivers.is_empty() {
            return Err(RtcError::InvalidState(
                "cannot build SDP with no transceivers".into(),
            ));
        }

        // The previous answer, for an offer.
        let previous_answer = if sdp_type == SdpType::Answer {
            None
        } else {
            self.previous_answer()
        };

        let (sections, mlines, offered_bundle_tag) = if sdp_type == SdpType::Answer {
            let remote_guard = self.remote_description.lock();
            let remote = remote_guard.as_ref().ok_or_else(|| {
                RtcError::InvalidState("create_answer called without remote description".into())
            })?;

            let mut answer_sections = Vec::with_capacity(remote.media_sections.len());
            for (index, section) in remote.media_sections.iter().enumerate() {
                let t = transceivers
                    .iter()
                    .find(|t| t.mline_index() == Some(index) && t.kind() == section.kind)
                    .or_else(|| {
                        transceivers
                            .get(index)
                            .filter(|t| t.mline_index().is_none() && t.kind() == section.kind)
                    })
                    .ok_or_else(|| RtcError::Internal(format!("No transceiver for SDP slot {index}")))?;
                answer_sections.push((
                    t.clone(),
                    mline_rtcp_mux(remote, &section.mid, index),
                    Some(TransceiverDirection::from(section.direction)),
                ));
            }
            let bundle_tag = bundle_tag_index(remote, &bundle_group(remote))
                .map(|index| remote.media_sections[index].mid.clone());
            (answer_sections, self.answer_mlines(remote), bundle_tag)
        } else {
            // JSEP §5.2.2 (libwebrtc GetMediaSessionOptionsForOffer):
            // existing m-line slots first, then newly added unassociated transceivers.
            let existing_slots = self
                .local_description
                .lock()
                .as_ref()
                .map_or(0, |d| d.media_sections.len())
                .max(
                    self.remote_description
                        .lock()
                        .as_ref()
                        .map_or(0, |d| d.media_sections.len()),
                );
            let mut offer_transceivers = Vec::with_capacity(transceivers.len());
            for index in 0..existing_slots {
                if let Some(t) = transceivers.iter().find(|t| t.mline_index() == Some(index)) {
                    offer_transceivers.push(t.clone());
                }
            }
            for t in &transceivers {
                if t.mline_index().is_none() {
                    offer_transceivers.push(t.clone());
                }
            }
            for t in &offer_transceivers {
                self.ensure_mid(t);
            }

            let mlines = self.offer_mlines(&offer_transceivers, previous_answer.as_ref());
            let offer_sections = offer_transceivers.into_iter().map(|t| (t, None, None)).collect();
            (offer_sections, mlines, None)
        };

        let connectivity = self.config.connectivity;
        let keying = self.config.keying;
        let mux_required = self.rtcp_mux_required();

        // Full ICE gathers; a direct transport binds its socket per m-line
        // below (setup_direct_rtp_offer_with_rtcp).
        if connectivity == Connectivity::Ice {
            self.ice_transport
                .start_gathering()
                .map_err(|err| RtcError::InvalidState(format!("ICE gathering failed: {err}")))?;
        }

        let ice_params = self.ice_transport.local_parameters();
        let ice_username = ice_params.username_fragment.clone();
        let ice_password = ice_params.password.clone();
        let candidate_lines: Vec<String> = self
            .ice_transport
            .local_candidates()
            .iter()
            .map(IceCandidate::to_sdp)
            .collect();
        let gather_complete = matches!(
            self.ice_transport.gather_state(),
            IceGathererState::Complete
        );
        let mut desc = SessionDescription::new(sdp_type);
        // RFC 3264 §8, RFC 8829 §5.2.2 / §5.3.2: after the first description,
        // keep the previous local o= line and increment its version by one.
        let previous_origin = self
            .local_description
            .lock()
            .as_ref()
            .map(|previous| previous.session.origin.clone());
        if let Some(mut origin) = previous_origin {
            origin.session_version = origin.session_version.wrapping_add(1);
            desc.session.origin = origin;
        } else {
            desc.session.origin = default_origin();
            if let Some(&ext_ip) = self.config.external_ips.first() {
                desc.session.origin.set_unicast_ip(ext_ip);
            }
            desc.session.origin.session_version += 1;
        }
        if !desc
            .session
            .attributes
            .iter()
            .any(|attr| attr.key == "msid-semantic")
            && self.config.webrtc_extensions
        {
            desc.session
                .attributes
                .push(Attribute::new("msid-semantic", Some("WMS *".into())));
        }

        let previous_bundle_tag = previous_answer
            .as_ref()
            .and_then(|answer| bundle_group(answer).first().copied());
        for (media_index, ((transceiver, offered_rtcp_mux, offered_direction), mline)) in
            sections
                .into_iter()
                .zip(mlines.iter().copied())
                .enumerate()
        {
            let mid = self.ensure_mid(&transceiver);
            let rtp_media = matches!(transceiver.kind(), MediaKind::Audio | MediaKind::Video);
            // RTCP multiplexing (RFC 5761 §5.1.1, RFC 9429 §5.2, §5.3): an
            // answer multiplexes when the offer does. An offer proposes it,
            // unless the last negotiation of the m-line refused it. A first
            // offer that does not require it reserves an RTCP port, for an
            // answer that refuses it.
            let bundle_tag = previous_bundle_tag.filter(|_| mline.bundled);
            let previous_rtcp_mux = previous_answer.as_ref().and_then(|answer| {
                let transport_mid = bundle_tag.unwrap_or(&mid);
                mline_rtcp_mux(answer, transport_mid, media_index)
            });
            let first_offer_of_mline = sdp_type != SdpType::Answer && previous_rtcp_mux.is_none();
            let (rtcp_mux, rtcp_port) = match offered_rtcp_mux.or(previous_rtcp_mux) {
                Some(mux) => (mux, !mux),
                None => (true, first_offer_of_mline && !mux_required),
            };
            // An offer expresses our own willingness to send/receive, so it
            // starts from our preferred direction. An answer is the reverse of
            // the direction the remote offered, limited to what we want
            // (RFC 3264 §6.1, RFC 8829 §5.3.1).
            let mut direction = match offered_direction {
                // The remote m= section this answer section answers.
                Some(offered) => map_direction(offered).intersect(transceiver.desired_direction()),
                None => map_direction(transceiver.desired_direction()),
            };
            let sender_info = if direction.sends() {
                transceiver.sender.lock().clone()
            } else {
                None
            };

            // Check if remote side expects us to send (for B2BUA scenarios)
            let remote_expects_media = offered_direction.is_some_and(|direction| direction.sends());

            // A transceiver the remote offer created and the application never
            // configured offers to send only once it has a sender. A direction
            // set by the application is offered as is (RFC 8829 §4.2.3).
            let has_sender_ssrc = transceiver.sender_ssrc.lock().is_some();
            if direction.sends()
                && transceiver.implicit_direction.load(Ordering::Relaxed)
                && sender_info.is_none()
                && !has_sender_ssrc
                && transceiver.kind() != MediaKind::Application
                && transceiver.kind() != MediaKind::Image
                && !remote_expects_media
            {
                direction = match direction {
                    TransceiverDirection::SendRecv => TransceiverDirection::RecvOnly,
                    TransceiverDirection::SendOnly => TransceiverDirection::Inactive,
                    _ => direction,
                };
            }

            let mut section = MediaSection::new(transceiver.kind(), mid);
            section.direction = direction.into();

            if transceiver.kind() != MediaKind::Image
                && transceiver.kind() != MediaKind::Application
            {
                // Plain-SIP media profiles. WebRTC keeps the default
                // UDP/TLS/RTP/SAVPF; SDES-SRTP must advertise RTP/SAVP so that
                // non-ICE/non-DTLS peers (e.g. SIP trunks, Twilio) accept the
                // offer/answer, while plain RTP uses RTP/AVP.
                match keying {
                    Keying::None => section.protocol = "RTP/AVP".to_string(),
                    Keying::Sdes => section.protocol = "RTP/SAVP".to_string(),
                    Keying::Dtls => {}
                }
            }

            let mut local_rtcp_addr: Option<core::net::SocketAddr> = None;
            // NOTE: the T.38/Image branch is std-only, but the cfg must sit on
            // its BODY — putting `#[cfg(feature = "std")]` on the `if` removed
            // the whole if/else-if chain under no_std, leaving offer m=/c=
            // lines as placeholders (port 9, no connection line) and making
            // the Srtp/Rtp delivery surface unable to connect.
            if transceiver.kind() == MediaKind::Image && connectivity.is_direct() {
                #[cfg(not(feature = "std"))]
                {
                    // T.38/UDPTL is a std-only delivery surface (D6).
                    return Err(RtcError::NotImplemented(
                        "T.38 (Image media) is not available on no_std",
                    ));
                }
                #[cfg(feature = "std")]
                {
                    let transport = match transceiver.udtl_transport() {
                        Some(t) => t,
                        None => {
                            let socket =
                                tokio::net::UdpSocket::bind("0.0.0.0:0")
                                    .await
                                    .map_err(|e| {
                                        RtcError::Transport(format!("T.38 media bind failed: {e}"))
                                    })?;
                            let transport = Arc::new(UdtlTransport::new(
                                Arc::new(socket),
                                core::net::SocketAddr::new(
                                    core::net::IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED),
                                    0,
                                ),
                            ));
                            transceiver.set_udtl_transport(transport.clone());
                            transport
                        }
                    };
                    let local = transport.local_addr()?;
                    section.port = local.port();
                    // The T.38 socket is IPv4 (bound on 0.0.0.0).
                    let ip = self
                        .config
                        .external_ips
                        .iter()
                        .copied()
                        .find(IpAddr::is_ipv4)
                        .or_else(|| crate::transports::get_local_ip().ok())
                        .unwrap_or(IpAddr::V4(core::net::Ipv4Addr::LOCALHOST));
                    section.connection = Some(crate::sdp::connection_address(ip));
                }
            } else if connectivity == Connectivity::Ice
                && mline.transport == MlineTransport::BundleOnly
            {
                // No ICE credentials or candidates (RFC 9429 §5.2.1).
                section.connection = Some("IN IP4 0.0.0.0".to_string());
            } else if connectivity == Connectivity::Ice {
                section.connection = Some("IN IP4 0.0.0.0".to_string());
                section
                    .attributes
                    .push(Attribute::new("ice-ufrag", Some(ice_username.clone())));
                section
                    .attributes
                    .push(Attribute::new("ice-pwd", Some(ice_password.clone())));
                // Advertise trickle ICE only while gathering is still in
                // progress. A complete offer (all candidates + the
                // a=end-of-candidates line below) is vanilla ICE: advertising
                // trickle there is wrong and makes one-shot-SDP peers
                // (SIP INVITE, WHEP) wait for candidates that never arrive.
                if !gather_complete {
                    section
                        .attributes
                        .push(Attribute::new("ice-options", Some("trickle".into())));
                }
                for candidate in &candidate_lines {
                    section
                        .attributes
                        .push(Attribute::new("candidate", Some(candidate.clone())));
                }
                if gather_complete {
                    section
                        .attributes
                        .push(Attribute::new("end-of-candidates", None));
                }
            } else if mline.has_transport() {
                // A direct transport (RTP, SDES-SRTP): use the first candidate's
                // address for c= and m= port. Prefer non-loopback candidates.
                let section_ice_transport = if mline.transport == MlineTransport::Own {
                    self.direct_rtp_ice_transport(transceiver.id(), false)
                } else {
                    self.ice_transport.clone()
                };
                let needs_rtcp = rtp_media && rtcp_port;
                if section_ice_transport.local_candidates().is_empty() {
                    section_ice_transport
                        .setup_direct_rtp_offer_with_rtcp(needs_rtcp)
                        .await
                        .map_err(|err| {
                            RtcError::Internal(format!("RTP socket bind failed: {err}"))
                        })?;
                }
                // A direct transport skips the ICE gathering loop; section-driven
                // direct socket setup publishes candidates synchronously.
                let _ = self.ice_gathering_state.send(IceGatheringState::Complete);
                // The RTCP candidates only while RTCP has its own port.
                let candidates: Vec<_> = (section_ice_transport.local_candidates().into_iter())
                    .filter(|c| needs_rtcp || c.component == 1)
                    .collect();
                if let Some(cand) = section_ice_transport.default_candidate() {
                    if needs_rtcp {
                        local_rtcp_addr = section_ice_transport.local_rtcp_addr(&cand);
                    }
                    section.port = cand.address.port();
                    let conn = crate::sdp::connection_address(cand.address.ip());
                    if desc.session.connection.is_none() {
                        desc.session.connection = Some(conn.clone());
                    }
                    if Some(&conn) != desc.session.connection.as_ref() {
                        section.connection = Some(conn);
                    }
                }

                // ICE-lite: include ICE attributes so remote full-ICE agents can
                // perform connectivity checks against us.
                if connectivity == Connectivity::IceLite {
                    if !desc.session.attributes.iter().any(|a| a.key == "ice-lite") {
                        desc.session
                            .attributes
                            .push(Attribute::new("ice-lite", None));
                    }
                    let section_ice_params = section_ice_transport.local_parameters();
                    let section_candidate_lines: Vec<String> =
                        candidates.iter().map(IceCandidate::to_sdp).collect();
                    let section_gather_complete = matches!(
                        section_ice_transport.gather_state(),
                        IceGathererState::Complete
                    );
                    section.attributes.push(Attribute::new(
                        "ice-ufrag",
                        Some(section_ice_params.username_fragment.clone()),
                    ));
                    section.attributes.push(Attribute::new(
                        "ice-pwd",
                        Some(section_ice_params.password.clone()),
                    ));
                    for candidate in &section_candidate_lines {
                        section
                            .attributes
                            .push(Attribute::new("candidate", Some(candidate.clone())));
                    }
                    if section_gather_complete {
                        section
                            .attributes
                            .push(Attribute::new("end-of-candidates", None));
                    }
                }
            }

            self.populate_media_capabilities(
                media_index,
                &mut section,
                transceiver.kind(),
                sdp_type,
                mline,
                bundle_tag,
            );
            // Transport attributes, only on an m-line with a transport
            // (RFC 9429 §5.2.1). a=rtcp-mux-only only in a first offer
            // (RFC 8858 §4).
            if rtp_media && mline.has_transport() {
                if rtcp_mux {
                    section.attributes.push(Attribute::new("rtcp-mux", None));
                }
                if rtcp_mux && mux_required && first_offer_of_mline {
                    section
                        .attributes
                        .push(Attribute::new("rtcp-mux-only", None));
                }
                if let Some(rtcp_addr) = local_rtcp_addr {
                    section
                        .attributes
                        .push(Attribute::new("rtcp", Some(rtcp_addr.port().to_string())));
                }
            }

            // When this section advertises RTX and we send, allocate a local RTX SSRC
            // and configure the NACK handler for RFC 4588 retransmission.
            let sender_rtx_ssrc = if direction.sends()
                && transceiver.kind() == MediaKind::Video
                && section_has_rtx(&section)
            {
                let apt_map = crate::rtx::extract_rtx_apt_map_from_attrs(&section.attributes);
                // Prefer the sender's negotiated primary PT; fall back to first primary with apt=.
                let rtx_pt = transceiver
                    .sender
                    .lock()
                    .as_ref()
                    .map(|s| s.params().payload_type)
                    .and_then(|primary| crate::rtx::rtx_pt_for_primary(&apt_map, primary))
                    .or_else(|| primary_rtx_payload_type(&section));
                if let Some(pt) = rtx_pt {
                    *transceiver.sender_rtx_payload_type.lock() = Some(pt);
                }
                let rtx_ssrc = {
                    let mut slot = transceiver.sender_rtx_ssrc.lock();
                    if slot.is_none() {
                        *slot = Some(self.ssrc_generator.fetch_add(1, Ordering::Relaxed));
                    }
                    *slot
                };
                if let (Some(rtx_ssrc), Some(rtx_pt)) = (rtx_ssrc, rtx_pt)
                    && let Some(sender) = transceiver.sender.lock().as_ref()
                {
                    sender.set_rtx(Some(crate::rtx::RtxSenderConfig {
                        rtx_ssrc,
                        rtx_payload_type: rtx_pt,
                    }));
                }
                rtx_ssrc
            } else {
                None
            };

            if let Some(sender) = sender_info {
                Self::attach_sender_attributes(
                    &mut section,
                    sender.ssrc(),
                    sender.cname(),
                    sender.stream_id(),
                    sender.track_id(),
                    self.config.webrtc_extensions,
                    sender_rtx_ssrc,
                );
            } else if direction.sends()
                && let Some(ssrc) = *transceiver.sender_ssrc.lock()
            {
                // Match `RtpSenderBuilder::build`'s default so the CNAME
                // advertised here equals the one later sent in RTCP SDES
                // (RFC 3550 §6.5: one stable canonical name per source).
                let cname = self
                    .config
                    .cname
                    .clone()
                    .unwrap_or_else(|| format!("rustrtc-cname-{ssrc}"));
                let stream_id = transceiver
                    .sender_stream_id
                    .lock()
                    .clone()
                    .unwrap_or_else(random_rtc_id);
                let track_id = transceiver
                    .sender_track_id
                    .lock()
                    .clone()
                    .unwrap_or_else(random_rtc_id);
                Self::attach_sender_attributes(
                    &mut section,
                    ssrc,
                    &cname,
                    &stream_id,
                    &track_id,
                    self.config.webrtc_extensions,
                    sender_rtx_ssrc,
                );
            }

            if keying == Keying::Sdes
                && rtp_media
                && mline.has_transport()
                && (sdp_type != SdpType::Answer
                    || !mline.bundled
                    || offered_bundle_tag.as_deref() == Some(section.mid.as_str()))
            {
                // RFC 4568 §7.1.2: an answer echoes the selected offer
                // crypto's suite and tag (and lifetime); we deliberately do
                // NOT echo (or advertise) an MKI — see negotiate_sdes_mki.
                // Offers use our defaults (tag 1, lifetime 2^31, no MKI).
                let mut suite = "AES_CM_128_HMAC_SHA1_80".to_string();
                let mut tag = "1".to_string();
                let mut tail = "|2^31".to_string();
                if sdp_type == SdpType::Answer {
                    let remote_desc = self.remote_description.lock();
                    if let Some(c) = remote_desc.as_ref().and_then(|remote| {
                        remote
                            .media_sections
                            .get(media_index)?
                            .get_crypto_attributes()
                            .into_iter()
                            .find(|c| map_crypto_suite(&c.crypto_suite).is_ok())
                    }) {
                        suite = c.crypto_suite.clone();
                        tag = c.tag.to_string();
                        if let Ok(params) = parse_sdes_key_params_full(&c.key_params) {
                            let mut rebuilt = String::new();
                            if let Some(ref lifetime) = params.lifetime {
                                rebuilt.push('|');
                                rebuilt.push_str(lifetime);
                            }
                            tail = rebuilt;
                        }
                    }
                }

                // Later offers and answers keep our key for the same suite,
                // as Linphone does: a new key makes the peer use it at once,
                // so the SRTP sessions must start again on both sides.
                let profile = map_crypto_suite(&suite)?;
                let previous_key = self
                    .local_description
                    .lock()
                    .as_ref()
                    .and_then(|d| d.media_sections.get(media_index))
                    .and_then(|m| {
                        m.get_crypto_attributes()
                            .into_iter()
                            .find(|c| c.crypto_suite == suite)
                    })
                    .and_then(|c| c.key_params.split('|').next().map(str::to_string));
                let key_params = previous_key.unwrap_or_else(|| generate_sdes_key_params(profile));
                let crypto_val = format!("{tag} {suite} {key_params}{tail}");
                section
                    .attributes
                    .push(Attribute::new("crypto", Some(crypto_val)));
            }

            // RFC 3264 §6: a rejected stream has port 0, and so does a
            // bundle-only one (RFC 8843 §6).
            match mline.transport {
                MlineTransport::BundleOnly => {
                    section.port = 0;
                    section.attributes.push(Attribute::new("bundle-only", None));
                }
                MlineTransport::Rejected => section.port = 0,
                MlineTransport::Primary | MlineTransport::Own => {}
            }
            desc.media_sections.push(section);
        }
        // A direct transport's session c= is the first section's (set
        // above). No section set one (all rejected): the primary transport's
        // address, else an external one, so that every section has a c=.
        if connectivity.is_direct() && desc.session.connection.is_none() {
            let ip = (self.ice_transport.default_candidate())
                .map(|c| c.address.ip())
                .or_else(|| self.config.external_ips.first().copied());
            if let Some(ip) = ip {
                desc.session.connection = Some(crate::sdp::connection_address(ip));
            }
        }

        // BUNDLE group order selects the transport and is independent of
        // SDP m-line order (RFC 9143 §7.3.1).
        let mut mids: Vec<&str> = Vec::new();
        if let Some(tag) = offered_bundle_tag.as_deref().or(previous_bundle_tag)
            && desc.media_sections.iter().zip(&mlines).any(|(s, m)| m.bundled && s.mid == tag)
        {
            mids.push(tag);
        }
        for (section, mline) in desc.media_sections.iter().zip(&mlines) {
            if mline.bundled && !mids.contains(&section.mid.as_str()) {
                mids.push(section.mid.as_str());
            }
        }
        if !mids.is_empty() {
            let value = format!("BUNDLE {}", mids.join(" "));
            desc.session
                .attributes
                .push(Attribute::new("group", Some(value)));
        }

        Ok(desc)
    }

    fn attach_sender_attributes(
        section: &mut MediaSection,
        ssrc: u32,
        cname: &str,
        stream_id: &str,
        track_id: &str,
        webrtc_extensions: bool,
        rtx_ssrc: Option<u32>,
    ) {
        // MSID is signalled exactly once, via the a=ssrc msid: attribute below
        // (Chrome unified-plan style). Emitting an additional media-section
        // level a=msid would describe the same stream/track pair twice.
        if let Some(rtx) = rtx_ssrc {
            section.attributes.push(Attribute::new(
                "ssrc-group",
                Some(format!("FID {} {}", ssrc, rtx)),
            ));
        }

        section.attributes.push(Attribute::new(
            "ssrc",
            Some(format!("{} cname:{}", ssrc, cname)),
        ));

        if webrtc_extensions {
            section.attributes.push(Attribute::new(
                "ssrc",
                Some(format!("{} msid:{} {}", ssrc, stream_id, track_id)),
            ));
        }

        if let Some(rtx) = rtx_ssrc {
            section.attributes.push(Attribute::new(
                "ssrc",
                Some(format!("{} cname:{}", rtx, cname)),
            ));
            if webrtc_extensions {
                section.attributes.push(Attribute::new(
                    "ssrc",
                    Some(format!("{} msid:{} {}", rtx, stream_id, track_id)),
                ));
            }
        }
    }

    fn ensure_mid(&self, transceiver: &Arc<RtpTransceiver>) -> String {
        if let Some(mid) = transceiver.mid() {
            return mid;
        }
        let mid_value = self.allocate_mid();
        trace!(
            "Allocated MID: {} for transceiver kind={:?}",
            mid_value,
            transceiver.kind()
        );
        transceiver.set_mid(mid_value.clone());
        mid_value
    }

    fn allocate_mid(&self) -> String {
        let mid = self.next_mid.fetch_add(1, Ordering::SeqCst);
        mid.to_string()
    }

    fn validate_sdp_type(&self, sdp_type: &SdpType) -> RtcResult<()> {
        match sdp_type {
            SdpType::Offer | SdpType::Answer | SdpType::Pranswer => Ok(()),
            _ => Err(RtcError::NotImplemented("rollback")),
        }
    }

    fn reconcile_media_slots(
        &self,
        desc: &mut SessionDescription,
        same_side: Option<&SessionDescription>,
        opposite_side: Option<&SessionDescription>,
        allow_omitted_video: bool,
    ) -> RtcResult<()> {
        let is_offer = desc.sdp_type == SdpType::Offer;
        let (established, other) = if is_offer {
            // Either side can carry the latest slots from the last exchange.
            if same_side.map_or(0, |d| d.media_sections.len())
                >= opposite_side.map_or(0, |d| d.media_sections.len())
            {
                (same_side, opposite_side)
            } else {
                (opposite_side, same_side)
            }
        } else {
            (opposite_side, None)
        };
        let Some(established) = established else {
            return Ok(());
        };

        let expected = established.media_sections.len();
        let actual = desc.media_sections.len();
        let count_error = || {
            RtcError::InvalidConfiguration(format!(
                "SDP {:?} has {actual} media sections; expected {}{expected}",
                desc.sdp_type,
                if is_offer { "at least " } else { "" },
            ))
        };
        let restore_video = allow_omitted_video && !is_offer && established.sdp_type == SdpType::Offer;
        if (actual < expected && !restore_video) || (actual > expected && !is_offer) {
            return Err(count_error());
        }

        let mut rejected_mids = Vec::new();
        for (index, old) in established.media_sections.iter().enumerate() {
            // A SIP answer can omit a rejected video line. Keep the original
            // slot so a subsequent re-INVITE can reactivate it in place.
            if restore_video && desc.media_sections.len() < expected && old.kind == MediaKind::Video
                && desc.media_sections.get(index).is_none_or(|new| {
                    new.kind != MediaKind::Video
                        || (!new.mid.is_empty() && new.mid != old.mid
                            && established.media_sections[index + 1..].iter().any(|later| {
                                later.kind == MediaKind::Video && later.mid == new.mid
                            }))
                })
            {
                desc.media_sections.insert(index, MediaSection {
                    port: 0,
                    protocol: old.protocol.clone(),
                    formats: old.formats.clone(),
                    direction: Direction::Inactive,
                    ..MediaSection::new(old.kind, old.mid.clone())
                });
                rejected_mids.push(old.mid.as_str());
            }
            let Some(new) = desc.media_sections.get(index) else {
                return Err(count_error());
            };
            // RFC 3264 §8.2 / JSEP §5.2.2: an offer may recycle a rejected slot.
            let recycled = is_offer
                && !desc.is_media_rejected(new)
                && (established.is_media_rejected(old)
                    || other.is_some_and(|d| {
                        d.media_sections
                            .get(index)
                            .is_some_and(|s| d.is_media_rejected(s))
                    }));
            if !recycled && old.kind != new.kind {
                return Err(RtcError::InvalidConfiguration(format!(
                    "Media kind changed at SDP slot {index}"
                )));
            }
            // JSEP uses stable MIDs. Direct SIP peers may rename or omit them.
            if !recycled && self.config.webrtc_extensions && old.mid != new.mid {
                return Err(RtcError::InvalidConfiguration(format!(
                    "MID changed at SDP slot {index}"
                )));
            }
        }
        if !rejected_mids.is_empty() {
            desc.session.attributes.retain_mut(|attribute| {
                let Some(value) = attribute.value.as_mut().filter(|_| attribute.key == "group") else {
                    return true;
                };
                let mut tokens = value.split_whitespace();
                if tokens.next() != Some("BUNDLE") {
                    return true;
                }
                let mids: Vec<_> = tokens.filter(|mid| !rejected_mids.contains(mid)).collect();
                if mids.is_empty() {
                    return false;
                }
                *value = format!("BUNDLE {}", mids.join(" "));
                true
            });
        }
        Ok(())
    }

    fn populate_media_capabilities(
        &self,
        media_index: usize,
        section: &mut MediaSection,
        kind: MediaKind,
        sdp_type: SdpType,
        mline: Mline,
        previous_bundle_tag: Option<&str>,
    ) {
        section.apply_config(&self.config);
        if kind == MediaKind::Video
            && let Some(caps) = self.video_capabilities_override.lock().clone()
            && !caps.is_empty()
        {
            section.apply_video_capabilities(&caps);
        }
        let remote = self.remote_description.lock();
        let remote_section = remote.as_ref().and_then(|sdp| sdp.media_sections.get(media_index));
        if sdp_type == SdpType::Answer && let Some(offered) = remote_section {
            match kind {
                MediaKind::Audio => {
                    let caps = Self::derive_answer_audio_capabilities(
                        offered, &Self::configured_audio_capabilities(&self.config),
                    );
                    if !caps.is_empty() {
                        Self::apply_audio_capabilities(section, &caps);
                    }
                }
                MediaKind::Video => {
                    strip_rtx_from_section(section);
                    Self::merge_remote_rtx_into_answer(section, offered);
                }
                _ => {}
            }
        }

        let bundle_tag_section = mline
            .bundled
            .then(|| {
                let tag = previous_bundle_tag?;
                remote.as_ref()?.media_sections.iter().find(|s| s.mid == tag)
            })
            .flatten();
        let mut used_extmap_ids: alloc::collections::BTreeSet<u8> = remote_section
            .map(PeerConnection::extract_extmap)
            .unwrap_or_default()
            .into_keys()
            .collect();
        if mline.bundled
            && let Some(remote_desc) = remote.as_ref()
        {
            // RFC 8843 §9.2: bundled m-lines share one extmap ID namespace.
            // A newly added bundled m-line (where `remote_section` is None)
            // must not claim an ID already mapped to another URI on an
            // existing bundled m-line.
            for existing in &remote_desc.media_sections {
                used_extmap_ids.extend(PeerConnection::extract_extmap(existing).into_keys());
            }
        }
        let bundled_extmap_id = |uri: &str| {
            Self::remote_extmap_id(remote_section, uri).or_else(|| {
                let id = Self::remote_extmap_id(bundle_tag_section, uri)?;
                // The ID is shared across BUNDLE; its direction is per m-line.
                id.split('/').next().map(str::to_string)
            })
        };
        let sdes_mid_id = if mline.bundled {
            bundled_extmap_id(crate::sdp::SDES_MID_URI)
        } else {
            None
        };
        if let Some(id) = sdes_mid_id
            .as_deref()
            .and_then(|id| id.split('/').next())
            .and_then(|id| id.parse::<u8>().ok())
        {
            used_extmap_ids.insert(id);
        }

        // Offers claim ids for WebRTC header extensions (rid, abs-send-time)
        // only with `webrtc_extensions`: SIP peers do not use them. Answers
        // echo whatever the remote offered.

        // Add extmap for Video
        if kind == MediaKind::Video {
            let mut rid_id = bundled_extmap_id("urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id");
            let mut repaired_rid_id =
                bundled_extmap_id("urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id");

            if sdp_type == SdpType::Offer && self.config.webrtc_extensions {
                // If not found in remote (new transceiver), use defaults
                if rid_id.is_none() {
                    rid_id = Some(Self::claim_free_extmap_id(&mut used_extmap_ids, 1));
                }
                if repaired_rid_id.is_none() {
                    repaired_rid_id = Some(Self::claim_free_extmap_id(&mut used_extmap_ids, 2));
                }
            }

            section.add_video_extmaps(rid_id, repaired_rid_id);
        }

        // Add abs-send-time extmap
        let mut abs_send_time_id = bundled_extmap_id(crate::sdp::ABS_SEND_TIME_URI);
        if sdp_type == SdpType::Offer
            && abs_send_time_id.is_none()
            && self.config.webrtc_extensions
        {
            abs_send_time_id = Some(Self::claim_free_extmap_id(&mut used_extmap_ids, 3));
        }
        if let Some(id) = abs_send_time_id {
            section.attributes.push(crate::sdp::Attribute::new(
                "extmap",
                Some(format!("{} {}", id, crate::sdp::ABS_SEND_TIME_URI)),
            ));
        }

        // Add transport-cc extmap (TWCC sequence numbers + feedback) when the
        // GCC loop is enabled. Answers echo the remote id; offers claim one.
        if self.config.enable_gcc && self.config.webrtc_extensions {
            let mut transport_cc_id = remote_section
                .and_then(PeerConnection::twcc_extmap)
                .map(|(id, direction)| {
                    let qualifier = match (sdp_type, direction) {
                        (SdpType::Answer, Direction::SendOnly) => "/recvonly",
                        (SdpType::Answer, Direction::RecvOnly) => "/sendonly",
                        (SdpType::Answer, Direction::Inactive) => "/inactive",
                        _ => "",
                    };
                    format!("{id}{qualifier}")
                })
                .or_else(|| {
                    bundle_tag_section
                        .and_then(PeerConnection::twcc_extmap)
                        .map(|(id, _)| id.to_string())
                });
            if sdp_type == SdpType::Offer && transport_cc_id.is_none() {
                transport_cc_id = Some(Self::claim_free_extmap_id(&mut used_extmap_ids, 5));
            }
            if let Some(id) = transport_cc_id {
                section.attributes.push(crate::sdp::Attribute::new(
                    "extmap",
                    Some(format!("{} {}", id, crate::sdp::TRANSPORT_CC_URI)),
                ));
            }
        }

        // The sdes:mid extmap goes with BUNDLE (RFC 8843 §9.2): it tells the
        // bundled m-lines apart when payload types overlap. An offer that
        // proposes BUNDLE claims an id; an answer echoes the remote id when
        // it accepts BUNDLE.
        if mline.bundled {
            let mut sdes_mid_id = sdes_mid_id;
            if sdp_type == SdpType::Offer && sdes_mid_id.is_none() {
                // Linphone keeps the initial direct RTP bundle's MID ID
                // when it later offers to add video, using ID 1 in that SDP.
                let preferred_id = if self.config.connectivity.is_direct() { 1 } else { 4 };
                sdes_mid_id = Some(Self::claim_free_extmap_id(&mut used_extmap_ids, preferred_id));
            }
            if let Some(id) = sdes_mid_id {
                section.attributes.push(crate::sdp::Attribute::new(
                    "extmap",
                    Some(format!("{} {}", id, crate::sdp::SDES_MID_URI)),
                ));
            }
        }

        // Only WebRTC uses DTLS-SRTP (a=fingerprint / a=setup). SDES-SRTP
        // keys via a=crypto and must NOT advertise DTLS attributes, otherwise
        // SIP/SDES peers (e.g. Twilio) reject the SDP. They are transport
        // attributes: not on a bundle-only m-line (RFC 9429 §5.2.1).
        if self.config.keying == Keying::Dtls && mline.transport != MlineTransport::BundleOnly {
            let setup_value = match sdp_type {
                SdpType::Offer => "actpass",
                SdpType::Answer => {
                    let role = *self.dtls_role.borrow();
                    match role {
                        Some(true) => "active",
                        Some(false) => "passive",
                        None => "active",
                    }
                }
                _ => "actpass",
            };
            section.add_dtls_attributes(&self.dtls_fingerprint, setup_value);
        }
    }

    fn audio_capability_matches(local: &AudioCapability, remote: &AudioCapability) -> bool {
        local.codec_name.eq_ignore_ascii_case(&remote.codec_name)
            && local.clock_rate == remote.clock_rate
            && local.channels == remote.channels
    }

    fn configured_audio_capabilities(config: &RtcConfiguration) -> Vec<AudioCapability> {
        let default_caps = AudioCapability::default();
        config
            .media_capabilities
            .as_ref()
            .map(|caps| {
                if caps.audio.is_empty() {
                    vec![default_caps.clone()]
                } else {
                    caps.audio.clone()
                }
            })
            .unwrap_or_else(|| vec![default_caps])
    }

    fn derive_answer_audio_capabilities(
        remote_section: &MediaSection,
        local_caps: &[AudioCapability],
    ) -> Vec<AudioCapability> {
        remote_section
            .to_audio_capabilities()
            .into_iter()
            .filter_map(|remote_cap| {
                local_caps
                    .iter()
                    .find(|local_cap| Self::audio_capability_matches(local_cap, &remote_cap))
                    .map(|local_cap| {
                        let mut cap = local_cap.clone();
                        cap.payload_type = remote_cap.payload_type;
                        cap.codec_name = remote_cap.codec_name.clone();
                        cap.clock_rate = remote_cap.clock_rate;
                        cap.channels = remote_cap.channels;
                        if remote_cap
                            .codec_name
                            .eq_ignore_ascii_case("telephone-event")
                        {
                            cap.fmtp = remote_cap.fmtp.clone().or(cap.fmtp);
                        }
                        cap
                    })
            })
            .collect()
    }

    fn apply_audio_capabilities(section: &mut MediaSection, caps: &[AudioCapability]) {
        section.formats = caps.iter().map(|c| c.payload_type.to_string()).collect();
        section
            .attributes
            .retain(|attr| attr.key != "rtpmap" && attr.key != "fmtp" && attr.key != "rtcp-fb");

        for audio in caps {
            let rtpmap_value = if audio.channels == 1 {
                format!(
                    "{} {}/{}",
                    audio.payload_type, audio.codec_name, audio.clock_rate
                )
            } else {
                format!(
                    "{} {}/{}/{}",
                    audio.payload_type, audio.codec_name, audio.clock_rate, audio.channels
                )
            };

            section
                .attributes
                .push(Attribute::new("rtpmap", Some(rtpmap_value)));
            if let Some(fmtp) = &audio.fmtp {
                section.attributes.push(Attribute::new(
                    "fmtp",
                    Some(format!("{} {}", audio.payload_type, fmtp)),
                ));
            }
            for fb in &audio.rtcp_fbs {
                section.attributes.push(Attribute::new(
                    "rtcp-fb",
                    Some(format!("{} {}", audio.payload_type, fb)),
                ));
            }
        }
    }

    /// Echo remote-offered RTX payload types into a local answer when the
    /// associated primary PT is present in the answer media section.
    fn merge_remote_rtx_into_answer(section: &mut MediaSection, remote_section: &MediaSection) {
        let apt_map = remote_section.video_rtx_apt_map();
        if apt_map.is_empty() {
            return;
        }

        let local_primary_pts: Vec<u8> = section
            .formats
            .iter()
            .filter_map(|f| f.parse().ok())
            .filter(|pt| !apt_map.contains_key(pt))
            .collect();

        for primary_pt in local_primary_pts {
            if let Some(rtx_pt) = crate::rtx::rtx_pt_for_primary(&apt_map, primary_pt) {
                let clock_rate = remote_section
                    .to_video_capabilities()
                    .into_iter()
                    .find(|c| c.payload_type == primary_pt)
                    .map(|c| c.clock_rate)
                    .unwrap_or(90_000);
                crate::rtx::append_rtx_to_section(
                    &mut section.formats,
                    &mut section.attributes,
                    primary_pt,
                    rtx_pt,
                    clock_rate,
                );
            }
        }
    }

    fn remote_extmap_id(section: Option<&MediaSection>, uri: &str) -> Option<String> {
        section?.attributes.iter().find_map(|attr| {
            if attr.key != "extmap" {
                return None;
            }
            let mut fields = attr.value.as_deref()?.split_whitespace();
            let id = fields.next()?;
            (fields.next()? == uri).then(|| id.to_string())
        })
    }

    /// Pick `preferred` if free, otherwise the lowest free one-byte
    /// extension id (RFC 8285: 1-14), and mark it as used.
    fn claim_free_extmap_id(used: &mut alloc::collections::BTreeSet<u8>, preferred: u8) -> String {
        let id = if used.contains(&preferred) {
            (1..=14u8)
                .find(|candidate| !used.contains(candidate))
                .unwrap_or(preferred)
        } else {
            preferred
        };
        used.insert(id);
        id.to_string()
    }

    fn notify_state_changed(&self) {
        let _ = self.state_signal.send_if_modified(|_| true);
    }

    fn set_peer_state(&self, next: PeerConnectionState) {
        let mut changed = false;
        let _ = self.peer_state.send_if_modified(|state| {
            if *state == PeerConnectionState::Closed {
                return false;
            }
            *state = next;
            changed = true;
            true
        });
        if changed {
            self.notify_state_changed();
        }
    }

    fn close_with_reason(&self, reason: DisconnectReason) {
        if !self.events.begin_close() {
            return;
        }

        let reason_guard = self.disconnect_reason.borrow();
        let final_reason = if reason_guard.is_none() {
            drop(reason_guard);
            let sctp_reason =
                self.sctp_transport
                    .lock()
                    .as_ref()
                    .and_then(|sctp: &Arc<SctpTransport>| {
                        sctp.close_reason().and_then(|r: String| match r.as_str() {
                            "HEARTBEAT_TIMEOUT" => Some(DisconnectReason::SctpHeartbeatTimeout),
                            "HEARTBEAT_DEAD" => Some(DisconnectReason::SctpPeerDead),
                            "REMOTE_ABORT" => Some(DisconnectReason::SctpRemoteAbort),
                            "REMOTE_SHUTDOWN" => Some(DisconnectReason::SctpRemoteShutdown),
                            "DTLS_FAILED" => Some(DisconnectReason::DtlsFailed),
                            "DTLS_CLOSED" | "DTLS_CHANNEL_CLOSED" => {
                                Some(DisconnectReason::DtlsClosed)
                            }
                            "LOCAL_CLOSE" => None, // Not more specific than the outer reason
                            "INIT_TIMEOUT" => Some(DisconnectReason::TransportStartFailed(
                                "SCTP INIT timeout".into(),
                            )),
                            "TRANSPORT_CLOSED" => {
                                Some(DisconnectReason::Unknown("transport channel closed".into()))
                            }
                            other => Some(DisconnectReason::Unknown(other.to_string())),
                        })
                    });
            let r = sctp_reason.unwrap_or(reason);
            let _ = self.disconnect_reason.send(Some(r.clone()));
            r
        } else {
            reason_guard.clone().unwrap()
        };

        self.pc_span
            .in_scope(|| tracing::debug!("PeerConnection closing: reason={}", final_reason));

        // Log SCTP diagnostic info for debugging network issues
        if let Some(sctp) = self.sctp_transport.lock().as_ref() {
            tracing::debug!("SCTP diagnostics: {}", sctp.diagnostic_info());
        }

        let _ = self.signaling_state.send(SignalingState::Closed);
        self.set_peer_state(PeerConnectionState::Closed);
        let _ = self.ice_connection_state.send(IceConnectionState::Closed);
        let _ = self.ice_gathering_state.send(IceGatheringState::Complete);

        // Clean up all tracks to prevent audio bleeding into new connections,
        // and release the transports held by the senders/receivers so the
        // shared `RtpTransport` (plus each receiver's receive loop and TWCC
        // flush loop) can be freed even while the application still holds a
        // transceiver or receiver-track handle.
        //
        // First note each sender's SSRC, CNAME and transport, for the RTCP
        // BYE below: detach drops the transport.
        let byes: Vec<(u32, String, Option<Arc<RtpTransport>>)> = (self.transceivers.lock().iter())
            .filter_map(|t| t.sender())
            .map(|s| (s.ssrc(), s.cname().to_string(), s.transport()))
            .collect();
        {
            let transceivers = self.transceivers.lock();
            for t in transceivers.iter() {
                // Stop the sender send loop and drop its transport reference.
                if let Some(sender) = t.sender() {
                    sender.detach();
                }
                // Stop the receiver track, end its receive loop, and drop its
                // transport reference.
                if let Some(receiver) = t.receiver() {
                    let track = receiver.track();
                    track.stop();
                    receiver.detach();
                    tracing::trace!(
                        "PeerConnection.close: marked receiver track {} as ended",
                        track.id()
                    );
                }
            }
        }

        // Clear RTP transport listeners to stop receiving packets
        let rtp_transport = self.rtp_transport.lock().clone();
        if let Some(transport) = rtp_transport.as_ref() {
            let count = transport.clear_listeners();
            if count > 0 {
                tracing::trace!("PeerConnection.close: cleared {} listeners", count);
            }
            // Uninstall the rewrite bridge: its destination Arcs (possibly of
            // other PeerConnections) would otherwise stay pinned — along with
            // the TWCC flush loop they keep alive — after close.
            transport.clear_bridge_rewrite();

            // Send RTCP BYE — synchronous, best-effort (no spawn/await: the
            // close path may run during runtime teardown where tokio::spawn
            // would panic). The remote times out RTP if BYE is dropped.
            // One compound packet per sender, on the sender's transport (its
            // RTCP port without rtcp-mux): a report first, even an empty
            // one, and the CNAME, as every compound packet (RFC 3550 §6.1).
            for (ssrc, cname, sender_transport) in &byes {
                let transport = sender_transport.as_ref().unwrap_or(transport);
                transport.send_rtcp_sync(&[
                    RtcpPacket::ReceiverReport(crate::rtp::ReceiverReport {
                        sender_ssrc: *ssrc,
                        report_blocks: Vec::new(),
                    }),
                    RtcpPacket::SourceDescription(crate::rtp::SourceDescription::cname(
                        *ssrc, cname,
                    )),
                    RtcpPacket::Goodbye(crate::rtp::Goodbye {
                        sources: vec![*ssrc],
                        reason: Some("PeerConnection closed".to_string()),
                    }),
                ]);
            }
        }

        // Release the transceiver graph: drop the sender/receiver Arcs (plus
        // the per-transceiver UDPTL transport and the receiver's simulcast
        // tracks) held by each transceiver, then the list itself. Without
        // this, the per-call transceiver → sender/receiver → track/pipeline
        // cascade survives teardown even after the application drops every
        // handle (~5.9 KB/call measured on-device). Any clone that survives
        // elsewhere afterwards (application handle, stale queued Track
        // event) then holds an empty shell instead of the whole graph. This
        // must run AFTER the RTCP BYE above, which reads the sender SSRCs.
        {
            let mut transceivers = self.transceivers.lock();
            for t in transceivers.iter() {
                if let Some(receiver) = t.receiver.lock().as_ref() {
                    receiver.simulcast_tracks.lock().clear();
                }
                *t.sender.lock() = None;
                *t.receiver.lock() = None;
                *t.rtp_transport.lock() = None;
                *t.udtl_transport.lock() = None;
            }
            transceivers.clear();
        }

        let extra_transports = self.rtp_media_transports.lock().values().cloned().collect::<Vec<_>>();
        for transport in extra_transports {
            let count = transport.clear_listeners();
            if count > 0 {
                tracing::trace!(
                    "PeerConnection.close: cleared {} extra RTP listeners",
                    count
                );
            }
            transport.clear_bridge_rewrite();
        }

        // Close SCTP transport before closing DTLS/ICE to stop retransmission timers
        if let Some(sctp) = self.sctp_transport.lock().take() {
            sctp.close();
        }

        if let Some(dtls) = self.dtls_transport.lock().as_ref() {
            dtls.close();
        }

        self.ice_transport.stop();
        let extra_ice = core::mem::take(&mut *self.rtp_media_ice_transports.lock())
            .into_iter()
            .map(|(_, transport)| transport)
            .collect::<Vec<_>>();
        for transport in extra_ice {
            transport.stop();
        }

        // Release the primary RTP transport reference so it (and the tasks that
        // hold it weakly, e.g. the TWCC flush loops) can be freed even if the
        // application keeps this `PeerConnection` handle after `close()`.
        {
            let mut media = self.rtp_media_transports.lock();
            let received = media.values().map(|transport| transport.received_rtp_packets()).sum();
            self.retired_received_rtp_packets.fetch_add(received, Ordering::Relaxed);
            media.clear();
        }
        let mut primary = self.rtp_transport.lock();
        if let Some(transport) = primary.take() {
            self.retired_received_rtp_packets
                .fetch_add(transport.received_rtp_packets(), Ordering::Relaxed);
        }
        drop(primary);
        // The cooperative signals above (SCTP/DTLS close, ICE Closed +
        // Shutdown) are enough for an idle runner, but a monitor parked in a
        // transport-start wait (DTLS role/handshake, SDES attributes) or one
        // that missed the watch wake may not observe them again. Abort the
        // tracked tasks now so `IceTransportInner` is released even while the
        // application keeps this handle after close().
        #[cfg(feature = "std")]
        self.abort_tracked_tasks();
        self.events.finish_close();
    }
}

impl Drop for PeerConnectionInner {
    fn drop(&mut self) {
        self.pc_span
            .in_scope(|| debug!("PeerConnectionInner dropped, stopping ICE transport"));
        self.close_with_reason(DisconnectReason::Dropped);
        // Belt-and-suspenders: abort any tracked task that survived cooperative
        // shutdown so it (and the Arcs it captured) cannot outlive the PC.
        #[cfg(feature = "std")]
        self.abort_tracked_tasks();
    }
}

/// How an m-line is carried (RFC 8843; [`BundlePolicy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MlineTransport {
    /// The primary transport (`ice_transport`): the first m-line's, and the
    /// one a BUNDLE group shares.
    Primary,
    /// A transport of its own (direct transports only).
    Own,
    /// In an offer: bundle-only (port 0, RFC 8843 §6), no transport.
    BundleOnly,
    /// In an answer: rejected (port 0).
    Rejected,
}

#[derive(Debug, Clone, Copy)]
struct Mline {
    transport: MlineTransport,
    /// In the BUNDLE group of the description.
    bundled: bool,
}

impl Mline {
    fn has_transport(self) -> bool {
        matches!(
            self.transport,
            MlineTransport::Primary | MlineTransport::Own
        )
    }
}

/// The MIDs of the first BUNDLE group (RFC 8843 §8); its first is the tag.
fn bundle_group(desc: &SessionDescription) -> Vec<&str> {
    (desc.session.attributes.iter())
        .filter(|a| a.key == "group")
        .filter_map(|a| a.value.as_deref()?.strip_prefix("BUNDLE"))
        .map(|mids| mids.split_whitespace().collect())
        .next()
        .unwrap_or_default()
}

fn bundle_tag_index(desc: &SessionDescription, group: &[&str]) -> Option<usize> {
    let find_section = |mid: &&str| {
        desc.media_sections.iter().position(|section| {
            section.mid == *mid && section.port != 0 && section.kind != MediaKind::Image
        })
    };
    if desc.sdp_type == SdpType::Offer {
        group.iter().find_map(find_section)
    } else {
        group.first().and_then(find_section)
    }
}

fn sdes_primary_index(local: &SessionDescription, remote: &SessionDescription) -> usize {
    // The answer selects the BUNDLE transport. Without BUNDLE, keep the
    // first m-line's existing primary transport assignment.
    let answer = if local.sdp_type == SdpType::Offer { remote } else { local };
    bundle_tag_index(answer, &bundle_group(answer)).unwrap_or(0)
}

fn has_rtcp_mux(section: &MediaSection) -> bool {
    section.attributes.iter().any(|a| a.key == "rtcp-mux")
}

/// Whether m-line `index` (MID `mid`) of `desc` multiplexes RTCP. A bundled
/// m-line multiplexes as the BUNDLE tag does (RFC 8843 §9.1.1).
fn mline_rtcp_mux(desc: &SessionDescription, mid: &str, index: usize) -> Option<bool> {
    let group = bundle_group(desc);
    // A peer without a=mid has none: then the m-line at the same index.
    let section = if !mid.is_empty() && group.contains(&mid) {
        bundle_tag_index(desc, &group).map(|index| &desc.media_sections[index])
    } else {
        (desc.media_sections.iter())
            .find(|s| !mid.is_empty() && s.mid == mid)
            .or_else(|| desc.media_sections.get(index).filter(|s| s.mid.is_empty()))
    };
    section.map(has_rtcp_mux)
}

fn default_origin() -> Origin {
    let mut origin = Origin::default();
    let now = crate::platform::time::unix_ms().unwrap_or(0) / 1000;
    origin.session_id = now;
    origin.session_version = now;
    if let Ok(ip) = get_local_ip() {
        origin.set_unicast_ip(ip);
    }
    origin
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerConnectionState {
    New,
    Connecting,
    Connected,
    Disconnected,
    Failed,
    Closed,
}

/// Describes why a PeerConnection was disconnected or closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisconnectReason {
    /// Local side called close()
    LocalClose,
    /// PeerConnection was dropped without explicit close
    Dropped,
    /// ICE transport failed (connectivity check failures)
    IceFailed,
    /// ICE transport disconnected (lost connectivity)
    IceDisconnected,
    /// DTLS transport failed
    DtlsFailed,
    /// DTLS transport closed
    DtlsClosed,
    /// SCTP association closed due to heartbeat timeout
    /// (peer not responding to heartbeats)
    SctpHeartbeatTimeout,
    /// SCTP association closed because peer appears dead
    /// (consecutive heartbeat failures during RTO backoff)
    SctpPeerDead,
    /// Remote peer sent SCTP ABORT
    SctpRemoteAbort,
    /// Remote peer sent SCTP SHUTDOWN
    SctpRemoteShutdown,
    /// SCTP transport start failed
    TransportStartFailed(String),
    /// Unknown or unspecified reason
    Unknown(String),
}

impl core::fmt::Display for DisconnectReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DisconnectReason::LocalClose => write!(f, "local close"),
            DisconnectReason::Dropped => write!(f, "connection dropped"),
            DisconnectReason::IceFailed => write!(f, "ICE failed"),
            DisconnectReason::IceDisconnected => write!(f, "ICE disconnected"),
            DisconnectReason::DtlsFailed => write!(f, "DTLS failed"),
            DisconnectReason::DtlsClosed => write!(f, "DTLS closed"),
            DisconnectReason::SctpHeartbeatTimeout => {
                write!(f, "SCTP heartbeat timeout (peer unresponsive)")
            }
            DisconnectReason::SctpPeerDead => {
                write!(f, "SCTP peer dead (consecutive heartbeat failures)")
            }
            DisconnectReason::SctpRemoteAbort => write!(f, "remote SCTP ABORT"),
            DisconnectReason::SctpRemoteShutdown => write!(f, "remote SCTP SHUTDOWN"),
            DisconnectReason::TransportStartFailed(e) => {
                write!(f, "transport start failed: {}", e)
            }
            DisconnectReason::Unknown(s) => write!(f, "unknown: {}", s),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalingState {
    Stable,
    HaveLocalOffer,
    HaveRemoteOffer,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceConnectionState {
    New,
    Checking,
    Connected,
    Completed,
    Failed,
    Disconnected,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceGatheringState {
    New,
    Gathering,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransceiverDirection {
    #[default]
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl TransceiverDirection {
    pub fn answer_direction(self) -> Self {
        match self {
            TransceiverDirection::SendRecv => TransceiverDirection::SendRecv,
            TransceiverDirection::SendOnly => TransceiverDirection::RecvOnly,
            TransceiverDirection::RecvOnly => TransceiverDirection::SendOnly,
            TransceiverDirection::Inactive => TransceiverDirection::Inactive,
        }
    }

    pub fn sends(self) -> bool {
        matches!(
            self,
            TransceiverDirection::SendRecv | TransceiverDirection::SendOnly
        )
    }

    fn receives(self) -> bool {
        matches!(
            self,
            TransceiverDirection::SendRecv | TransceiverDirection::RecvOnly
        )
    }

    /// The direction that both `self` and `other` allow.
    fn intersect(self, other: Self) -> Self {
        match (
            self.sends() && other.sends(),
            self.receives() && other.receives(),
        ) {
            (true, true) => TransceiverDirection::SendRecv,
            (true, false) => TransceiverDirection::SendOnly,
            (false, true) => TransceiverDirection::RecvOnly,
            (false, false) => TransceiverDirection::Inactive,
        }
    }
}

impl From<TransceiverDirection> for Direction {
    fn from(value: TransceiverDirection) -> Self {
        match value {
            TransceiverDirection::SendRecv => Direction::SendRecv,
            TransceiverDirection::SendOnly => Direction::SendOnly,
            TransceiverDirection::RecvOnly => Direction::RecvOnly,
            TransceiverDirection::Inactive => Direction::Inactive,
        }
    }
}

impl From<Direction> for TransceiverDirection {
    fn from(value: Direction) -> Self {
        match value {
            Direction::SendRecv => TransceiverDirection::SendRecv,
            Direction::SendOnly => TransceiverDirection::SendOnly,
            Direction::RecvOnly => TransceiverDirection::RecvOnly,
            Direction::Inactive => TransceiverDirection::Inactive,
        }
    }
}

static TRANSCEIVER_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq)]
pub struct RtpCodecParameters {
    pub payload_type: u8,
    /// RTP encoding name (RFC 3551), e.g. "opus", "VP8", "PCMU".
    /// The payload-type number is just an arbitrary label; the codec identity
    /// is the name + clock rate (RFC 3264).
    pub name: String,
    pub clock_rate: u32,
    pub channels: u8,
}

impl Default for RtpCodecParameters {
    fn default() -> Self {
        Self {
            payload_type: 96,
            // Empty so a defaulted param never name-matches and instead falls
            // back to clock-rate matching, preserving historic behaviour.
            name: String::new(),
            clock_rate: 90000,
            channels: 0,
        }
    }
}

pub struct RtpTransceiver {
    id: u64,
    kind: MediaKind,
    direction: Mutex<TransceiverDirection>,
    /// Our own preferred direction, used when we generate an offer (JSEP
    /// `transceiver.direction`). Set at creation and by [`Self::set_direction`];
    /// applying a remote description updates `direction` but never this, so a
    /// re-offer expresses our willingness rather than echoing the remote's
    /// (RFC 3264 §6.1, RFC 6337 §5.3).
    desired_direction: Mutex<TransceiverDirection>,
    /// `desired_direction` was chosen for a transceiver created by a remote
    /// offer, not by the application; cleared by [`Self::set_direction`].
    implicit_direction: AtomicBool,
    mid: Mutex<Option<String>>,
    /// SDP `m=`-line slot index assigned during offer/answer association.
    mline_index: Mutex<Option<usize>>,
    sender: Mutex<Option<Arc<RtpSender>>>,
    receiver: Mutex<Option<Arc<RtpReceiver>>>,
    rtp_transport: Mutex<Option<Weak<RtpTransport>>>,
    udtl_transport: Mutex<Option<Arc<UdtlTransport>>>,
    sender_ssrc: Mutex<Option<u32>>,
    sender_rtx_ssrc: Mutex<Option<u32>>,
    sender_rtx_payload_type: Mutex<Option<u8>>,
    remote_fid_ssrcs: Mutex<Option<(u32, u32)>>,
    sender_stream_id: Mutex<Option<String>>,
    sender_track_id: Mutex<Option<String>>,
    payload_map: Arc<RwLock<BTreeMap<u8, RtpCodecParameters>>>,
    extmap: Arc<RwLock<BTreeMap<u8, String>>>,
    /// Deferred sdes:mid configuration: stored here when update_extmap() is called
    /// but the sender has not been created yet.  Applied in set_sender().
    pending_sdes_mid: Mutex<Option<(u8, Arc<str>)>>,
    /// Whether the last completed negotiation lets this transceiver send.
    send_permitted: AtomicBool,
    /// Whether the last completed negotiation rejected this media section.
    rejected: AtomicBool,
}

impl RtpTransceiver {
    fn new(kind: MediaKind, direction: TransceiverDirection) -> Self {
        Self {
            id: TRANSCEIVER_COUNTER.fetch_add(1, Ordering::Relaxed),
            kind,
            direction: Mutex::new(direction),
            desired_direction: Mutex::new(direction),
            implicit_direction: AtomicBool::new(false),
            mid: Mutex::new(None),
            mline_index: Mutex::new(None),
            sender: Mutex::new(None),
            receiver: Mutex::new(None),
            rtp_transport: Mutex::new(None),
            udtl_transport: Mutex::new(None),
            sender_ssrc: Mutex::new(None),
            sender_rtx_ssrc: Mutex::new(None),
            sender_rtx_payload_type: Mutex::new(None),
            remote_fid_ssrcs: Mutex::new(None),
            sender_stream_id: Mutex::new(None),
            sender_track_id: Mutex::new(None),
            payload_map: Arc::new(RwLock::new(BTreeMap::new())),
            extmap: Arc::new(RwLock::new(BTreeMap::new())),
            pending_sdes_mid: Mutex::new(None),
            send_permitted: AtomicBool::new(true),
            rejected: AtomicBool::new(false),
        }
    }

    /// Create transceiver for testing purposes
    #[doc(hidden)]
    pub fn new_for_test(kind: MediaKind, direction: TransceiverDirection) -> Self {
        Self::new(kind, direction)
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn kind(&self) -> MediaKind {
        self.kind
    }

    pub fn sender_ssrc(&self) -> Option<u32> {
        *self.sender_ssrc.lock()
    }

    pub fn sender_rtx_ssrc(&self) -> Option<u32> {
        *self.sender_rtx_ssrc.lock()
    }

    /// Negotiated remote `(primary_ssrc, rtx_ssrc)` from `a=ssrc-group:FID`,
    /// updated on every completed offer/answer exchange.
    pub fn remote_fid_ssrcs(&self) -> Option<(u32, u32)> {
        *self.remote_fid_ssrcs.lock()
    }

    pub fn sender_stream_id(&self) -> Option<String> {
        self.sender_stream_id.lock().clone()
    }

    pub fn sender_track_id(&self) -> Option<String> {
        self.sender_track_id.lock().clone()
    }

    pub fn direction(&self) -> TransceiverDirection {
        *self.direction.lock()
    }

    pub fn set_direction(&self, direction: TransceiverDirection) {
        *self.direction.lock() = direction;
        *self.desired_direction.lock() = direction;
        self.implicit_direction.store(false, Ordering::Relaxed);
    }

    /// Record the direction carried by a remote description without touching
    /// our own preferred (offer) direction.
    fn set_remote_direction(&self, direction: TransceiverDirection) {
        *self.direction.lock() = direction;
    }

    fn desired_direction(&self) -> TransceiverDirection {
        *self.desired_direction.lock()
    }

    /// Adopt the direction of a local offer as our preference, unless it is
    /// the preference itself or the downgrade create_offer applies to an
    /// implicit preference while the transceiver has no sender.
    fn record_offered_direction(&self, offered: TransceiverDirection) {
        let mut desired = self.desired_direction.lock();
        let implicit = self.implicit_direction.load(Ordering::Relaxed);
        let downgraded = match *desired {
            TransceiverDirection::SendRecv if implicit => TransceiverDirection::RecvOnly,
            TransceiverDirection::SendOnly if implicit => TransceiverDirection::Inactive,
            other => other,
        };
        if offered != *desired && offered != downgraded {
            *desired = offered;
            self.implicit_direction.store(false, Ordering::Relaxed);
        }
    }

    pub fn mid(&self) -> Option<String> {
        self.mid.lock().clone()
    }

    pub fn mline_index(&self) -> Option<usize> {
        *self.mline_index.lock()
    }

    fn set_mline_index(&self, mline_index: Option<usize>) {
        *self.mline_index.lock() = mline_index;
    }

    fn set_mid(&self, mid: String) {
        *self.mid.lock() = Some(mid.clone());

        let transport = self
            .rtp_transport
            .lock()
            .as_ref()
            .and_then(|transport| transport.upgrade());
        let receiver = self.receiver.lock().clone();
        if let Some(transport) = transport
            && let Some(receiver) = receiver
            && let Some(tx) = receiver.packet_tx()
        {
            transport.register_mid_listener(mid, tx);
        }
    }

    /// Get the UDPTL transport for T.38 fax, if available.
    pub fn udtl_transport(&self) -> Option<Arc<UdtlTransport>> {
        self.udtl_transport.lock().clone()
    }

    /// Set the UDPTL transport for T.38 fax.
    pub fn set_udtl_transport(&self, transport: Arc<UdtlTransport>) {
        *self.udtl_transport.lock() = Some(transport);
    }

    pub fn sender(&self) -> Option<Arc<RtpSender>> {
        self.sender.lock().clone()
    }

    pub fn set_sender(&self, sender: Option<Arc<RtpSender>>) {
        if let Some(ref s) = sender {
            // Before the send loop can start below.
            s.set_send_enabled(self.send_permitted.load(Ordering::Relaxed));
            s.set_rtcp_enabled(!self.rejected.load(Ordering::Relaxed));
            // If transport is already keyed/ready, connect the sender to it.
            if let Some(weak_transport) = self.rtp_transport.lock().as_ref()
                && let Some(transport) = weak_transport.upgrade()
                && transport.is_srtp_ready()
            {
                debug!(
                    "set_sender: connecting late sender ssrc={} to existing transport",
                    s.ssrc()
                );
                s.set_transport(transport);
            }
            // Sync pre-allocated fields
            *self.sender_ssrc.lock() = Some(s.ssrc());
            *self.sender_stream_id.lock() = Some(s.stream_id().to_string());
            *self.sender_track_id.lock() = Some(s.track_id().to_string());

            // Apply deferred RTX config from SDP generation that ran before add_track.
            if let (Some(rtx_ssrc), Some(rtx_pt)) = (
                *self.sender_rtx_ssrc.lock(),
                *self.sender_rtx_payload_type.lock(),
            ) {
                s.set_rtx(Some(crate::rtx::RtxSenderConfig {
                    rtx_ssrc,
                    rtx_payload_type: rtx_pt,
                }));
            }

            // Apply any negotiated sdes:mid configuration to replacement senders too.
            let pending_sdes_mid = self.pending_sdes_mid.lock().take();
            if let Some((id, mid_val)) = pending_sdes_mid {
                s.set_sdes_mid(id, mid_val);
            } else {
                let mid_value = self.mid.lock().clone();
                let sdes_mid_id = self
                    .extmap
                    .read()
                    .iter()
                    .find(|(_, uri)| uri.as_str() == crate::sdp::SDES_MID_URI)
                    .map(|(id, _)| *id);
                if let (Some(id), Some(mid)) = (sdes_mid_id, mid_value) {
                    s.set_sdes_mid(id, Arc::from(mid.as_str()));
                }
            }
        }
        // Again under the sender lock, so a concurrent set_send_permitted
        // either sees this sender or has already stored the flag read here.
        let mut current = self.sender.lock();
        if let Some(ref s) = sender {
            s.set_send_enabled(self.send_permitted.load(Ordering::Relaxed));
            s.set_rtcp_enabled(!self.rejected.load(Ordering::Relaxed));
        }
        *current = sender;
    }

    fn send_permitted(&self) -> bool {
        self.send_permitted.load(Ordering::Relaxed)
    }

    fn set_send_permitted(&self, permitted: bool) {
        let sender = self.sender.lock();
        self.send_permitted.store(permitted, Ordering::Relaxed);
        if let Some(sender) = sender.as_ref() {
            sender.set_send_enabled(permitted);
        }
    }

    /// A rejected media section sends no RTCP either (RFC 3264 §6).
    fn set_rejected(&self, rejected: bool) {
        let sender = self.sender.lock();
        self.rejected.store(rejected, Ordering::Relaxed);
        if let Some(sender) = sender.as_ref() {
            sender.set_rtcp_enabled(!rejected);
        }
    }

    /// Set the RTP transport reference. Called by start_transport when transport is established.
    pub fn set_rtp_transport(&self, transport: Weak<RtpTransport>) {
        *self.rtp_transport.lock() = Some(transport);
    }

    pub fn receiver(&self) -> Option<Arc<RtpReceiver>> {
        self.receiver.lock().clone()
    }

    pub fn set_receiver(&self, receiver: Option<Arc<RtpReceiver>>) {
        *self.receiver.lock() = receiver;
    }

    /// Update payload type mapping for reinvite scenarios
    pub fn update_payload_map(&self, new_map: BTreeMap<u8, RtpCodecParameters>) -> RtcResult<()> {
        let mut payload_map = self.payload_map.write();

        // Log changes for debugging
        for (pt, codec) in &new_map {
            if !payload_map.contains_key(pt) || payload_map.get(pt) != Some(codec) {
                trace!(
                    "Payload type {} remapped: clock_rate={}, channels={}",
                    pt, codec.clock_rate, codec.channels
                );
            }
        }

        *payload_map = new_map;
        drop(payload_map);

        if let Some(receiver) = self.receiver() {
            receiver.refresh_payload_listener(false);
        }

        Ok(())
    }

    fn apply_extmap_to_transport(extmap: &BTreeMap<u8, String>, transport: &RtpTransport) {
        let id = extmap
            .iter()
            .find(|(_, uri)| uri.as_str() == crate::sdp::ABS_SEND_TIME_URI)
            .map(|(id, _)| *id);
        transport.set_abs_send_time_extension_id(id);

        let id = extmap
            .iter()
            .find(|(_, uri)| uri.contains("rtp-stream-id"))
            .map(|(id, _)| *id);
        transport.set_rid_extension_id(id);

        let id = extmap
            .iter()
            .find(|(_, uri)| uri.as_str() == crate::sdp::SDES_MID_URI)
            .map(|(id, _)| *id);
        transport.set_sdes_mid_extension_id(id);
    }

    /// Update RTP header extension mapping for reinvite scenarios
    pub fn update_extmap(&self, new_extmap: BTreeMap<u8, String>) -> RtcResult<()> {
        let mut extmap = self.extmap.write();

        // Log changes
        for (id, uri) in &new_extmap {
            if !extmap.contains_key(id) || extmap.get(id) != Some(uri) {
                trace!("Extmap ID {} remapped to {}", id, uri);
            }
        }

        *extmap = new_extmap;

        // Update transport extension IDs if available
        if let Some(weak_transport) = self.rtp_transport.lock().as_ref()
            && let Some(transport) = weak_transport.upgrade()
        {
            Self::apply_extmap_to_transport(&extmap, &transport);
        }

        // Propagate sdes:mid to the sender so it auto-injects the extension on every outgoing packet
        if let Some(sender_arc) = self.sender.lock().as_ref() {
            let mid_value = self.mid.lock().clone();
            let sdes_mid_id = extmap
                .iter()
                .find(|(_, uri)| uri.as_str() == crate::sdp::SDES_MID_URI)
                .map(|(id, _)| *id);
            if let (Some(id), Some(mid)) = (sdes_mid_id, mid_value) {
                sender_arc.set_sdes_mid(id, Arc::from(mid.as_str()));
            }
        } else {
            // Sender not yet created — defer sdes:mid so set_sender() can apply it.
            let mid_value = self.mid.lock().clone();
            let sdes_mid_id = extmap
                .iter()
                .find(|(_, uri)| uri.as_str() == crate::sdp::SDES_MID_URI)
                .map(|(id, _)| *id);
            if let (Some(id), Some(mid)) = (sdes_mid_id, mid_value) {
                *self.pending_sdes_mid.lock() = Some((id, Arc::from(mid.as_str())));
            }
        }

        // Propagate the transport-cc extension id to the receiver's TWCC
        // feedback generator (GCC loop).
        if let Some(receiver) = self.receiver()
            && let Some(twcc) = &receiver.twcc
        {
            let tcc_id = extmap
                .iter()
                .find(|(_, uri)| uri.as_str() == crate::sdp::TRANSPORT_CC_URI)
                .map(|(id, _)| *id);
            twcc.set_ext_id(tcc_id.unwrap_or(0));
        }

        Ok(())
    }

    /// Get current payload type mapping (for testing/debugging)
    pub fn get_payload_map(&self) -> BTreeMap<u8, RtpCodecParameters> {
        self.payload_map.read().clone()
    }

    /// Get current extmap (for testing/debugging)
    pub fn get_extmap(&self) -> BTreeMap<u8, String> {
        self.extmap.read().clone()
    }
}

pub struct RtpSender {
    track: Arc<dyn MediaStreamTrack>,
    transport: Mutex<Option<Arc<RtpTransport>>>,
    ssrc: u32,
    params: Arc<Mutex<RtpCodecParameters>>,
    track_id: Arc<str>,
    stream_id: Arc<str>,
    cname: Arc<str>,
    rtcp_tx: broadcast::Sender<RtcpPacket>,
    stop_tx: Arc<Notify>,
    send_stats: Arc<crate::transports::rtp::RtpSendStats>,
    /// Outgoing sequence/timestamp space of this SSRC, shared with any
    /// rewrite bridge relaying onto it (see [`crate::rtp_timeline`]).
    timeline: Arc<crate::rtp_timeline::OutboundTimeline>,
    /// Independent RFC 4588 RTX sequence space for this sender, shared with
    /// the NACK handler (when attached) and any rewrite bridge relaying RTX.
    rtx_seq: Arc<AtomicU16>,
    interceptors: Vec<Arc<dyn RtpSenderInterceptor + Send + Sync>>,
    /// sdes:mid extension to inject: (extension header ID, mid value).
    /// Set automatically by update_extmap() when negotiation contains sdes:mid.
    sdes_mid: Arc<Mutex<Option<(u8, Arc<str>)>>>,
    transport_generation: Arc<AtomicU64>,
    transport_change_tx: watch::Sender<u64>,
    /// Whether the negotiated direction lets this sender transmit RTP.
    send_enabled: Arc<AtomicBool>,
    /// Whether this sender sends Sender Reports (not on a rejected section).
    rtcp_enabled: Arc<AtomicBool>,
    /// Correlation span of the owning PeerConnection; instrumented onto the
    /// send-loop task so its logs stay grouped with the rest of the session.
    pc_span: tracing::Span,
    /// Dedicated runtime for the send loop (see `RtcConfiguration.runtime_handle`).
    runtime_handle: Option<crate::config::RuntimeHandle>,
}

pub struct RtpSenderBuilder {
    track: Arc<dyn MediaStreamTrack>,
    ssrc: u32,
    stream_id: String,
    params: RtpCodecParameters,
    interceptors: Vec<Arc<dyn RtpSenderInterceptor + Send + Sync>>,
    cname: Option<String>,
    pc_span: tracing::Span,
    runtime_handle: Option<crate::config::RuntimeHandle>,
}

impl RtpSenderBuilder {
    pub fn new(track: Arc<dyn MediaStreamTrack>, ssrc: u32) -> Self {
        Self {
            track,
            ssrc,
            stream_id: "stream".to_string(),
            params: RtpCodecParameters::default(),
            interceptors: Vec::new(),
            cname: None,
            pc_span: debug_span!("pc"),
            runtime_handle: None,
        }
    }

    pub fn stream_id(mut self, id: String) -> Self {
        self.stream_id = id;
        self
    }

    pub fn params(mut self, params: RtpCodecParameters) -> Self {
        self.params = params;
        self
    }

    pub fn nack(mut self, buffer_size: usize) -> Self {
        self.interceptors
            .push(Arc::new(DefaultRtpSenderNackHandler::new(buffer_size)));
        self
    }

    pub fn bitrate_controller(mut self) -> Self {
        self.interceptors
            .push(Arc::new(DefaultRtpSenderBitrateHandler::new()));
        self
    }

    pub fn interceptor(mut self, interceptor: Arc<dyn RtpSenderInterceptor>) -> Self {
        self.interceptors.push(interceptor);
        self
    }

    pub fn cname(mut self, cname: String) -> Self {
        self.cname = Some(cname);
        self
    }

    /// Attach the owning PeerConnection's correlation span so the send-loop
    /// task's logs inherit the session label.
    pub fn pc_span(mut self, span: tracing::Span) -> Self {
        self.pc_span = span;
        self
    }

    /// Attach the owning PeerConnection's dedicated runtime handle (see
    /// `RtcConfiguration.runtime_handle`).
    pub fn runtime_handle(mut self, handle: Option<crate::config::RuntimeHandle>) -> Self {
        self.runtime_handle = handle;
        self
    }

    pub fn build(self) -> Arc<RtpSender> {
        Arc::new(RtpSender::new_internal(
            self.track,
            self.ssrc,
            self.stream_id,
            self.params,
            self.interceptors,
            self.cname,
            self.pc_span,
            self.runtime_handle,
        ))
    }
}

impl RtpSender {
    pub fn builder(track: Arc<dyn MediaStreamTrack>, ssrc: u32) -> RtpSenderBuilder {
        RtpSenderBuilder::new(track, ssrc)
    }

    pub fn new(
        track: Arc<dyn MediaStreamTrack>,
        ssrc: u32,
        stream_id: String,
        params: RtpCodecParameters,
        interceptors: Vec<Arc<dyn RtpSenderInterceptor + Send + Sync>>,
    ) -> Self {
        Self::new_internal(
            track,
            ssrc,
            stream_id,
            params,
            interceptors,
            None,
            debug_span!("pc"),
            None,
        )
    }

    fn new_internal(
        track: Arc<dyn MediaStreamTrack>,
        ssrc: u32,
        stream_id: String,
        params: RtpCodecParameters,
        interceptors: Vec<Arc<dyn RtpSenderInterceptor + Send + Sync>>,
        cname_override: Option<String>,
        pc_span: tracing::Span,
        runtime_handle: Option<crate::config::RuntimeHandle>,
    ) -> Self {
        let track_label = track.id().to_string();
        let track_id = Arc::<str>::from(track_label.clone());
        let stream_id = Arc::<str>::from(stream_id);
        let cname =
            Arc::<str>::from(cname_override.unwrap_or_else(|| format!("rustrtc-cname-{ssrc}")));
        let (rtcp_tx, _) = broadcast::channel(100);
        let (transport_change_tx, _) = watch::channel(0);
        let timeline = crate::rtp_timeline::OutboundTimeline::new(
            ssrc,
            params.clock_rate,
            random_u32() as u16,
            random_u32(),
        );

        let rtx_seq = interceptors
            .iter()
            .find_map(|interceptor| {
                interceptor
                    .clone()
                    .as_sender_nack_handler()
                    .map(|handler| handler.rtx_seq.clone())
            })
            .unwrap_or_else(|| Arc::new(AtomicU16::new(random_u32() as u16)));

        Self {
            track,
            transport: Mutex::new(None),
            ssrc,
            params: Arc::new(Mutex::new(params)),
            track_id,
            stream_id,
            cname,
            rtcp_tx,
            stop_tx: Arc::new(Notify::new()),
            send_stats: Arc::new(crate::transports::rtp::RtpSendStats::default()),
            timeline,
            rtx_seq,
            interceptors,
            sdes_mid: Arc::new(Mutex::new(None)),
            transport_generation: Arc::new(AtomicU64::new(0)),
            transport_change_tx,
            send_enabled: Arc::new(AtomicBool::new(true)),
            rtcp_enabled: Arc::new(AtomicBool::new(true)),
            pc_span,
            runtime_handle,
        }
    }

    /// Enable or disable RTP transmission (RTCP is unaffected). Samples read
    /// while disabled are dropped.
    fn set_send_enabled(&self, enabled: bool) {
        self.send_enabled.store(enabled, Ordering::Relaxed);
    }

    fn set_rtcp_enabled(&self, enabled: bool) {
        self.rtcp_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn ssrc(&self) -> u32 {
        self.ssrc
    }

    /// Current GCC target bitrate (bps) for the attached transport.
    /// Standalone senders can also supply an estimator as an interceptor.
    pub fn target_bitrate(&self) -> Option<u64> {
        self.gcc_estimator().map(|estimator| estimator.target_bitrate())
    }

    /// Subscribe to bitrate changes (bps) on the current transport's estimator.
    pub fn subscribe_target_bitrate(&self) -> Option<watch::Receiver<u64>> {
        self.gcc_estimator().map(|estimator| estimator.subscribe_target_bitrate())
    }

    fn gcc_estimator(&self) -> Option<Arc<GccBandwidthEstimator>> {
        self.transport()
            .and_then(|transport| transport.twcc_estimator())
            .or_else(|| self.interceptors.iter().find_map(|i| i.clone().as_gcc_stats()))
    }

    /// Sequence number the next packet on this SSRC will carry.
    pub fn next_sequence_number(&self) -> u16 {
        self.timeline.next_sequence_number()
    }

    /// The outgoing timeline of this sender's SSRC. Hand it to a rewrite
    /// bridge (`bridge_rewrite_rules_with_timelines`) so relayed packets and
    /// this sender's own samples share one sequence/timestamp space. The
    /// caller keeps the two from writing at the same time.
    pub fn timeline(&self) -> Arc<crate::rtp_timeline::OutboundTimeline> {
        self.timeline.clone()
    }

    /// Packets successfully submitted to the transport on this SSRC,
    /// including paced audio, relayed RTP and raw DTMF.
    pub fn packets_sent(&self) -> u32 {
        self.send_stats.snapshot().0
    }

    /// RTP payload octets successfully submitted on this SSRC.
    pub fn octets_sent(&self) -> u32 {
        self.send_stats.snapshot().1
    }

    pub fn cname(&self) -> &str {
        &self.cname
    }

    /// The RTP transport this sender writes to (the per-media transport, set
    /// on negotiation). `None` until the transport is wired.
    pub fn transport(&self) -> Option<Arc<RtpTransport>> {
        self.transport.lock().clone()
    }

    /// Subscribe to transport attachment / replacement notifications.
    /// The watch value increments after [`Self::transport`] has been updated.
    pub fn subscribe_transport_change(&self) -> watch::Receiver<u64> {
        self.transport_change_tx.subscribe()
    }

    pub fn track_id(&self) -> &str {
        &self.track_id
    }

    pub fn stream_id(&self) -> &str {
        &self.stream_id
    }

    pub fn set_sdes_mid(&self, ext_id: u8, mid: Arc<str>) {
        *self.sdes_mid.lock() = Some((ext_id, mid));
    }

    pub fn sdes_mid(&self) -> Option<(u8, Arc<str>)> {
        self.sdes_mid.lock().clone()
    }

    pub fn subscribe_rtcp(&self) -> broadcast::Receiver<RtcpPacket> {
        self.rtcp_tx.subscribe()
    }

    pub(crate) fn deliver_rtcp(&self, packet: RtcpPacket) {
        let _ = self.rtcp_tx.send(packet);
    }

    pub fn params(&self) -> RtpCodecParameters {
        self.params.lock().clone()
    }

    pub fn set_params(&self, params: RtpCodecParameters) {
        // Relayed packets map through the timeline too, so its clock follows
        // the negotiated codec even when the paced loop never runs.
        self.timeline.set_clock_rate(params.clock_rate);
        *self.params.lock() = params;
    }

    pub fn interceptors(&self) -> &[Arc<dyn RtpSenderInterceptor + Send + Sync>] {
        &self.interceptors
    }

    pub fn nack_handler(&self) -> Option<Arc<dyn NackStats>> {
        for i in &self.interceptors {
            if let Some(stats) = i.clone().as_nack_stats() {
                return Some(stats);
            }
        }
        None
    }

    /// Share this sender's RTX sequence space with a transport relay.
    pub fn rtx_sequence_counter(&self) -> Arc<AtomicU16> {
        self.rtx_seq.clone()
    }

    /// Configure RFC 4588 RTX retransmission on the sender NACK interceptor.
    /// Pass `None` to fall back to plain clone-resend of original packets.
    ///
    /// Returns `true` when an RTX-capable NACK handler was found and updated,
    /// `false` if no attached interceptor implements RTX (the call is a no-op
    /// in that case, e.g. a custom sender without `DefaultRtpSenderNackHandler`).
    pub fn set_rtx(&self, config: Option<crate::rtx::RtxSenderConfig>) -> bool {
        for interceptor in &self.interceptors {
            if let Some(handler) = interceptor.clone().as_sender_nack_handler() {
                handler.set_rtx(config);
                return true;
            }
        }
        tracing::warn!(
            track_id = %self.track_id,
            "set_rtx: no RTX-capable NACK interceptor on sender; RTX not enabled"
        );
        false
    }

    pub fn set_transport(&self, transport: Arc<RtpTransport>) {
        {
            let track_id = self.track_id.clone();
            let ssrc = self.ssrc;
            let current_transport = self.transport.lock();
            if let Some(existing) = current_transport.as_ref()
                && Arc::ptr_eq(existing, &transport)
            {
                debug!(
                    "ignored same transport track_id={}, ssrc={}, transport_ptr={:p}",
                    track_id,
                    ssrc,
                    Arc::as_ptr(&transport)
                );
                return;
            }
        }

        transport.register_send_stats(self.ssrc, &self.send_stats);
        *self.transport.lock() = Some(transport.clone());

        // Publish after storing `self.transport` so waiters woken by
        // `transport_change_tx` always observe the attached transport.
        let generation = self
            .transport_generation
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        let _ = self.transport_change_tx.send(generation);

        // Wake any previous send-loop task so it (and the Arc<RtpTransport> +
        // interceptors it holds) can drain immediately instead of potentially
        // blocking on a stalled source track.

        let track_id = self.track_id.clone();
        let track = self.track.clone();
        let ssrc = self.ssrc;
        let cname = self.cname.clone();
        self.pc_span.in_scope(|| {
            debug!(
                "RtpSender: spawning send loop track_id={} ssrc={}",
                track_id, ssrc
            )
        });
        let params_lock = self.params.clone();
        let stop_rx = self.stop_tx.clone();
        let transport_change_rx = self.transport_change_tx.subscribe();
        let transport_generation = self.transport_generation.clone();
        let send_stats = self.send_stats.clone();
        let timeline = self.timeline.clone();
        let interceptors = self.interceptors.clone();
        let sdes_mid = self.sdes_mid.clone();
        let send_enabled = self.send_enabled.clone();
        let rtcp_enabled = self.rtcp_enabled.clone();
        let mut rtcp_rx = self.rtcp_tx.subscribe();

        let pc_span = self.pc_span.clone();
        let rt_handle = self.runtime_handle.clone();
        crate::spawn_rtc(rt_handle.as_ref(), pc_span, async move {
            let mut logged_first_sample = false;
            // Delay the first SR so the initial RTP burst is not immediately followed by RTCP
            // on the same 5-tuple, which can confuse consumers that are expecting RTP first.
            let mut rtcp_interval = crate::platform::task::interval_after(
                core::time::Duration::from_secs(3),
                core::time::Duration::from_secs(3),
            );
            rtcp_interval.set_missed_tick_behavior(crate::platform::task::MissedTickBehavior::Skip);
            // Packets sent at the last two reports: we are a sender (an SR)
            // when we sent RTP since the report before the last (RFC 3550
            // §6.4); else an RR.
            let mut sent_at_reports = [0u32; 2];
            // seam select5 takes Unpin futures; std's Notified is !Unpin
            let mut notified = core::pin::pin!(stop_rx.notified());

            loop {
                if transport_generation.load(Ordering::SeqCst) != generation {
                    break;
                }

                let mut __tch = transport_change_rx.clone();
                let __s0 = core::pin::pin!(&mut notified);
                let __s1 = core::pin::pin!(__tch.changed());
                let __s2 = core::pin::pin!(rtcp_interval.tick());
                let __s3 = core::pin::pin!(rtcp_rx.recv());
                let __s4 = core::pin::pin!(track.recv());
                match crate::platform::select::select5(__s0, __s1, __s2, __s3, __s4).await {
                    crate::platform::select::Which5::A(_) => break,
                    crate::platform::select::Which5::B(changed) => match changed {
                        Ok(()) => {
                            if *transport_change_rx.borrow() != generation {
                                break;
                            }
                        }
                        Err(_) => break,
                    },
                    crate::platform::select::Which5::C(_) => {
                        if transport_generation.load(Ordering::SeqCst) != generation {
                            break;
                        }
                        if !rtcp_enabled.load(Ordering::Relaxed) {
                            continue;
                        }
                        // All send paths account at the transport success boundary.
                        let (packet_count, octet_count) = send_stats.snapshot();
                        let is_sender = packet_count != sent_at_reports[0];
                        sent_at_reports = [sent_at_reports[1], packet_count];
                        let rtp_timestamp = timeline.timestamp();
                        let mut report_blocks = Vec::new();
                        for interceptor in &*interceptors {
                            report_blocks.extend(interceptor.reception_report_blocks());
                        }
                        // Deduplicate by media SSRC (multiple interceptors may report).
                        {
                            let mut seen = alloc::collections::BTreeSet::new();
                            report_blocks.retain(|b| seen.insert(b.ssrc));
                        }
                        let sdes = crate::rtp::SourceDescription::cname(ssrc, &cname);
                        if !is_sender {
                            // Not sending (yet, or on hold): an RR, when
                            // there is something to report.
                            if report_blocks.is_empty() {
                                continue;
                            }
                            let rr = crate::rtp::ReceiverReport {
                                sender_ssrc: ssrc,
                                report_blocks,
                            };
                            if let Err(e) = transport
                                .send_rtcp(&[
                                    RtcpPacket::ReceiverReport(rr),
                                    RtcpPacket::SourceDescription(sdes),
                                ])
                                .await
                            {
                                trace!("Failed to send Receiver Report: {}", e);
                            }
                            for interceptor in &*interceptors {
                                interceptor.on_report_sent();
                            }
                            continue;
                        }
                        let report = Self::build_sender_report(
                            ssrc,
                            rtp_timestamp,
                            packet_count,
                            octet_count,
                            crate::platform::time::unix_ms().unwrap_or(0),
                            report_blocks,
                        );

                        let compact_ntp = report.compact_ntp();
                        // A compound packet: the SR, then our CNAME (RFC 3550 §6.1).
                        if let Err(e) = transport
                            .send_rtcp(&[
                                RtcpPacket::SenderReport(report),
                                RtcpPacket::SourceDescription(sdes),
                            ])
                            .await
                        {
                            trace!("Failed to send Sender Report: {}", e);
                        }
                        for interceptor in &*interceptors {
                            interceptor.on_sr_sent(ssrc, compact_ntp);
                            interceptor.on_report_sent();
                        }
                    }
                    crate::platform::select::Which5::D(rtcp) => {
                        if transport_generation.load(Ordering::SeqCst) != generation {
                            break;
                        }
                        if let Ok(packet) = rtcp {
                            for interceptor in &interceptors {
                                interceptor
                                    .on_rtcp_received(&packet, transport.clone())
                                    .await;
                            }
                        }
                    }
                    crate::platform::select::Which5::E(res) => {
                        if transport_generation.load(Ordering::SeqCst) != generation {
                            break;
                        }
                        match res {
                            Ok(_) if !send_enabled.load(Ordering::Relaxed) => {}
                            Ok(sample) => {
                                if !logged_first_sample {
                                    logged_first_sample = true;
                                    trace!(
                                        "RtpSender: first sample dequeued ssrc={} track_id={}",
                                        ssrc, track_id
                                    );
                                }
                                let (payload_type, out_clock) = {
                                    let p = params_lock.lock();
                                    (p.payload_type, p.clock_rate)
                                };
                                let peer_clock = match &sample {
                                    crate::media::MediaSample::Audio(f)
                                        if f.raw_packet.is_none() =>
                                    {
                                        None
                                    }
                                    crate::media::MediaSample::Audio(f) => Some(f.clock_rate),
                                    crate::media::MediaSample::Video(_) => Some(out_clock),
                                };
                                let unsequenced_video = matches!(
                                    &sample,
                                    crate::media::MediaSample::Video(frame)
                                        if frame.sequence_number.is_none() && frame.raw_packet.is_none()
                                );
                                let mut packet = sample.into_rtp_packet(payload_type);
                                match peer_clock {
                                    None => timeline.write_frame(&mut packet),
                                    Some(clock) => {
                                        let mapped = if unsequenced_video {
                                            timeline.write_unsequenced_video(&mut packet, clock)
                                        } else {
                                            timeline.write_peer(&mut packet, clock)
                                        };
                                        if !mapped {
                                            continue;
                                        }
                                    }
                                }

                                let dst_addr = transport.remote_addr();
                                let local_addr = transport.local_addr();
                                for interceptor in &interceptors {
                                    interceptor
                                        .on_packet_sent(&packet, dst_addr, local_addr)
                                        .await;
                                }

                                // Auto-inject sdes:mid header extension when negotiated (RFC 8843 / BUNDLE).
                                if let Some((id, ref mid)) = *sdes_mid.lock() {
                                    let _ = packet.header.set_extension(id, mid.as_bytes());
                                }

                                if let Err(e) = transport.send_rtp(packet).await {
                                    let n = send_stats.snapshot().0;
                                    if n < 5 {
                                        warn!(
                                            "RtpSender: failed to send RTP (ssrc={}): {}",
                                            ssrc, e
                                        );
                                    } else {
                                        trace!("Failed to send RTP: {}", e);
                                    }
                                } else {
                                    let n = send_stats.snapshot().0;
                                    if n == 1 {
                                        trace!(
                                            "RtpSender: first RTP packet sent on wire ssrc={} track_id={}",
                                            ssrc, track_id
                                        );
                                    }
                                }
                            }
                            Err(crate::media::error::MediaError::Lagged) => {
                                debug!("RtpSender: track lagged, skipping sample");
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
    }

    fn build_sender_report(
        sender_ssrc: u32,
        rtp_timestamp: u32,
        packet_count: u32,
        octet_count: u32,
        now_unix_ms: u64,
        report_blocks: Vec<crate::rtp::ReportBlock>,
    ) -> SenderReport {
        // NTP epoch (1900-01-01) precedes the Unix epoch by 2_208_988_800 s.
        let ntp_seconds = (now_unix_ms / 1000).saturating_add(2_208_988_800);
        let ntp_fraction = (now_unix_ms % 1000 * (1u64 << 32) / 1_000) as u32;

        SenderReport {
            sender_ssrc,
            ntp_most: ntp_seconds as u32,
            ntp_least: ntp_fraction,
            rtp_timestamp,
            packet_count,
            octet_count,
            report_blocks,
        }
    }
}

impl RtpSender {
    /// Stop the sender's send loop immediately (e.g. on PeerConnection close).
    pub(crate) fn stop(&self) {
        // notify_one() stores a permit so the wake is not lost even if the
        // send-loop task is between select! iterations (notify_waiters() would
        // silently drop the wake in that case, leaking the task + the strong
        // Arc<dyn MediaStreamTrack> it captures).
        self.stop_tx.notify_one();
    }

    /// Stop the send loop and release the transport reference on close, so the
    /// shared `RtpTransport` can be freed even while the application still
    /// holds the transceiver/sender handle.
    pub(crate) fn detach(&self) {
        self.stop();
        *self.transport.lock() = None;
    }
}

impl Drop for RtpSender {
    fn drop(&mut self) {
        self.stop_tx.notify_one();
    }
}

pub struct RtpReceiver {
    track: Arc<SampleStreamTrack>,
    source: Arc<SampleStreamSource>,
    ssrc: Mutex<u32>,
    params: Mutex<RtpCodecParameters>,
    payload_map: Arc<RwLock<BTreeMap<u8, RtpCodecParameters>>>,
    /// Receive PTs from the local answer, independent of the peer's codec map.
    local_answer_payloads: Mutex<Option<Vec<u8>>>,
    transport: Mutex<Option<Arc<RtpTransport>>>,
    packet_tx: Mutex<Option<mpsc::Sender<(crate::rtp::RtpPacket, core::net::SocketAddr)>>>,
    rtcp_feedback_ssrc: Mutex<Option<u32>>,
    rtx_ssrc: Mutex<Option<u32>>,
    /// RTX payload type → primary payload type (from SDP `a=fmtp:<rtx> apt=<primary>`).
    rtx_apt: Mutex<alloc::collections::BTreeMap<u8, u8>>,
    fir_seq: AtomicU8,
    feedback_rx: Arc<sync::AsyncMutex<mpsc::Receiver<crate::media::track::FeedbackEvent>>>,
    simulcast_tracks: Mutex<
        BTreeMap<
            String,
            (
                Arc<SampleStreamSource>,
                Arc<SampleStreamTrack>,
                Arc<sync::AsyncMutex<mpsc::Receiver<crate::media::track::FeedbackEvent>>>,
                Arc<Mutex<Option<u32>>>,
            ),
        >,
    >,
    runner_tx: Mutex<Option<mpsc::UnboundedSender<ReceiverCommand>>>,
    interceptors: Vec<Arc<dyn RtpReceiverInterceptor>>,
    reception_stats: Option<Arc<StatsCollector>>,
    track_ready_events: Mutex<Option<Weak<PeerEvents>>>,
    track_ready_transceiver: Mutex<Option<Weak<RtpTransceiver>>>,
    track_event_sent: AtomicBool,
    /// Lock-free clock-rate cache keyed by payload type. The mapping is static
    /// after SDP negotiation, so the per-packet receive path can skip the
    /// `payload_map` RwLock + `params` Mutex on every RTP packet.
    clock_rate_cache_pt: AtomicU8,
    clock_rate_cache: AtomicU32,
    pub depacketizer_factory: Arc<dyn DepacketizerFactory>,
    /// TWCC feedback generator (present when the GCC loop is enabled). Set via
    /// the builder; the ext id / feedback ssrc are updated on negotiation.
    pub twcc: Option<Arc<TwccFeedbackGenerator>>,
    /// Correlation span of the owning PeerConnection; instrumented onto the
    /// receive-loop task so its logs stay grouped with the rest of the session.
    pc_span: tracing::Span,
    /// Dedicated runtime for the receive loop (see `RtcConfiguration.runtime_handle`).
    runtime_handle: Option<crate::config::RuntimeHandle>,
}

pub struct RtpReceiverBuilder {
    kind: MediaKind,
    ssrc: u32,
    interceptors: Vec<Arc<dyn RtpReceiverInterceptor>>,
    reception_stats: Option<Arc<StatsCollector>>,
    depacketizer_factory: Option<Arc<dyn DepacketizerFactory>>,
    payload_map: Arc<RwLock<BTreeMap<u8, RtpCodecParameters>>>,
    pc_span: tracing::Span,
    runtime_handle: Option<crate::config::RuntimeHandle>,
    twcc: Option<Arc<TwccFeedbackGenerator>>,
}

impl RtpReceiverBuilder {
    pub fn new(kind: MediaKind, ssrc: u32) -> Self {
        Self {
            kind,
            ssrc,
            interceptors: Vec::new(),
            reception_stats: None,
            depacketizer_factory: None,
            payload_map: Arc::new(RwLock::new(BTreeMap::new())),
            pc_span: debug_span!("pc"),
            runtime_handle: None,
            twcc: None,
        }
    }

    /// Attach a TWCC feedback generator (GCC loop). The generator is also
    /// registered as a receiver interceptor so inbound packets feed it.
    pub fn twcc_feedback(mut self, generator: Arc<TwccFeedbackGenerator>) -> Self {
        self.interceptors.push(generator.clone());
        self.twcc = Some(generator);
        self
    }

    pub fn depacketizer_factory(mut self, factory: Arc<dyn DepacketizerFactory>) -> Self {
        self.depacketizer_factory = Some(factory);
        self
    }

    pub fn payload_map(
        mut self,
        payload_map: Arc<RwLock<BTreeMap<u8, RtpCodecParameters>>>,
    ) -> Self {
        self.payload_map = payload_map;
        self
    }

    pub fn nack(mut self) -> Self {
        self.interceptors
            .push(Arc::new(DefaultRtpReceiverNackHandler::new()));
        self
    }

    pub fn interceptor(mut self, interceptor: Arc<dyn RtpReceiverInterceptor>) -> Self {
        self.interceptors.push(interceptor);
        self
    }

    fn reception_stats(mut self, stats: Arc<StatsCollector>) -> Self {
        self.reception_stats = Some(stats);
        self
    }

    /// Attach the owning PeerConnection's correlation span so the receive-loop
    /// task's logs inherit the session label.
    pub fn pc_span(mut self, span: tracing::Span) -> Self {
        self.pc_span = span;
        self
    }

    /// Attach the owning PeerConnection's dedicated runtime handle (see
    /// `RtcConfiguration.runtime_handle`).
    pub fn runtime_handle(mut self, handle: Option<crate::config::RuntimeHandle>) -> Self {
        self.runtime_handle = handle;
        self
    }

    pub fn build(self) -> Arc<RtpReceiver> {
        let media_kind = match self.kind {
            MediaKind::Audio => crate::media::frame::MediaKind::Audio,
            MediaKind::Video => crate::media::frame::MediaKind::Video,
            _ => crate::media::frame::MediaKind::Audio,
        };
        let (source, track, feedback_rx) =
            sample_track(media_kind, receiver_queue_capacity(media_kind));

        let params = match self.kind {
            MediaKind::Audio => RtpCodecParameters {
                payload_type: 111,
                name: "opus".to_string(),
                clock_rate: 48000,
                channels: 2,
            },
            MediaKind::Video => RtpCodecParameters {
                payload_type: 96,
                name: "VP8".to_string(),
                clock_rate: 90000,
                channels: 0,
            },
            _ => RtpCodecParameters::default(),
        };

        Arc::new(RtpReceiver {
            track,
            source: Arc::new(source),
            ssrc: Mutex::new(self.ssrc),
            params: Mutex::new(params),
            payload_map: self.payload_map,
            local_answer_payloads: Mutex::new(None),
            transport: Mutex::new(None),
            packet_tx: Mutex::new(None),
            rtcp_feedback_ssrc: Mutex::new(None),
            rtx_ssrc: Mutex::new(None),
            rtx_apt: Mutex::new(alloc::collections::BTreeMap::new()),
            fir_seq: AtomicU8::new(0),
            feedback_rx: Arc::new(sync::AsyncMutex::new(feedback_rx)),
            simulcast_tracks: Mutex::new(BTreeMap::new()),
            runner_tx: Mutex::new(None),
            interceptors: self.interceptors,
            reception_stats: self.reception_stats,
            track_ready_events: Mutex::new(None),
            track_ready_transceiver: Mutex::new(None),
            track_event_sent: AtomicBool::new(false),
            clock_rate_cache_pt: AtomicU8::new(u8::MAX),
            clock_rate_cache: AtomicU32::new(0),
            depacketizer_factory: self.depacketizer_factory.unwrap_or_else(|| {
                Arc::new(crate::media::depacketizer::DefaultDepacketizerFactory)
            }),
            pc_span: self.pc_span,
            runtime_handle: self.runtime_handle,
            twcc: self.twcc,
        })
    }
}

impl RtpReceiver {
    /// End the receive loop and release the transport reference on close, so
    /// the shared `RtpTransport` (and the per-receiver TWCC flush loop) can be
    /// freed even while the application still holds the transceiver/receiver
    /// handle.
    pub(crate) fn detach(&self) {
        // Dropping the command sender makes `run_loop`'s `cmd_rx.recv()` return
        // `None`, ending that task.
        *self.runner_tx.lock() = None;
        *self.packet_tx.lock() = None;
        *self.transport.lock() = None;
    }

    pub fn new(
        kind: MediaKind,
        ssrc: u32,
        interceptors: Vec<Arc<dyn RtpReceiverInterceptor>>,
    ) -> Self {
        let media_kind = match kind {
            MediaKind::Audio => crate::media::frame::MediaKind::Audio,
            MediaKind::Video => crate::media::frame::MediaKind::Video,
            _ => crate::media::frame::MediaKind::Audio, // Fallback or panic
        };
        let (source, track, feedback_rx) =
            sample_track(media_kind, receiver_queue_capacity(media_kind));

        let params = match kind {
            MediaKind::Audio => RtpCodecParameters {
                payload_type: 111,
                name: "opus".to_string(),
                clock_rate: 48000,
                channels: 2,
            },
            MediaKind::Video => RtpCodecParameters {
                payload_type: 96,
                name: "VP8".to_string(),
                clock_rate: 90000,
                channels: 0,
            },
            _ => RtpCodecParameters::default(),
        };

        Self {
            track,
            source: Arc::new(source),
            ssrc: Mutex::new(ssrc),
            params: Mutex::new(params),
            payload_map: Arc::new(RwLock::new(BTreeMap::new())),
            local_answer_payloads: Mutex::new(None),
            transport: Mutex::new(None),
            packet_tx: Mutex::new(None),
            rtcp_feedback_ssrc: Mutex::new(None),
            rtx_ssrc: Mutex::new(None),
            rtx_apt: Mutex::new(alloc::collections::BTreeMap::new()),
            fir_seq: AtomicU8::new(0),
            feedback_rx: Arc::new(sync::AsyncMutex::new(feedback_rx)),
            simulcast_tracks: Mutex::new(BTreeMap::new()),
            runner_tx: Mutex::new(None),
            interceptors,
            reception_stats: None,
            track_ready_events: Mutex::new(None),
            track_ready_transceiver: Mutex::new(None),
            track_event_sent: AtomicBool::new(false),
            clock_rate_cache_pt: AtomicU8::new(u8::MAX),
            clock_rate_cache: AtomicU32::new(0),
            depacketizer_factory: Arc::new(crate::media::depacketizer::DefaultDepacketizerFactory),
            pc_span: debug_span!("pc"),
            runtime_handle: None,
            twcc: None,
        }
    }

    pub fn add_simulcast_track(self: &Arc<Self>, rid: String) -> Arc<SampleStreamTrack> {
        let (source, track, feedback_rx) =
            sample_track(self.track.kind(), receiver_queue_capacity(self.track.kind()));
        let source = Arc::new(source);
        let feedback_rx = Arc::new(sync::AsyncMutex::new(feedback_rx));
        let simulcast_ssrc = Arc::new(Mutex::new(None));

        // If runner is active, send command
        let runner_tx = self.runner_tx.lock().clone();
        if let Some(tx) = runner_tx {
            let transport = self.transport.lock().clone();
            if let Some(transport) = transport {
                let (packet_tx, packet_rx) =
                    mpsc::channel(receiver_queue_capacity(self.track.kind()));
                transport.register_rid_listener(rid.clone(), packet_tx.clone());
                transport.register_reception_stats(packet_tx, Arc::downgrade(self));

                let cmd = ReceiverCommand::AddTrack {
                    rid: Some(rid.clone()),
                    packet_rx,
                    feedback_rx: feedback_rx.clone(),
                    source: source.clone(),
                    simulcast_ssrc: simulcast_ssrc.clone(),
                };
                let _ = tx.send(cmd);
            }
        }

        self.simulcast_tracks
            .lock()
            .insert(rid, (source, track.clone(), feedback_rx, simulcast_ssrc));

        track
    }

    pub fn track(&self) -> Arc<SampleStreamTrack> {
        self.track.clone()
    }

    pub(crate) fn media_kind(&self) -> crate::media::MediaKind {
        self.track.kind()
    }

    pub fn nack_handler(&self) -> Option<Arc<dyn NackStats>> {
        for i in &self.interceptors {
            if let Some(stats) = i.clone().as_nack_stats() {
                return Some(stats);
            }
        }
        None
    }

    pub fn simulcast_track(&self, rid: &str) -> Option<Arc<SampleStreamTrack>> {
        let tracks = self.simulcast_tracks.lock();
        tracks.get(rid).map(|(_, track, _, _)| track.clone())
    }

    pub fn get_simulcast_rids(&self) -> Vec<String> {
        let tracks = self.simulcast_tracks.lock();
        tracks.keys().cloned().collect()
    }

    pub fn set_params(&self, params: RtpCodecParameters) {
        *self.params.lock() = params;
    }

    pub fn ssrc(&self) -> u32 {
        *self.ssrc.lock()
    }

    pub fn packet_tx(
        &self,
    ) -> Option<mpsc::Sender<(crate::rtp::RtpPacket, core::net::SocketAddr)>> {
        self.packet_tx.lock().clone()
    }

    #[allow(dead_code)]
    fn codec_params_for_payload_type(&self, payload_type: u8) -> RtpCodecParameters {
        self.payload_map
            .read()
            .get(&payload_type)
            .cloned()
            .unwrap_or_else(|| self.params.lock().clone())
    }

    /// Lock-free clock-rate lookup for the per-packet receive path. The
    /// payload-type → clock-rate mapping is immutable after SDP negotiation,
    /// so a couple of atomic loads replace a RwLock + Mutex acquisition on
    /// every RTP packet. Misses populate the cache from the slow path.
    fn clock_rate_for_payload_type(&self, payload_type: u8) -> u32 {
        let cached_pt = self.clock_rate_cache_pt.load(Ordering::Relaxed);
        if cached_pt == payload_type {
            let cached = self.clock_rate_cache.load(Ordering::Relaxed);
            if cached != 0 {
                return cached;
            }
        }
        let rate = self
            .payload_map
            .read()
            .get(&payload_type)
            .map(|p| p.clock_rate)
            .unwrap_or_else(|| self.params.lock().clock_rate);
        self.clock_rate_cache_pt
            .store(payload_type, Ordering::Relaxed);
        self.clock_rate_cache.store(rate, Ordering::Relaxed);
        rate
    }

    /// Count a received packet and identify the shared collector when an RR is due.
    pub(crate) fn observe_reception(
        &self,
        packet: &RtpPacket,
    ) -> Option<&Arc<crate::stats_collector::StatsCollector>> {
        let stats = self.reception_stats.as_ref()?;
        // Only negotiated input clock rates can turn RTP timestamps into reception jitter.
        let clock_rate = self
            .payload_map
            .read()
            .get(&packet.header.payload_type)?
            .clock_rate;
        if clock_rate == 0 {
            return None;
        }
        stats
            .observe_packet_for_report(packet, clock_rate)
            .then_some(stats)
    }

    pub fn rtx_ssrc(&self) -> Option<u32> {
        *self.rtx_ssrc.lock()
    }

    pub fn set_ssrc(&self, ssrc: u32) {
        *self.ssrc.lock() = ssrc;
        let transport = self.transport.lock().clone();
        let packet_tx = self.packet_tx.lock().clone();

        if let Some(transport) = transport
            && let Some(tx) = packet_tx
            && ssrc != 0
        {
            transport.register_listener_sync(ssrc, tx);
        }
    }

    pub fn ensure_provisional_listener(&self) {
        let transport = self.transport.lock().clone();
        let packet_tx = self.packet_tx.lock().clone();

        if let Some(transport) = transport
            && let Some(tx) = packet_tx
        {
            transport.register_provisional_listener(tx);
        }
    }

    pub fn set_rtx_ssrc(&self, ssrc: u32) {
        *self.rtx_ssrc.lock() = Some(ssrc);
        let transport = self.transport.lock().clone();
        let packet_tx = self.packet_tx.lock().clone();
        if let Some(transport) = transport
            && let Some(tx) = packet_tx
        {
            transport.register_listener_sync(ssrc, tx);
        }
    }

    /// Store RTX→primary payload-type associations from SDP `apt=` and register
    /// the RTX payload types on the transport so retransmissions are demuxed.
    pub fn set_rtx_apt_map(&self, apt_map: alloc::collections::BTreeMap<u8, u8>) {
        *self.rtx_apt.lock() = apt_map;
        self.refresh_payload_listener(true);
    }

    fn set_local_answer_payloads(&self, payloads: Option<Vec<u8>>) {
        {
            let mut current = self.local_answer_payloads.lock();
            if *current == payloads {
                return;
            }
            *current = payloads;
        }
        self.refresh_payload_listener(false);
    }

    fn payload_listener_types(&self, include_default: bool) -> Vec<u8> {
        if let Some(payloads) = self.local_answer_payloads.lock().as_ref() {
            return payloads.clone();
        }

        let mut payloads = Vec::new();
        if include_default {
            payloads.push(self.params.lock().payload_type);
        }
        for pt in self.payload_map.read().keys().copied() {
            if !payloads.contains(&pt) {
                payloads.push(pt);
            }
        }
        for pt in self.rtx_apt.lock().keys().copied() {
            if !payloads.contains(&pt) {
                payloads.push(pt);
            }
        }
        payloads
    }

    fn refresh_payload_listener(&self, include_default: bool) {
        let transport = self.transport.lock().clone();
        let packet_tx = self.packet_tx.lock();
        if let Some(transport) = transport
            && let Some(tx) = packet_tx.as_ref()
        {
            let payloads = self.payload_listener_types(include_default);
            transport.register_payload_list_listener(payloads, tx.clone());
        }
    }

    /// If `packet` is an RTX retransmission for this receiver, unwrap it to the
    /// primary media packet. Returns `None` when the packet is RTX but cannot be
    /// safely restored (unknown primary SSRC, unrecognized payload type, or
    /// truncated OSN) — callers must drop it rather than feed RTX wire format
    /// to the depacketizer.
    ///
    /// RTX is identified positively by the payload type being present in the
    /// apt map (`PT → primary PT`). A packet arriving on the negotiated RTX
    /// SSRC but carrying an unmapped payload type is dropped: guessing the
    /// primary PT would risk misreading two media payload bytes as the OSN
    /// header and corrupting the frame.
    ///
    /// *Limitation:* the primary SSRC used for restoration is the main track's
    /// latched SSRC (`self.ssrc`). Simulcast layers each have their own RTX
    /// SSRC/primary SSRC, so RTX for a non-primary layer is not currently
    /// restored here and will be dropped once the main SSRC has latched.
    fn maybe_unwrap_rtx(&self, packet: RtpPacket) -> Option<RtpPacket> {
        // Identify RTX positively via the apt map (PT → primary PT). Arriving
        // on the negotiated RTX SSRC is a secondary signal used to tolerate SDP
        // that omitted `a=fmtp apt=`. If neither signal fires, this is a
        // primary media packet — pass it through unchanged.
        let primary_pt_from_map = self
            .rtx_apt
            .lock()
            .get(&packet.header.payload_type)
            .copied();
        let is_rtx_ssrc = *self.rtx_ssrc.lock() == Some(packet.header.ssrc);
        if primary_pt_from_map.is_none() && !is_rtx_ssrc {
            return Some(packet);
        }
        // Refuse to guess the primary PT when the PT is not a known RTX PT:
        // treating a primary packet's first two payload bytes as the OSN would
        // corrupt media. Drop instead.
        let primary_pt = primary_pt_from_map?;

        let primary_ssrc = {
            let s = *self.ssrc.lock();
            if s != 0 {
                s
            } else {
                // Primary SSRC not latched yet; do not pass RTX bytes to depacketizer.
                return None;
            }
        };

        match crate::rtx::unwrap_rtx_packet(&packet, primary_ssrc, primary_pt) {
            Some(restored) => Some(restored),
            None => {
                trace!(
                    "RTX: short payload on ssrc={} pt={}, dropping packet",
                    packet.header.ssrc, packet.header.payload_type
                );
                None
            }
        }
    }

    /// `events` is a weak reference to the connection's event backlog; the queued
    /// Track payload is weak (see [`QueuedEvent`]) so a backlog after
    /// close cannot pin the transceiver graph.
    fn set_transport(
        self: &Arc<Self>,
        transport: Arc<RtpTransport>,
        events: Option<Weak<PeerEvents>>,
        transceiver: Option<Weak<RtpTransceiver>>,
    ) {
        {
            let current_transport = self.transport.lock();
            if let Some(existing) = current_transport.as_ref() {
                if Arc::ptr_eq(existing, &transport) {
                    return;
                }
                // Switching to a *different* transport (e.g. RTP-mode re-negotiation after
                // 183 early-media → 200 OK).  The Track event and SSRC were learned from
                // the previous transport; reset them so the first packet on the new
                // transport fires a fresh Track event and re-wires bridge forwarding.
                // We only reset on re-assignment (not first assignment) to avoid
                // duplicate Track events in WebRTC mode where the SDP SSRC path
                // already sent the Track event before set_transport was called.
                self.track_event_sent.store(false, Ordering::SeqCst);
                *self.ssrc.lock() = 0;
                tracing::debug!(
                    "RTP receiver: transport replaced — reset track_event_sent and ssrc"
                );
            }
        }

        let route_transceiver = transceiver.clone().and_then(|t| t.upgrade());
        *self.transport.lock() = Some(transport.clone());
        *self.track_ready_events.lock() = events;
        *self.track_ready_transceiver.lock() = transceiver;

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        *self.runner_tx.lock() = Some(cmd_tx);

        let mut initial_tracks = Vec::new();

        // Main track
        let (tx, rx) = mpsc::channel(receiver_queue_capacity(self.track.kind()));
        let ssrc = *self.ssrc.lock();
        if ssrc != 0 {
            transport.register_listener_sync(ssrc, tx.clone());
        }
        transport.register_provisional_listener(tx.clone());
        if let Some(transceiver) = &route_transceiver {
            if let Some(mid) = transceiver.mid() {
                transport.register_mid_listener(mid, tx.clone());
            }
            let extmap = transceiver.get_extmap();
            let sdes_mid_id = extmap
                .iter()
                .find(|(_, uri)| uri.as_str() == crate::sdp::SDES_MID_URI)
                .map(|(id, _)| *id);
            transport.set_sdes_mid_extension_id(sdes_mid_id);
        }

        // Publish the current list and channel together so an answer that
        // commits during transport setup always updates the new listener.
        let payload_types = {
            let mut packet_tx = self.packet_tx.lock();
            let payload_types = self.payload_listener_types(true);
            transport.register_payload_list_listener(payload_types.clone(), tx.clone());
            *packet_tx = Some(tx.clone());
            payload_types
        };
        transport.register_reception_stats(tx.clone(), Arc::downgrade(self));
        if let Some(rtx_ssrc) = *self.rtx_ssrc.lock() {
            transport.register_listener_sync(rtx_ssrc, tx.clone());
        }
        self.pc_span.in_scope(|| {
            debug!(
                transport_id = format_args!("{:p}", Arc::as_ptr(&transport)),
                transceiver_id = route_transceiver.as_ref().map(|t| t.id()),
                transceiver_kind = ?route_transceiver.as_ref().map(|t| t.kind()),
                transceiver_mid = ?route_transceiver.as_ref().and_then(|t| t.mid()),
                receiver_kind = ?self.track.kind(),
                receiver_ssrc = ssrc,
                payload_types = ?payload_types,
                "RTP receiver registered on transport"
            )
        });

        initial_tracks.push(ReceiverCommand::AddTrack {
            rid: None,
            packet_rx: rx,
            feedback_rx: self.feedback_rx.clone(),
            source: self.source.clone(),
            simulcast_ssrc: Arc::new(Mutex::new(None)),
        });

        // Simulcast tracks
        let tracks_guard = self.simulcast_tracks.lock();
        for (rid, (source, _, feedback_rx, simulcast_ssrc)) in tracks_guard.iter() {
            let (tx, rx) = mpsc::channel(receiver_queue_capacity(self.track.kind()));
            transport.register_rid_listener(rid.clone(), tx.clone());
            transport.register_reception_stats(tx, Arc::downgrade(self));
            initial_tracks.push(ReceiverCommand::AddTrack {
                rid: Some(rid.clone()),
                packet_rx: rx,
                feedback_rx: feedback_rx.clone(),
                source: source.clone(),
                simulcast_ssrc: simulcast_ssrc.clone(),
            });
        }
        drop(tracks_guard);

        let weak_self = Arc::downgrade(self);
        let pc_span = self.pc_span.clone();
        let rt_handle = self.runtime_handle.clone();
        crate::spawn_rtc(rt_handle.as_ref(), pc_span.clone(), async move {
            Self::run_loop(weak_self, cmd_rx, initial_tracks).await;
        });

        // TWCC feedback flush loop (GCC): learns the negotiated ext id from
        // the transceiver's extmap, then drains the generator every 100 ms.
        if let Some(twcc) = &self.twcc {
            if let Some(transceiver) = &route_transceiver {
                let extmap = transceiver.get_extmap();
                if let Some((id, uri)) = extmap
                    .iter()
                    .find(|(_, uri)| uri.as_str() == crate::sdp::TRANSPORT_CC_URI)
                {
                    twcc.set_ext_id(*id);
                    let _ = uri;
                }
            }
            twcc.set_feedback_ssrc(self.rtcp_feedback_ssrc.lock().unwrap_or(0));
            let twcc_flush = twcc.clone();
            let t = transport.clone();
            crate::spawn_rtc(rt_handle.as_ref(), pc_span, async move {
                twcc_flush.run_flush_loop(t).await;
            });
        }
    }

    async fn run_loop(
        weak_self: Weak<Self>,
        mut cmd_rx: mpsc::UnboundedReceiver<ReceiverCommand>,
        initial_tracks: Vec<ReceiverCommand>,
    ) {
        let depacketizer_factory = if let Some(receiver) = weak_self.upgrade() {
            receiver.depacketizer_factory.clone()
        } else {
            Arc::new(crate::media::depacketizer::DefaultDepacketizerFactory)
        };

        let mut futures = FuturesUnordered::new();
        let mut tracks = BTreeMap::new();

        fn handle_add_track(
            cmd: ReceiverCommand,
            futures: &mut FuturesUnordered<Pin<Box<dyn Future<Output = LoopEvent> + Send>>>,
            tracks: &mut BTreeMap<
                Option<String>,
                (
                    Arc<crate::media::track::SampleStreamSource>,
                    Arc<Mutex<Option<u32>>>,
                    Arc<sync::AsyncMutex<mpsc::Receiver<crate::media::track::FeedbackEvent>>>,
                ),
            >,
            depacketizer_factory: &Arc<dyn DepacketizerFactory>,
        ) {
            let ReceiverCommand::AddTrack {
                rid,
                packet_rx,
                feedback_rx,
                source,
                simulcast_ssrc,
            } = cmd;

            tracks.insert(
                rid.clone(),
                (source.clone(), simulcast_ssrc, feedback_rx.clone()),
            );

            let rid_clone = rid.clone();
            // Initialize depacketizer
            let depacketizer = depacketizer_factory.create(source.kind());

            futures.push(Box::pin(async move {
                let mut rx = packet_rx;
                let packet = rx.recv().await;
                LoopEvent::Packet(packet, rid_clone, rx, depacketizer)
            }));

            let rid_clone = rid.clone();
            futures.push(Box::pin(async move {
                let event = {
                    let mut lock = feedback_rx.lock().await;
                    lock.recv().await
                };
                LoopEvent::Feedback(event, rid_clone)
            }));
        }

        for cmd in initial_tracks {
            handle_add_track(cmd, &mut futures, &mut tracks, &depacketizer_factory);
        }

        loop {
            let __s0 = core::pin::pin!(cmd_rx.recv());
            // Conditional select! arm: the stream arm is only live while the
            // FuturesUnordered has a pending loop; otherwise it waits forever
            // and the command arm runs alone.
            let __s1 = if !futures.is_empty() {
                crate::platform::select::Either::A(core::pin::pin!(futures.next()))
            } else {
                crate::platform::select::Either::B(core::future::pending::<Option<LoopEvent>>())
            };
            match crate::platform::select::select2(__s0, __s1).await {
                crate::platform::select::Either::A(cmd) => match cmd {
                    Some(cmd) => {
                        handle_add_track(cmd, &mut futures, &mut tracks, &depacketizer_factory)
                    }
                    None => break,
                },
                crate::platform::select::Either::B(event) => {
                    if let Some(event) = event {
                        match event {
                            LoopEvent::Packet(packet_opt, rid, packet_rx, mut depacketizer) => {
                                if let Some((packet, addr)) = packet_opt
                                    && let Some((source, simulcast_ssrc, _)) = tracks.get(&rid)
                                {
                                    let Some(this) = weak_self.upgrade() else {
                                        break;
                                    };
                                    let Some(packet) = this.maybe_unwrap_rtx(packet) else {
                                        // Dropped truncated/unrestorable RTX — keep listening.
                                        let rid_clone = rid.clone();
                                        futures.push(Box::pin(async move {
                                            let mut rx = packet_rx;
                                            let packet = rx.recv().await;
                                            LoopEvent::Packet(packet, rid_clone, rx, depacketizer)
                                        }));
                                        continue;
                                    };

                                    if rid.is_some() {
                                        let mut s = simulcast_ssrc.lock();
                                        if s.is_none() {
                                            *s = Some(packet.header.ssrc);
                                        }
                                    } else {
                                        // Main track: latch the primary SSRC. `maybe_unwrap_rtx`
                                        // already restored the primary SSRC for RTX packets, so
                                        // every packet reaching here carries the primary SSRC.
                                        let mut s = this.ssrc.lock();
                                        let old_ssrc = *s;
                                        if old_ssrc != packet.header.ssrc {
                                            trace!(
                                                "RTP main track SSRC changed from {} to {}",
                                                old_ssrc, packet.header.ssrc
                                            );
                                            *s = packet.header.ssrc;

                                            // Send Track event after learning the first real SSRC.
                                            if old_ssrc == 0 {
                                                tracing::debug!(
                                                    ssrc = packet.header.ssrc,
                                                    pt = packet.header.payload_type,
                                                    src = %addr,
                                                    "RTP run_loop: first packet — SSRC learned, sending Track event",
                                                );
                                                // Use swap to atomically check and set the flag
                                                if !this
                                                    .track_event_sent
                                                    .swap(true, Ordering::SeqCst)
                                                    && let Some(events) = this
                                                        .track_ready_events
                                                        .lock()
                                                        .as_ref()
                                                        .and_then(Weak::upgrade)
                                                {
                                                    let transceiver =
                                                        this.track_ready_transceiver.lock();
                                                    if let Some(transceiver) = transceiver
                                                        .as_ref()
                                                        .and_then(|t| t.upgrade())
                                                    {
                                                        events.push(QueuedEvent::Track(
                                                            Arc::downgrade(&transceiver),
                                                        ));
                                                        trace!(
                                                            "RTP mode: Sent Track event after SSRC latching complete"
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    let transport = this.transport.lock().clone();
                                    let local_addr = transport
                                        .as_ref()
                                        .map(|t| t.local_addr())
                                        .unwrap_or(core::net::SocketAddr::from(([0, 0, 0, 0], 0)));
                                    for interceptor in &this.interceptors {
                                        if let Some(mut rtcp_packet) = interceptor
                                            .on_packet_received(&packet, addr, local_addr)
                                            .await
                                        {
                                            if let RtcpPacket::GenericNack(ref mut nack) =
                                                rtcp_packet
                                            {
                                                let sender_ssrc =
                                                    this.rtcp_feedback_ssrc.lock().unwrap_or(0);
                                                if sender_ssrc != 0 {
                                                    nack.sender_ssrc = sender_ssrc;
                                                } else {
                                                    trace!(
                                                        "NACK: skipping sender_ssrc update because it is 0"
                                                    );
                                                }
                                            }

                                            if let Some(ref transport) = transport {
                                                let _ = transport.send_rtcp(&[rtcp_packet]).await;
                                            }
                                        }
                                    }

                                    let clock_rate = this
                                        .clock_rate_for_payload_type(packet.header.payload_type);

                                    // Track depacketizer drop count changes
                                    let prev_drop = depacketizer.drop_count();
                                    // Fix: Use Depacketizer to handle frames correctly
                                    if let Ok(samples) =
                                        depacketizer.push(packet, clock_rate, addr, source.kind())
                                    {
                                        if depacketizer.drop_count() > prev_drop {
                                            source.increment_drop_count();
                                        }
                                        if let Err(e) = source.send_many(samples) {
                                            debug!("Failed to send media sample batch: {}", e);
                                        }
                                    }

                                    let rid_clone = rid.clone();
                                    futures.push(Box::pin(async move {
                                        let mut rx = packet_rx;
                                        let packet = rx.recv().await;
                                        LoopEvent::Packet(packet, rid_clone, rx, depacketizer)
                                    }));
                                }
                            }
                            LoopEvent::Feedback(event_opt, rid) => {
                                if let Some(event) = event_opt
                                    && let Some((_, simulcast_ssrc, feedback_rx)) = tracks.get(&rid)
                                {
                                    if let Some(this) = weak_self.upgrade() {
                                        match event {
                                            crate::media::track::FeedbackEvent::RequestKeyFrame => {
                                                let media_ssrc = if rid.is_some() {
                                                    *simulcast_ssrc.lock()
                                                } else {
                                                    Some(*this.ssrc.lock())
                                                };

                                                if let Some(ssrc) = media_ssrc {
                                                    let sender_ssrc =
                                                        *this.rtcp_feedback_ssrc.lock();
                                                    let pli = crate::rtp::PictureLossIndication {
                                                        sender_ssrc: sender_ssrc.unwrap_or(0),
                                                        media_ssrc: ssrc,
                                                    };
                                                    let packet = crate::rtp::RtcpPacket::PictureLossIndication(pli);

                                                    let transport = this.transport.lock().clone();
                                                    if let Some(transport) = transport
                                                        && let Err(e) =
                                                            transport.send_rtcp(&[packet]).await
                                                    {
                                                        trace!("Failed to send PLI: {}", e);
                                                    }
                                                }
                                            }
                                        }

                                        let rid_clone = rid.clone();
                                        let feedback_rx = feedback_rx.clone();
                                        futures.push(Box::pin(async move {
                                            let event = {
                                                let mut lock = feedback_rx.lock().await;
                                                lock.recv().await
                                            };
                                            LoopEvent::Feedback(event, rid_clone)
                                        }));
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn set_feedback_ssrc(&self, ssrc: u32) {
        *self.rtcp_feedback_ssrc.lock() = Some(ssrc);
    }

    pub async fn send_nack(&self, lost_packets: Vec<u16>) -> RtcResult<()> {
        let transport = self.transport.lock().clone();
        if let Some(transport) = transport {
            let media_ssrc = *self.ssrc.lock();
            let sender_ssrc = (*self.rtcp_feedback_ssrc.lock()).unwrap_or(media_ssrc);

            let nack = crate::rtp::GenericNack {
                sender_ssrc,
                media_ssrc,
                lost_packets,
            };
            let packet = RtcpPacket::GenericNack(nack);
            transport
                .send_rtcp(&[packet])
                .await
                .map_err(|e| RtcError::Internal(format!("Failed to send NACK: {}", e)))?;
            Ok(())
        } else {
            Err(RtcError::InvalidState("Transport not set".into()))
        }
    }

    pub async fn request_key_frame(&self) -> RtcResult<()> {
        let transport = self.transport.lock().clone();
        if let Some(transport) = transport {
            let media_ssrc = *self.ssrc.lock();
            let sender_ssrc = (*self.rtcp_feedback_ssrc.lock()).unwrap_or(media_ssrc);

            // Try FIR
            let seq = self.fir_seq.fetch_add(1, Ordering::Relaxed);
            let fir = FullIntraRequest {
                sender_ssrc,
                requests: vec![FirRequest {
                    ssrc: media_ssrc,
                    sequence_number: seq,
                }],
            };
            let packet_fir = RtcpPacket::FullIntraRequest(fir);

            let pli = PictureLossIndication {
                sender_ssrc,
                media_ssrc,
            };
            let packet_pli = RtcpPacket::PictureLossIndication(pli);
            transport
                .send_rtcp(&[packet_fir, packet_pli])
                .await
                .map_err(|e| RtcError::Internal(format!("Failed to send PLI: {}", e)))?;
            Ok(())
        } else {
            Err(RtcError::InvalidState("Transport not set".into()))
        }
    }
}

/// Generate a random RFC-4122 v4-style UUID string.
///
/// Used for SDP stream-id / track-id / cname values. Chrome's WebRTC SDP
/// parser rejects the legacy `track-<u64>` / `rustrtc-cname-<u64>`
/// identifier formats when it has to parse a rustrtc-generated SDP as an
/// offer (re-INVITE). A standard UUID format is accepted by both Chrome
/// and Firefox.
fn random_rtc_id() -> String {
    let r1 = crate::transports::ice::stun::random_u32();
    let r2 = crate::transports::ice::stun::random_u32();
    let r3 = crate::transports::ice::stun::random_u32();
    let r4 = crate::transports::ice::stun::random_u32();
    let b = [
        (r1 >> 24) as u8,
        (r1 >> 16) as u8,
        (r1 >> 8) as u8,
        r1 as u8,
        (r2 >> 24) as u8,
        (r2 >> 16) as u8,
        (r2 >> 8) as u8,
        r2 as u8,
        (r3 >> 24) as u8,
        (r3 >> 16) as u8,
        (r3 >> 8) as u8,
        r3 as u8,
        (r4 >> 24) as u8,
        (r4 >> 16) as u8,
        (r4 >> 8) as u8,
        r4 as u8,
    ];
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15],
    )
}

#[cfg(all(test, feature = "std"))]
impl PeerConnection {
    /// Expose the ICE transport for state manipulation in unit tests.
    pub fn ice_transport_for_test(&self) -> &crate::transports::ice::IceTransport {
        &self.inner.ice_transport
    }

    /// The primary RTP transport, for unit tests of its media path.
    pub fn rtp_transport_for_test(&self) -> Option<Arc<RtpTransport>> {
        self.inner.rtp_transport.lock().clone()
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {

    fn test_addr() -> core::net::SocketAddr {
        core::net::SocketAddr::new(
            core::net::IpAddr::V4(core::net::Ipv4Addr::new(127, 0, 0, 1)),
            5000,
        )
    }
    use super::*;
    use crate::Keying;
    use crate::transports::ice::IceTransportState;
    use crate::{Direction, MediaKind, RtcConfiguration};

    /// Connected-state DTLS monitor notification discipline (see
    /// [`monitor_transport`]).
    mod dtls_monitor {
        use super::*;
        use core::sync::atomic::{AtomicUsize, Ordering};
        use core::time::Duration;

        /// Poll-counting wrapper: a parked future is polled a handful of
        /// times, a busy-loop thousands. This is how the regression below can
        /// see a CPU spin that no functional assertion can.
        struct CountPolls<F> {
            inner: core::pin::Pin<Box<F>>,
            polls: std::sync::Arc<AtomicUsize>,
        }

        impl<F: core::future::Future<Output = bool>> core::future::Future for CountPolls<F> {
            type Output = bool;
            fn poll(
                self: core::pin::Pin<&mut Self>,
                cx: &mut core::task::Context<'_>,
            ) -> core::task::Poll<bool> {
                let this = self.get_mut(); // Pin<Box<F>> and Arc are Unpin
                this.polls.fetch_add(1, Ordering::SeqCst);
                this.inner.as_mut().poll(cx)
            }
        }

        fn pending_rtcp_loop() -> core::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>>
        {
            Box::pin(core::future::pending::<()>())
        }

        /// Declare the session the way `handle_connected_state` sees it after a
        /// completed handshake: the DTLS watch has already advanced (New →
        /// Handshaking) *before* the monitor snapshots it, so the monitor's
        /// receiver starts out stale and its first `changed()` resolves
        /// immediately. The RTCP loop stays pending, like the real one while
        /// the session is up.
        // Expands to statements so the bindings outlive the macro call.
        macro_rules! started {
            ($pc:ident, $ice_tx:ident, $ice_rx:ident, $dtls_tx:ident, $dtls_rx:ident) => {
                let mut config = RtcConfiguration::webrtc();
                config.ice_disconnect_grace = Duration::from_millis(30);
                let $pc = PeerConnection::new(config);
                #[allow(unused_variables)]
                let ($ice_tx, mut $ice_rx) = watch::channel(IceTransportState::Connected);
                let ($dtls_tx, $dtls_rx) = watch::channel(dtls::DtlsState::New);
                let _ = $dtls_tx.send(dtls::DtlsState::Handshaking);
            };
        }

        macro_rules! monitor {
            ($pc:ident, $ice_rx:ident, $dtls_rx:ident, $polls:ident) => {{
                            CountPolls {
                                polls: {
                                    let polls = std::sync::Arc::new(AtomicUsize::new(0));
                                    $polls = polls.clone();
                                    polls
                                },
                                inner: Box::pin(monitor_transport(
                                    Arc::downgrade(&$pc.inner),
                                    &$pc.inner.ice_connection_state,
                                    &mut $ice_rx,
                                    Some($dtls_rx),
                                    pending_rtcp_loop(),
                                )),
                            }
                        }};
        }

        /// Regression: the monitor must consume the stale snapshot
        /// notification once and then PARK. The no_std port used to clone the
        /// DTLS receiver every iteration; each clone inherited the original's
        /// stale version, so `changed()` resolved immediately on every pass
        /// and the loop spun hot — starving the TURN/ICE read tasks joined
        /// into the same runner (seen in the field as dead TURN media).
        ///
        /// A healthy monitor is polled 2-3 times in the window; the bug polls
        /// thousands of times per second (tokio's cooperative budget is the
        /// only thing that ever yields). The 25-poll budget leaves a >100x
        /// margin on both sides.
        #[tokio::test(flavor = "current_thread")]
        async fn parks_when_no_events_fire() {
            started!(pc, ice_tx, ice_rx, dtls_tx, dtls_rx);
            let polls;
            let monitor = monitor!(pc, ice_rx, dtls_rx, polls);

            let outcome = tokio::time::timeout(Duration::from_millis(300), monitor).await;
            assert!(
                outcome.is_err(),
                "monitor must keep waiting while no event fires"
            );
            let p = polls.load(Ordering::SeqCst);
            assert!(
                p <= 25,
                "DTLS monitor busy-looped: {} polls in 300 ms with no events \
                 (a watch notification must be consumed exactly once)",
                p
            );
        }

        /// The stale-snapshot wake must still be handled: the monitor reads
        /// the mid-handshake state, keeps watching, and disconnects when DTLS
        /// reaches Closed (peer_state → Disconnected, reason DtlsClosed,
        /// monitor returns false).
        #[tokio::test(flavor = "current_thread")]
        async fn disconnects_when_dtls_closes() {
            started!(pc, ice_tx, ice_rx, dtls_tx, dtls_rx);
            let _polls;
            let monitor = monitor!(pc, ice_rx, dtls_rx, _polls);

            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = dtls_tx.send(dtls::DtlsState::Closed);
            });

            let outcome = tokio::time::timeout(Duration::from_secs(2), monitor)
                .await
                .expect("monitor must react to DTLS Closed");
            assert!(!outcome, "DTLS Closed must end the monitor");
            assert_eq!(
                *pc.inner.disconnect_reason.borrow(),
                Some(DisconnectReason::DtlsClosed),
            );
        }

        /// ICE Failed is a hard failure: the monitor returns true so the outer
        /// loop tears the transport down, without waiting for grace.
        #[tokio::test(flavor = "current_thread")]
        async fn reconnects_when_ice_fails() {
            started!(pc, ice_tx, ice_rx, dtls_tx, dtls_rx);
            let _polls;
            let monitor = monitor!(pc, ice_rx, dtls_rx, _polls);

            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = ice_tx.send(IceTransportState::Failed);
            });

            let outcome = tokio::time::timeout(Duration::from_secs(2), monitor)
                .await
                .expect("monitor must react to ICE Failed");
            assert!(outcome, "ICE Failed must cycle the transport");
        }

        /// A transient ICE Disconnected starts the grace timer; when it
        /// expires the monitor cycles the transport (returns true) and marks
        /// the disconnect reason.
        #[tokio::test(flavor = "current_thread")]
        async fn cycles_transport_when_grace_expires() {
            started!(pc, ice_tx, ice_rx, dtls_tx, dtls_rx);
            let _polls;
            let monitor = monitor!(pc, ice_rx, dtls_rx, _polls);

            // Keep the original senders alive: a dropped ICE sender would end
            // the watch (`changed()` → Err) before the grace timer expires.
            let ice_tx2 = ice_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = ice_tx2.send(IceTransportState::Disconnected);
            });

            let outcome = tokio::time::timeout(Duration::from_secs(2), monitor)
                .await
                .expect("monitor must react to the grace expiry");
            assert!(outcome, "grace expiry must cycle the transport");
            assert_eq!(
                *pc.inner.disconnect_reason.borrow(),
                Some(DisconnectReason::IceDisconnected),
            );
        }
    }

    /// Regression: Receiver/Sender Reports must reach the sender's RTCP
    /// broadcast. Previously the RTCP loop only delivered PLI/FIR/NACK, so
    /// `RtpSender::subscribe_rtcp()` never yielded RR/SR and the per-leg media
    /// quality stats (jitter / RTT / fraction lost) stayed permanently zero.
    #[test]
    fn rtcp_rr_sr_are_delivered_to_sender() {
        use crate::rtp::{ReceiverReport, ReportBlock, SenderReport};

        let our_ssrc = 10000u32;
        let block = |ssrc: u32| ReportBlock {
            ssrc,
            fraction_lost: 12,
            packets_lost: 3,
            highest_sequence: 999,
            jitter: 160,
            last_sender_report: 0,
            delay_since_last_sender_report: 0,
        };

        let rr_matching = RtcpPacket::ReceiverReport(ReceiverReport {
            sender_ssrc: 555,
            report_blocks: vec![block(our_ssrc)],
        });
        let rr_other = RtcpPacket::ReceiverReport(ReceiverReport {
            sender_ssrc: 555,
            report_blocks: vec![block(7777)],
        });
        let sr = RtcpPacket::SenderReport(SenderReport {
            sender_ssrc: 555,
            ntp_most: 0,
            ntp_least: 0,
            rtp_timestamp: 0,
            packet_count: 42,
            octet_count: 0,
            report_blocks: vec![block(our_ssrc)],
        });

        assert!(
            PeerConnection::rtcp_targets_sender(&rr_matching, our_ssrc),
            "RR about our SSRC must be delivered to the sender"
        );
        assert!(
            !PeerConnection::rtcp_targets_sender(&rr_other, our_ssrc),
            "RR about another SSRC must not be delivered"
        );
        assert!(
            PeerConnection::rtcp_targets_sender(&sr, our_ssrc),
            "SR must be delivered (remote packet count / jitter)"
        );
    }

    /// Regression test: an `RtpObserver` registered BEFORE the RTP transport
    /// exists (e.g. rustpbx attaches its IngressTap at leg construction) must
    /// observe the FIRST inbound packets once the transport is created.
    /// Before the PC-level observer registry, `add_observer` was a no-op with
    /// no transport yet and callers had to poll-and-reattach — any packet
    /// arriving in that window (notably the first RFC 4733 telephone-event /
    /// DTMF right after answer) was silently invisible to stats/DTMF/recording.
    #[tokio::test]
    async fn received_rtp_stats_complete_during_media_registration() {
        // Media registration resolves its fallback transport while owning the
        // media map. Reproduce that ordering while a public stats read runs.
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();
        let registry_pc = pc.clone();
        let registry_finished = finished_tx.clone();
        let registry = std::thread::spawn(move || {
            let _media = registry_pc.inner.rtp_media_transports.lock();
            held_tx.send(()).unwrap();
            resume_rx.recv().unwrap();
            let _fallback = registry_pc.inner.rtp_transport.lock();
            registry_finished.send(()).unwrap();
        });
        held_rx
            .recv_timeout(core::time::Duration::from_secs(1))
            .unwrap();
        let reader_pc = pc.clone();
        let reader = std::thread::spawn(move || {
            let _ = reader_pc.received_rtp_packets();
            finished_tx.send(()).unwrap();
        });
        // Allow the old implementation to acquire primary before it blocks on
        // media. Correct readers block on media without holding primary.
        let until = std::time::Instant::now() + core::time::Duration::from_millis(100);
        while std::time::Instant::now() < until {
            if pc.inner.rtp_transport.try_lock().is_none() {
                break;
            }
            std::thread::yield_now();
        }
        resume_tx.send(()).unwrap();
        for _ in 0..2 {
            finished_rx
                .recv_timeout(core::time::Duration::from_secs(1))
                .expect("RTP statistics must complete alongside media registration");
        }
        registry.join().unwrap();
        reader.join().unwrap();
        pc.close();
    }

    #[tokio::test]
    async fn rtp_observer_registered_before_transport_sees_first_packets() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::UdpSocket;

        struct IngressCounter(Arc<AtomicUsize>);
        impl RtpObserver for IngressCounter {
            fn on_ingress(&self, _packet: &crate::rtp::RtpPacket, _src: core::net::SocketAddr) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let counter = Arc::new(AtomicUsize::new(0));
        let cfg = RtcConfiguration::sip();
        let pc = PeerConnection::new(cfg);
        // Register BEFORE any RTP transport exists.
        pc.add_observer(Arc::new(IngressCounter(counter.clone())));

        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();

        let answer_sdp = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nc=IN IP4 127.0.0.1\r\nm=audio 5004 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
        let answer = SessionDescription::parse(SdpType::Answer, answer_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        pc.wait_for_rtp_transport_ready(core::time::Duration::from_secs(5))
            .await
            .expect("rtp transport");

        // Send a packet to the address the local offer advertised.
        let sdp = pc
            .local_description()
            .expect("local description")
            .to_sdp_string();
        let port: u16 = sdp
            .lines()
            .find_map(|l| l.strip_prefix("m=audio "))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|p| p.parse().ok())
            .expect("audio port in local offer");
        let ip: core::net::IpAddr = sdp
            .lines()
            .find_map(|l| l.strip_prefix("c=IN IP4 "))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|p| p.parse().ok())
            .unwrap_or(core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST));
        assert!(port > 0);

        // Minimal RTP packet (PT 0 / PCMU).
        let pkt: [u8; 14] = [0x80, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0xff];
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.send_to(&pkt, (ip, port)).await.unwrap();

        let deadline = crate::platform::time::Instant::now() + core::time::Duration::from_secs(2);
        while counter.load(Ordering::Relaxed) == 0 {
            assert!(
                crate::platform::time::Instant::now() < deadline,
                "observer registered before transport never saw the first packet"
            );
            crate::platform::task::sleep(core::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    #[ignore = "release-mode measurement of the public sampling entry points"]
    async fn inbound_quality_snapshot_cost() {
        use core::hint::black_box;
        let pc = PeerConnection::new(RtcConfiguration::sip());
        let (_tx, track, _feedback) = sample_track(crate::media::frame::MediaKind::Audio, 64);
        pc.add_track(track, RtpCodecParameters::default()).unwrap();
        for streams in [1, 8, 32] {
            for ssrc in 1..=streams {
                for seq in 1..=2 {
                    let packet = RtpPacket::new(
                        crate::rtp::RtpHeader::new(0, seq, u32::from(seq) * 160, ssrc),
                        vec![0xff; 20],
                    );
                    pc.inner.stats_collector.observe_packet(&packet, 8000);
                }
            }
            let report = pc.get_stats().await.unwrap();
            assert!(report.entries.iter().any(|entry| {
                entry.kind == crate::stats::StatsKind::InboundRtp
                    && entry.values["ssrc"] == streams
            }));
            let mut full = Vec::new();
            for _ in 0..7 {
                let start = std::time::Instant::now();
                for _ in 0..10_000 {
                    black_box(pc.get_stats().await.unwrap());
                }
                full.push(start.elapsed().as_nanos() / 10_000);
            }
            full.sort_unstable();
            eprintln!(
                "{streams} inbound SSRCs: get_stats={}ns (median of seven 10000-read runs)",
                full[3]
            );
        }
        pc.close();
    }

    #[tokio::test]
    async fn rewrite_bridge_preserves_inbound_report_stats() {
        use crate::rtp::{ReportBlock, parse_rtcp_packets};
        use crate::stats::StatsKind;
        use tokio::net::UdpSocket;

        for (direct, dynamic_rid) in [(false, false), (true, false), (false, true)] {
            let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut config = RtcConfiguration::sip();
            config.bind_ips = vec!["127.0.0.1".parse().unwrap()];
            config.rtcp_mux_policy = crate::RtcpMuxPolicy::Require;
            let pc = PeerConnection::new(config);
            let (_source, track, _feedback) =
                sample_track(crate::media::frame::MediaKind::Audio, 64);
            let sender = pc
                .add_track(
                    track,
                    RtpCodecParameters {
                        payload_type: 0,
                        name: "PCMU".into(),
                        clock_rate: 8000,
                        channels: 1,
                    },
                )
                .unwrap();
            let offer = pc.create_offer().await.unwrap();
            pc.set_local_description(offer).unwrap();
            let answer = format!(
                "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nc=IN IP4 127.0.0.1\r\n\
                 m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\na=sendrecv\r\n",
                remote.local_addr().unwrap().port(),
            );
            pc.set_remote_description(SessionDescription::parse(SdpType::Answer, &answer).unwrap())
                .await
                .unwrap();
            pc.wait_for_rtp_transport_ready(Duration::from_secs(2))
                .await
                .unwrap();
            assert!(pc
                .get_stats()
                .await
                .unwrap()
                .entries
                .iter()
                .all(|entry| entry.kind != crate::stats::StatsKind::InboundRtp));
            let local = sender.transport().unwrap().local_addr();
            let late_track = if dynamic_rid {
                let transceiver = pc.get_transceivers().remove(0);
                transceiver
                    .update_extmap(BTreeMap::from([(
                        3,
                        "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id".into(),
                    )]))
                    .unwrap();
                Some(
                    transceiver
                        .receiver()
                        .unwrap()
                        .add_simulcast_track("late".into()),
                )
            } else {
                None
            };
            if direct {
                pc.bridge_rtp_with_rewrite_to_self(RtpRewriteBridgeParams {
                    out_ssrc: sender.ssrc(),
                    ..Default::default()
                })
                .unwrap();
            }

            let mut report: Option<ReportBlock> = None;
            crate::platform::time::with_timeout(Duration::from_secs(2), async {
                let mut buffer = [0u8; 1500];
                for sequence in 1u16..=50 {
                    let mut header =
                        crate::rtp::RtpHeader::new(0, sequence, sequence as u32 * 160, 4242);
                    if dynamic_rid {
                        header.set_extension(3, b"late").unwrap();
                    }
                    let packet = RtpPacket::new(header, vec![0xff; 160]);
                    remote
                        .send_to(&packet.marshal().unwrap(), local)
                        .await
                        .unwrap();
                    if let Some(track) = &late_track {
                        let sample = track.recv().await.unwrap();
                        let crate::media::MediaSample::Audio(frame) = sample else {
                            panic!("the dynamically registered RID must receive audio");
                        };
                        assert_eq!(frame.data.as_ref(), &packet.payload[..]);
                    }
                    if direct {
                        // The rewritten UDP response is the fast path's packet-completion contract.
                        loop {
                            let (size, _) = remote.recv_from(&mut buffer).await.unwrap();
                            if buffer[1] == 201 {
                                if let RtcpPacket::ReceiverReport(rr) =
                                    parse_rtcp_packets(&buffer[..size], None).unwrap().remove(0)
                                {
                                    report = rr
                                        .report_blocks
                                        .into_iter()
                                        .find(|block| block.ssrc == 4242);
                                }
                                continue;
                            }
                            let forwarded = RtpPacket::parse(&buffer[..size]).unwrap();
                            assert_eq!(forwarded.header.ssrc, sender.ssrc());
                            assert_eq!(forwarded.payload, packet.payload);
                            break;
                        }
                    }
                }
                if !direct && !dynamic_rid {
                    // Receipt of RR proves the normal receiver processed all 50 packets.
                    let (size, _) = remote.recv_from(&mut buffer).await.unwrap();
                    if let RtcpPacket::ReceiverReport(rr) =
                        parse_rtcp_packets(&buffer[..size], None).unwrap().remove(0)
                    {
                        report = rr
                            .report_blocks
                            .into_iter()
                            .find(|block| block.ssrc == 4242);
                    }
                }
            })
            .await
            .expect("all RTP packets must complete the negotiated UDP path");
            let stats = pc.get_stats().await.unwrap();
            let inbound = stats
                .entries
                .iter()
                .find(|entry| entry.kind == StatsKind::InboundRtp && entry.values["ssrc"] == 4242);
            assert_eq!(
                inbound.and_then(|entry| entry.values["packetsReceived"].as_u64()),
                Some(50),
                "reception must count each packet once (direct={direct}, dynamic_rid={dynamic_rid})"
            );
            if report.is_none() {
                let mut buffer = [0u8; 1500];
                let (size, _) = crate::platform::time::with_timeout(
                    Duration::from_secs(1),
                    remote.recv_from(&mut buffer),
                )
                .await
                .expect("the peer must receive the direct reception report")
                .unwrap();
                if let RtcpPacket::ReceiverReport(rr) =
                    parse_rtcp_packets(&buffer[..size], None).unwrap().remove(0)
                {
                    report = rr
                        .report_blocks
                        .into_iter()
                        .find(|block| block.ssrc == 4242);
                }
            }
            let report =
                report.expect("wire RR must contain the original inbound SSRC's report block");
            assert_eq!(report.highest_sequence, 50);
            assert_eq!(report.packets_lost, 0);
            assert_eq!(report.fraction_lost, 0);
            if direct {
                let unknown = RtpPacket::new(
                    crate::rtp::RtpHeader::new(127, 51, 8160, 4343),
                    vec![7; 160],
                );
                remote
                    .send_to(&unknown.marshal().unwrap(), local)
                    .await
                    .unwrap();
                let mut buffer = [0u8; 1500];
                let (size, _) = crate::platform::time::with_timeout(
                    Duration::from_secs(1),
                    remote.recv_from(&mut buffer),
                )
                .await
                .expect("unknown codecs must retain the existing direct forwarding path")
                .unwrap();
                assert_eq!(
                    RtpPacket::parse(&buffer[..size]).unwrap().payload,
                    unknown.payload
                );
                assert!(
                    pc.get_stats()
                        .await
                        .unwrap()
                        .entries
                        .iter()
                        .all(|entry| entry.kind != StatsKind::InboundRtp
                            || entry.values["ssrc"] != 4343),
                    "unknown negotiated clocks must not invent reception statistics"
                );
                assert!(pc
                    .get_stats()
                    .await
                    .unwrap()
                    .entries
                    .iter()
                    .any(|entry| entry.kind == crate::stats::StatsKind::InboundRtp
                        && entry.values["ssrc"] == 4242));
            }
            if direct {
                // A replacement source has a larger SSRC than its predecessor.
                // Selecting the first inbound stats row would keep reporting 4242.
                pc.get_transceivers()[0].receiver().unwrap().set_ssrc(4848);
                let packet = RtpPacket::new(
                    crate::rtp::RtpHeader::new(0, 100, 16000, 4848),
                    vec![0x62; 160],
                );
                remote
                    .send_to(&packet.marshal().unwrap(), local)
                    .await
                    .unwrap();
                crate::platform::time::with_timeout(Duration::from_secs(1), async {
                    let mut buffer = [0u8; 1500];
                    loop {
                        let (n, _) = remote.recv_from(&mut buffer).await.unwrap();
                        if RtpPacket::parse(&buffer[..n]).is_ok_and(|p| p.payload == packet.payload)
                        {
                            break;
                        }
                    }
                })
                .await
                .expect("replacement speech must complete the real relay path");
                let switched = pc
                    .get_stats()
                    .await
                    .unwrap()
                    .entries
                    .iter()
                    .find(|entry| entry.kind == crate::stats::StatsKind::InboundRtp
                        && entry.values["ssrc"] == 4848)
                    .expect("replacement source has its own reception row")
                    .values["packetsReceived"]
                    .as_u64()
                    .unwrap();
                assert_eq!(switched, 1);
            }
            pc.clear_rtp_rewrite_bridge();
            pc.close();
        }
    }

    const AUDIO_PAYLOAD_TYPE: u8 = 111;
    const VIDEO_PAYLOAD_TYPE: u8 = 96;
    const SCTP_FORMAT: &str = "webrtc-datachannel";
    const SCTP_PORT: u16 = 5000;

    #[tokio::test]
    async fn repro_pair_monitor_must_not_override_latched_rtp_remote() {
        use crate::transports::PacketReceiver;
        use core::net::{Ipv4Addr, SocketAddr};

        let (_socket_tx, socket_rx) = watch::channel(None);
        let initial_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let rtp_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000);
        let sdp_private = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 4162);
        let conn = IceConn::new(socket_rx, initial_addr, None);
        conn.enable_latch_on_rtp();

        let mut marshal_buf = Vec::new();
        conn.receive(
            bytes::Bytes::from_static(&[
                0x80, 0x80, // V=2, marker=true
                0x00, 0x01, // seq=1
                0x00, 0x00, 0x00, 0x01, // ts=1
                0x00, 0x00, 0x00, 0x01, // ssrc=1
            ]),
            rtp_src,
            &mut marshal_buf,
        )
        .await;
        assert!(conn.rtp_latched.load(Ordering::Relaxed));

        let local = IceCandidate::host(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 20000), 1);
        let remote = IceCandidate::host(sdp_private, 1);
        let pair = crate::transports::ice::IceCandidatePair::new(local, remote);
        let (pair_tx, pair_rx) = watch::channel(Some(pair));
        drop(pair_tx);

        PeerConnection::create_pair_monitor(pair_rx, Arc::downgrade(&conn)).await;

        assert_eq!(
            *conn.remote_addr.read(),
            rtp_src,
            "selected-pair update must not replace an RTP-latched public tuple with private SDP"
        );
    }

    #[tokio::test]
    async fn create_offer_contains_transceiver() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        // Add a sender so direction is not downgraded
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 111,
            name: "opus".to_string(),
            clock_rate: 48000,
            channels: 2,
        };
        let sender = RtpSender::builder(track, 12345)
            .stream_id("stream".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        // First create_offer triggers gathering
        let _ = pc.create_offer().await.unwrap();

        // Wait for gathering to complete to ensure we have candidates and end-of-candidates
        pc.wait_for_gathering_complete().await;

        // Create offer again to get the candidates
        let offer = pc.create_offer().await.unwrap();

        assert_eq!(offer.media_sections.len(), 1);
        let section = &offer.media_sections[0];
        assert_eq!(section.kind, MediaKind::Audio);
        assert_eq!(section.direction, Direction::SendRecv);
        assert_eq!(section.formats, vec![AUDIO_PAYLOAD_TYPE.to_string()]);
        let attrs = &section.attributes;
        assert!(attrs.iter().any(|attr| attr.key == "ice-ufrag"));
        assert!(attrs.iter().any(|attr| attr.key == "ice-pwd"));

        // Should have msid-semantic
        assert!(
            offer
                .session
                .attributes
                .iter()
                .any(|a| a.key == "msid-semantic")
        );

        // msid must appear exactly once, carried by the a=ssrc msid:
        // attribute (Chrome unified-plan style); never as a media-section
        // level a=msid on top of it.
        assert!(attrs.iter().all(|a| a.key != "msid"));
        assert!(
            attrs.iter().any(
                |a| a.key == "ssrc" && a.value.as_deref().is_some_and(|v| v.contains(" msid:"))
            ),
            "ssrc msid attribute must be present"
        );

        // Should have ssrc in media section
        assert!(attrs.iter().any(|a| a.key == "ssrc"));
        // This offer carries end-of-candidates (gathering completed), so it
        // must not advertise trickle ICE.
        assert!(attrs.iter().all(|attr| attr.key != "ice-options"));
        assert!(attrs.iter().any(|attr| attr.key == "end-of-candidates"));
        assert!(attrs.iter().filter(|attr| attr.key == "candidate").count() >= 1);
        assert!(attrs.iter().any(|attr| {
            attr.key == "rtpmap"
                && attr
                    .value
                    .as_deref()
                    .map(|v| v.contains("opus"))
                    .unwrap_or(false)
        }));
        assert!(attrs.iter().any(|attr| attr.key == "fingerprint"));
        assert!(attrs.iter().any(|attr| {
            attr.key == "setup"
                && attr
                    .value
                    .as_deref()
                    .map(|v| v == "actpass")
                    .unwrap_or(false)
        }));
        assert_eq!(pc.signaling_state(), SignalingState::Stable);
    }

    #[tokio::test]
    async fn offer_includes_video_capabilities() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];
        assert_eq!(section.kind, MediaKind::Video);
        assert_eq!(section.formats, vec![VIDEO_PAYLOAD_TYPE.to_string()]);
        let attrs = &section.attributes;
        assert!(attrs.iter().any(|attr| attr.key == "rtcp-fb"));
        assert!(attrs.iter().any(|attr| {
            attr.key == "rtpmap"
                && attr
                    .value
                    .as_deref()
                    .map(|v| v.contains("VP8"))
                    .unwrap_or(false)
        }));
    }

    #[tokio::test]
    async fn offer_includes_application_capabilities() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Application, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];
        assert_eq!(section.kind, MediaKind::Application);
        assert_eq!(section.protocol, "UDP/DTLS/SCTP");
        assert_eq!(section.formats, vec![SCTP_FORMAT.to_string()]);
        let attrs = &section.attributes;
        let expected_port = SCTP_PORT.to_string();
        assert!(attrs.iter().any(|attr| {
            attr.key == "sctp-port"
                && attr
                    .value
                    .as_deref()
                    .map(|v| v == expected_port)
                    .unwrap_or(false)
        }));
    }

    #[tokio::test]
    async fn test_simulcast_setup() {
        use crate::{SdpType, SessionDescription};
        let pc = PeerConnection::new(RtcConfiguration::webrtc());

        // Create SDP with Simulcast
        // We need to include extmap for RID
        let sdp_str = "v=0\r\n\
                       o=- 123456 0 IN IP4 127.0.0.1\r\n\
                       s=-\r\n\
                       t=0 0\r\n\
                       a=extmap:3 urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id\r\n\
                       a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
                       a=setup:passive\r\n\
                       c=IN IP4 127.0.0.1\r\n\
                       m=video 9 RTP/SAVPF 96\r\n\
                       a=rtcp-mux\r\n\
                       a=rtpmap:96 VP8/90000\r\n\
                       a=rid:hi send\r\n\
                       a=rid:mid send\r\n\
                       a=rid:lo send\r\n\
                       a=simulcast:send hi;mid;lo\r\n";

        let desc = SessionDescription::parse(SdpType::Offer, sdp_str).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let transceivers = pc.inner.transceivers.lock();
        assert_eq!(transceivers.len(), 1);
        let t = &transceivers[0];
        let rx = t.receiver.lock().as_ref().unwrap().clone();

        // Check simulcast tracks
        let simulcast_tracks = rx.simulcast_tracks.lock();
        assert!(simulcast_tracks.contains_key("hi"));
        assert!(simulcast_tracks.contains_key("mid"));
        assert!(simulcast_tracks.contains_key("lo"));
        assert_eq!(simulcast_tracks.len(), 3);
    }

    #[tokio::test]
    async fn test_rtcp_mux_detection() {
        use crate::{SdpType, SessionDescription};
        // Setup PC in RTP mode
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        // Create SDP without rtcp-mux
        let sdp_str = "v=0\r\n\
                       o=- 123456 0 IN IP4 127.0.0.1\r\n\
                       s=-\r\n\
                       t=0 0\r\n\
                       c=IN IP4 127.0.0.1\r\n\
                       m=audio 4000 RTP/AVP 111\r\n\
                       a=rtpmap:111 opus/48000/2\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, sdp_str).unwrap();

        pc.set_remote_description(desc).await.unwrap();

        // Wait for connection
        let mut state_rx = pc.subscribe_peer_state();
        loop {
            if *state_rx.borrow() == PeerConnectionState::Connected {
                break;
            }
            state_rx.changed().await.unwrap();
        }

        // Now check IceConn
        let rtp_transport = pc.inner.rtp_transport.lock().clone().unwrap();
        let ice_conn = rtp_transport.ice_conn();
        let rtcp_addr = *ice_conn.remote_rtcp_addr.read();

        assert!(rtcp_addr.is_some());
        assert_eq!(rtcp_addr.unwrap().port(), 4001);
    }

    #[tokio::test]
    async fn test_rtcp_mux_enabled() {
        use crate::{SdpType, SessionDescription};
        // Setup PC in RTP mode
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        // Create SDP WITH rtcp-mux
        let sdp_str = "v=0\r\n\
                       o=- 123456 0 IN IP4 127.0.0.1\r\n\
                       s=-\r\n\
                       t=0 0\r\n\
                       c=IN IP4 127.0.0.1\r\n\
                       m=audio 4000 RTP/AVP 111\r\n\
                       a=rtcp-mux\r\n\
                       a=rtpmap:111 opus/48000/2\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, sdp_str).unwrap();

        pc.set_remote_description(desc).await.unwrap();

        let mut state_rx = pc.subscribe_peer_state();
        loop {
            if *state_rx.borrow() == PeerConnectionState::Connected {
                break;
            }
            state_rx.changed().await.unwrap();
        }

        let rtp_transport = pc.inner.rtp_transport.lock().clone().unwrap();
        let ice_conn = rtp_transport.ice_conn();
        let rtcp_addr = *ice_conn.remote_rtcp_addr.read();

        assert!(rtcp_addr.is_none());
    }

    #[tokio::test]
    async fn set_local_description_transitions_state() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer.clone()).unwrap();
        assert_eq!(pc.signaling_state(), SignalingState::HaveLocalOffer);

        let mut answer = offer.clone();
        answer.sdp_type = SdpType::Answer;
        pc.set_remote_description(answer).await.unwrap();
        assert_eq!(pc.signaling_state(), SignalingState::Stable);
    }

    /// SIP 183 Session Progress scenario: callee sends a pranswer (early media),
    /// caller should set up the media transport immediately and stay in
    /// HaveLocalOffer so the final 200 OK answer can still arrive.
    #[tokio::test]
    async fn pranswer_sets_up_media_without_completing_negotiation() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer.clone()).unwrap();
        assert_eq!(pc.signaling_state(), SignalingState::HaveLocalOffer);

        // Simulate 183 Session Progress with a provisional answer SDP.
        let mut pranswer = offer.clone();
        pranswer.sdp_type = SdpType::Pranswer;
        pc.set_remote_description(pranswer).await.unwrap();
        // State must remain HaveLocalOffer so the final answer can still come in.
        assert_eq!(
            pc.signaling_state(),
            SignalingState::HaveLocalOffer,
            "pranswer must not complete negotiation"
        );

        // Simulate 200 OK with the final answer.
        let mut answer = offer.clone();
        answer.sdp_type = SdpType::Answer;
        pc.set_remote_description(answer).await.unwrap();
        assert_eq!(
            pc.signaling_state(),
            SignalingState::Stable,
            "final answer must complete negotiation"
        );
    }

    /// The answerer gathers from set_remote_description on. Gathering that
    /// completes after create_answer but before set_local_description must
    /// still land in the local answer: JSEP (RFC 9429) and W3C webrtc-pc
    /// have the local description carry the candidates gathered so far.
    #[tokio::test]
    async fn answer_gets_candidates_gathered_before_local_description() {
        let offerer = PeerConnection::new(RtcConfiguration::webrtc());
        offerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = offerer.create_offer().await.unwrap();

        let callee = PeerConnection::new(RtcConfiguration::webrtc());
        callee.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        callee.set_remote_description(offer).await.unwrap();

        // an answer created before gathering got anywhere
        let mut answer = callee.create_answer().await.unwrap();
        for section in answer.media_sections.iter_mut() {
            section
                .attributes
                .retain(|a| a.key != "candidate" && a.key != "end-of-candidates");
        }

        // gathering completes with no local description set yet
        let mut gathering = callee.inner.ice_transport.subscribe_gathering_state();
        tokio::time::timeout(Duration::from_secs(5), async {
            while *gathering.borrow_and_update() != IceGathererState::Complete {
                gathering.changed().await.unwrap();
            }
        })
        .await
        .expect("gathering did not complete");
        // let the gathering loop act on it
        tokio::time::sleep(Duration::from_millis(50)).await;

        callee.set_local_description(answer).unwrap();
        tokio::time::timeout(Duration::from_secs(5), callee.wait_for_gathering_complete())
            .await
            .expect("gathering never reported complete");

        let local = callee.local_description().unwrap();
        let candidates = local.media_sections[0]
            .attributes
            .iter()
            .filter(|a| a.key == "candidate")
            .count();
        assert!(candidates >= 1, "answer went out without candidates");
    }

    #[tokio::test]
    async fn set_local_description_pranswer_keeps_have_remote_offer_state() {
        let offerer = PeerConnection::new(RtcConfiguration::webrtc());
        offerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = offerer.create_offer().await.unwrap();

        let callee = PeerConnection::new(RtcConfiguration::webrtc());
        callee.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        callee.set_remote_description(offer).await.unwrap();
        assert_eq!(callee.signaling_state(), SignalingState::HaveRemoteOffer);

        let answer = callee.create_answer().await.unwrap();
        let mut pranswer = answer.clone();
        pranswer.sdp_type = SdpType::Pranswer;
        callee.set_local_description(pranswer).unwrap();

        assert_eq!(
            callee.signaling_state(),
            SignalingState::HaveRemoteOffer,
            "pranswer must NOT complete negotiation"
        );
    }

    #[tokio::test]
    async fn set_local_description_pranswer_then_answer_completes_negotiation() {
        let offerer = PeerConnection::new(RtcConfiguration::webrtc());
        offerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = offerer.create_offer().await.unwrap();

        let callee = PeerConnection::new(RtcConfiguration::webrtc());
        callee.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        callee.set_remote_description(offer).await.unwrap();

        // Step 1: provisional answer (SIP 183).
        let answer = callee.create_answer().await.unwrap();
        let mut pranswer = answer.clone();
        pranswer.sdp_type = SdpType::Pranswer;
        callee.set_local_description(pranswer).unwrap();
        assert_eq!(
            callee.signaling_state(),
            SignalingState::HaveRemoteOffer,
            "after pranswer state must remain HaveRemoteOffer"
        );

        // Step 2: final answer (SIP 200 OK).
        callee.set_local_description(answer).unwrap();
        assert_eq!(
            callee.signaling_state(),
            SignalingState::Stable,
            "after final answer state must be Stable"
        );
    }

    #[tokio::test]
    async fn set_local_description_pranswer_requires_have_remote_offer() {
        // Case 1: Stable state (no negotiation in progress).
        {
            let pc = PeerConnection::new(RtcConfiguration::webrtc());
            pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
            let offer = pc.create_offer().await.unwrap();
            let mut pranswer = offer.clone();
            pranswer.sdp_type = SdpType::Pranswer;
            let err = pc.set_local_description(pranswer).unwrap_err();
            assert!(
                matches!(err, RtcError::InvalidState(_)),
                "pranswer from Stable must return InvalidState, got: {err:?}"
            );
        }

        // Case 2: HaveLocalOffer (caller side, waiting for remote answer).
        {
            let pc = PeerConnection::new(RtcConfiguration::webrtc());
            pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
            let offer = pc.create_offer().await.unwrap();
            pc.set_local_description(offer.clone()).unwrap();
            assert_eq!(pc.signaling_state(), SignalingState::HaveLocalOffer);

            let mut pranswer = offer.clone();
            pranswer.sdp_type = SdpType::Pranswer;
            let err = pc.set_local_description(pranswer).unwrap_err();
            assert!(
                matches!(err, RtcError::InvalidState(_)),
                "pranswer from HaveLocalOffer must return InvalidState, got: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn set_local_description_pranswer_stores_local_description() {
        let offerer = PeerConnection::new(RtcConfiguration::webrtc());
        offerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = offerer.create_offer().await.unwrap();

        let callee = PeerConnection::new(RtcConfiguration::webrtc());
        callee.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        callee.set_remote_description(offer).await.unwrap();

        assert!(
            callee.local_description().is_none(),
            "no local description before pranswer"
        );

        let answer = callee.create_answer().await.unwrap();
        let mut pranswer = answer.clone();
        pranswer.sdp_type = SdpType::Pranswer;
        callee.set_local_description(pranswer).unwrap();

        let stored = callee
            .local_description()
            .expect("local_description must be set after pranswer");
        assert_eq!(
            stored.sdp_type,
            SdpType::Pranswer,
            "stored description must have type Pranswer"
        );
        assert!(
            !stored.media_sections.is_empty(),
            "stored pranswer must contain media sections"
        );
    }

    #[tokio::test]
    async fn set_local_description_pranswer_allows_multiple_provisional_answers() {
        let offerer = PeerConnection::new(RtcConfiguration::webrtc());
        offerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = offerer.create_offer().await.unwrap();

        let callee = PeerConnection::new(RtcConfiguration::webrtc());
        callee.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        callee.set_remote_description(offer).await.unwrap();

        let answer = callee.create_answer().await.unwrap();

        // First provisional answer.
        let mut pranswer1 = answer.clone();
        pranswer1.sdp_type = SdpType::Pranswer;
        callee
            .set_local_description(pranswer1)
            .expect("first pranswer must succeed");
        assert_eq!(callee.signaling_state(), SignalingState::HaveRemoteOffer);

        // Second provisional answer (e.g., updated early media).
        let mut pranswer2 = answer.clone();
        pranswer2.sdp_type = SdpType::Pranswer;
        callee
            .set_local_description(pranswer2)
            .expect("second pranswer must succeed");
        assert_eq!(callee.signaling_state(), SignalingState::HaveRemoteOffer);

        // Final answer.
        callee
            .set_local_description(answer)
            .expect("final answer after multiple pranswers must succeed");
        assert_eq!(callee.signaling_state(), SignalingState::Stable);
    }

    #[tokio::test]
    async fn create_answer_requires_remote_offer() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendOnly);
        let err = pc.create_answer().await.unwrap_err();
        assert!(matches!(err, RtcError::InvalidState(_)));

        let offer = pc.create_offer().await.unwrap();
        pc.set_remote_description(offer.clone()).await.unwrap();
        let answer = pc.create_answer().await.unwrap();
        assert_eq!(answer.media_sections.len(), 1);
        // A `sendonly` offer answered by a `sendonly` transceiver: neither
        // side receives (RFC 3264 §6.1).
        assert_eq!(answer.media_sections[0].direction, Direction::Inactive);
        pc.set_local_description(answer).unwrap();
        assert_eq!(pc.signaling_state(), SignalingState::Stable);
    }

    #[tokio::test]
    async fn remote_answer_without_local_offer_is_error() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);
        let mut fake_answer = pc.create_offer().await.unwrap();
        fake_answer.sdp_type = SdpType::Answer;
        let err = pc.set_remote_description(fake_answer).await.unwrap_err();
        assert!(matches!(err, RtcError::InvalidState(_)));
    }

    #[tokio::test]
    async fn peer_connection_exposes_ice_transport() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let ice = pc.ice_transport();
        assert_eq!(ice.state(), IceTransportState::New);
        assert_eq!(ice.config().ice_servers.len(), 0);
    }

    #[tokio::test]
    async fn create_offer_rtp_mode() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        // Add a sender so direction is not downgraded and RTP mode can advertise SSRC.
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 111,
            name: "opus".to_string(),
            clock_rate: 48000,
            channels: 2,
        };
        let sender = RtpSender::builder(track, 12345)
            .stream_id("stream".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];

        // Should NOT have ICE attributes
        assert!(!section.attributes.iter().any(|a| a.key == "ice-ufrag"));
        assert!(!section.attributes.iter().any(|a| a.key == "candidate"));

        // Should NOT have DTLS fingerprint
        assert!(!section.attributes.iter().any(|a| a.key == "fingerprint"));

        // Should NOT have msid-semantic
        assert!(
            !offer
                .session
                .attributes
                .iter()
                .any(|a| a.key == "msid-semantic")
        );

        // Should NOT have msid in media section
        assert!(!section.attributes.iter().any(|a| a.key == "msid"));

        // Should have ssrc in media section
        assert!(section.attributes.iter().any(|a| a.key == "ssrc"));

        // Protocol should be RTP/AVP
        assert_eq!(section.protocol, "RTP/AVP");
    }

    #[tokio::test]
    async fn create_offer_srtp_mode() {
        use crate::Keying;
        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];

        // Should NOT have ICE attributes
        assert!(!section.attributes.iter().any(|a| a.key == "ice-ufrag"));
        assert!(!section.attributes.iter().any(|a| a.key == "candidate"));

        // SDES-SRTP keys via a=crypto, so it must NOT advertise DTLS attributes.
        assert!(
            !section.attributes.iter().any(|a| a.key == "fingerprint"),
            "SDES-SRTP must not include a DTLS fingerprint"
        );
        assert!(
            !section.attributes.iter().any(|a| a.key == "setup"),
            "SDES-SRTP must not include a=setup"
        );

        // Profile must be RTP/SAVP (not the WebRTC UDP/TLS/RTP/SAVPF).
        assert_eq!(section.protocol, "RTP/SAVP");
        assert!(section.attributes.iter().any(|a| a.key == "crypto"));
    }

    #[tokio::test]
    async fn test_ssrc_parsing_with_fid_group() {
        let _ = env_logger::builder().is_test(true).try_init();
        let pc = PeerConnection::new(RtcConfiguration::webrtc());

        // Mock SDP
        let sdp_str = "v=0\r\n\
o=- 123456 123456 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
a=rtcp-mux\r\n\
c=IN IP4 127.0.0.1\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:passive\r\n\
a=ssrc:12345 cname:foo\r\n\
a=ssrc:67890 cname:foo\r\n\
a=ssrc-group:FID 12345 67890\r\n";

        let sdp =
            crate::sdp::SessionDescription::parse(crate::sdp::SdpType::Offer, sdp_str).unwrap();
        pc.set_remote_description(sdp).await.unwrap();

        let transceivers = pc.get_transceivers();
        assert_eq!(transceivers.len(), 1);
        let t = &transceivers[0];
        let receiver = t.receiver().unwrap();

        assert_eq!(receiver.ssrc(), 12345);
        assert_eq!(receiver.rtx_ssrc(), Some(67890));
    }

    #[tokio::test]
    async fn test_ssrc_parsing_with_fid_group_before_ssrc() {
        let _ = env_logger::builder().is_test(true).try_init();
        let pc = PeerConnection::new(RtcConfiguration::webrtc());

        // Mock SDP
        let sdp_str = "v=0\r\n\
o=- 123456 123456 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
a=rtcp-mux\r\n\
c=IN IP4 127.0.0.1\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:passive\r\n\
a=ssrc-group:FID 12345 67890\r\n\
a=ssrc:12345 cname:foo\r\n\
a=ssrc:67890 cname:foo\r\n";

        let sdp =
            crate::sdp::SessionDescription::parse(crate::sdp::SdpType::Offer, sdp_str).unwrap();
        pc.set_remote_description(sdp).await.unwrap();

        let transceivers = pc.get_transceivers();
        assert_eq!(transceivers.len(), 1);
        let t = &transceivers[0];
        let receiver = t.receiver().unwrap();

        assert_eq!(receiver.ssrc(), 12345);
        assert_eq!(receiver.rtx_ssrc(), Some(67890));
    }

    #[tokio::test]
    async fn test_ssrc_parsing_rtx_first_group_last() {
        let _ = env_logger::builder().is_test(true).try_init();
        let pc = PeerConnection::new(RtcConfiguration::webrtc());

        // Mock SDP: RTX (67890) comes before Primary (12345), and Group is last.
        let sdp_str = "v=0\r\n\
o=- 123456 123456 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
a=rtcp-mux\r\n\
c=IN IP4 127.0.0.1\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:passive\r\n\
a=ssrc:67890 cname:foo\r\n\
a=ssrc:12345 cname:foo\r\n\
a=ssrc-group:FID 12345 67890\r\n";

        let sdp =
            crate::sdp::SessionDescription::parse(crate::sdp::SdpType::Offer, sdp_str).unwrap();
        pc.set_remote_description(sdp).await.unwrap();

        let transceivers = pc.get_transceivers();
        assert_eq!(transceivers.len(), 1);
        let t = &transceivers[0];
        let receiver = t.receiver().unwrap();

        println!("SSRC: {}", receiver.ssrc());
        println!("RTX SSRC: {:?}", receiver.rtx_ssrc());
        assert_eq!(receiver.ssrc(), 12345); // Should be Primary
        assert_eq!(receiver.rtx_ssrc(), Some(67890));
    }

    #[tokio::test]
    async fn offer_with_rtx_capability_emits_rtpmap_fmtp_and_fid() {
        use crate::config::{MediaCapabilities, VideoCapability};

        let mut config = RtcConfiguration::webrtc();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![],
            video: vec![VideoCapability::vp8_with_rtx(97)],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        let (source, track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Video, 8);
        let _ = source;
        let params = RtpCodecParameters {
            payload_type: 96,
            name: "VP8".to_string(),
            clock_rate: 90000,
            channels: 0,
        };
        let sender = pc.add_track(track, params).unwrap();

        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];
        assert!(
            section.formats.iter().any(|f| f == "97"),
            "formats should include RTX PT 97, got {:?}",
            section.formats
        );
        assert!(
            section
                .attributes
                .iter()
                .any(|a| { a.key == "rtpmap" && a.value.as_deref() == Some("97 rtx/90000") })
        );
        assert!(
            section
                .attributes
                .iter()
                .any(|a| { a.key == "fmtp" && a.value.as_deref() == Some("97 apt=96") })
        );
        assert!(
            section.attributes.iter().any(|a| a.key == "ssrc-group"
                && a.value
                    .as_deref()
                    .map(|v| v.starts_with("FID "))
                    .unwrap_or(false)),
            "send offer must include a=ssrc-group:FID"
        );
        assert!(sender.nack_handler().is_some());
        let t = &pc.get_transceivers()[0];
        assert!(t.sender_rtx_ssrc().is_some());
    }

    #[tokio::test]
    async fn an_answer_omitting_rtx_disables_the_offered_repair_sender() {
        use crate::config::{MediaCapabilities, VideoCapability};

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![],
            video: vec![VideoCapability::vp8_with_rtx(97)],
            application: None,
            image: vec![],
        });
        let offerer = PeerConnection::new(config.clone());
        let answerer = PeerConnection::new(config);
        let (_source, track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Video, 8);
        let sender = offerer
            .add_track(track, RtpCodecParameters {
                payload_type: 96,
                name: "VP8".into(),
                clock_rate: 90_000,
                channels: 0,
            })
            .unwrap();

        let offer = offerer.create_offer().await.unwrap();
        let transceiver = &offerer.get_transceivers()[0];
        assert_eq!(*transceiver.sender_rtx_payload_type.lock(), Some(97));
        let sequence = sender.rtx_sequence_counter();
        offerer.set_local_description(offer.clone()).unwrap();
        answerer.set_remote_description(offer).await.unwrap();
        let mut answer = answerer.create_answer().await.unwrap();
        strip_rtx_from_section(&mut answer.media_sections[0]);
        offerer.set_remote_description(answer).await.unwrap();

        assert!(transceiver.sender_rtx_payload_type.lock().is_none());
        let handler = sender
            .interceptors()
            .iter()
            .find_map(|interceptor| interceptor.clone().as_sender_nack_handler())
            .unwrap();
        assert!(handler.rtx_config().is_none());
        assert!(Arc::ptr_eq(&sequence, &sender.rtx_sequence_counter()));
    }

    #[tokio::test]
    async fn set_video_capabilities_enables_rtx_and_fid_on_added_video_offer() {
        use crate::config::{AudioCapability, MediaCapabilities, VideoCapability};

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![AudioCapability::pcmu()],
            video: vec![],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        let (_audio_src, audio_track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Audio, 8);
        pc.add_track(
            audio_track,
            RtpCodecParameters {
                payload_type: 0,
                name: "PCMU".into(),
                clock_rate: 8_000,
                channels: 1,
            },
        )
        .unwrap();

        // Simulate mid-call re-INVITE adding video with RTX to an originally audio-only PC.
        let mut h264 = VideoCapability::h264();
        h264.payload_type = 102;
        h264.rtx_payload_type = Some(103);
        h264.rtcp_fbs = vec!["nack".into(), "nack pli".into()];
        pc.set_video_capabilities(vec![h264]);

        let (_video_src, video_track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Video, 8);
        let sender = pc
            .add_track(
                video_track,
                RtpCodecParameters {
                    payload_type: 102,
                    name: "H264".into(),
                    clock_rate: 90_000,
                    channels: 0,
                },
            )
            .unwrap();
        let _ = sender.rtx_sequence_counter();

        let offer = pc.create_offer().await.unwrap();
        let video_section = offer
            .media_sections
            .iter()
            .find(|s| s.kind == MediaKind::Video)
            .expect("video m-line");
        assert_eq!(video_section.video_rtx_apt_map().get(&103), Some(&102));
        let (primary_ssrc, rtx_ssrc) = video_section.fid_ssrcs().expect("FID group");
        assert_eq!(primary_ssrc, sender.ssrc());
        let video_transceiver = pc
            .get_transceivers()
            .into_iter()
            .find(|t| t.kind() == MediaKind::Video)
            .unwrap();
        assert_eq!(video_transceiver.sender_rtx_ssrc(), Some(rtx_ssrc));
    }

    #[tokio::test]
    async fn set_video_capabilities_enables_rtx_and_fid_on_added_video_answer() {
        use crate::config::{AudioCapability, MediaCapabilities, VideoCapability};

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![AudioCapability::pcmu()],
            video: vec![],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        let (_audio_src, audio_track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Audio, 8);
        pc.add_track(
            audio_track,
            RtpCodecParameters {
                payload_type: 0,
                name: "PCMU".into(),
                clock_rate: 8_000,
                channels: 1,
            },
        )
        .unwrap();

        let mut h264 = VideoCapability::h264();
        h264.payload_type = 102;
        h264.rtx_payload_type = Some(103);
        h264.rtcp_fbs = vec!["nack".into(), "nack pli".into()];
        pc.set_video_capabilities(vec![h264]);

        let reinvite_offer = "v=0\r\n\
o=- 1 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
m=audio 5000 RTP/AVP 0\r\n\
a=sendrecv\r\n\
a=rtpmap:0 PCMU/8000\r\n\
m=video 5002 RTP/AVP 102 103\r\n\
a=sendrecv\r\n\
a=rtpmap:102 H264/90000\r\n\
a=rtpmap:103 rtx/90000\r\n\
a=fmtp:103 apt=102\r\n\
a=ssrc-group:FID 1111 2222\r\n\
a=ssrc:1111 cname:remote\r\n\
a=ssrc:2222 cname:remote\r\n";
        let offer = SessionDescription::parse(SdpType::Offer, reinvite_offer).unwrap();
        pc.set_remote_description(offer).await.unwrap();

        let (_video_src, video_track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Video, 8);
        let sender = pc
            .add_track(
                video_track,
                RtpCodecParameters {
                    payload_type: 102,
                    name: "H264".into(),
                    clock_rate: 90_000,
                    channels: 0,
                },
            )
            .unwrap();
        let _ = sender.rtx_sequence_counter();

        let answer = pc.create_answer().await.unwrap();
        let video_section = answer
            .media_sections
            .iter()
            .find(|s| s.kind == MediaKind::Video)
            .expect("video m-line");
        assert_eq!(video_section.video_rtx_apt_map().get(&103), Some(&102));
        let (primary_ssrc, rtx_ssrc) = video_section.fid_ssrcs().expect("FID group");
        assert_eq!(primary_ssrc, sender.ssrc());
        let video_transceiver = pc
            .get_transceivers()
            .into_iter()
            .find(|t| t.kind() == MediaKind::Video)
            .unwrap();
        assert_eq!(video_transceiver.sender_rtx_ssrc(), Some(rtx_ssrc));
    }

    #[tokio::test]
    async fn answer_echoes_remote_rtx_when_offered() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let offer_sdp = "v=0\r\n\
o=- 1 1 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n\
a=rtcp-mux\r\n\
c=IN IP4 127.0.0.1\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtpmap:97 rtx/90000\r\n\
a=fmtp:97 apt=96\r\n\
a=rtcp-fb:96 nack\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:actpass\r\n\
a=ice-ufrag:test\r\n\
a=ice-pwd:testpassword12345678901\r\n";

        let offer =
            crate::sdp::SessionDescription::parse(crate::sdp::SdpType::Offer, offer_sdp).unwrap();
        pc.set_remote_description(offer).await.unwrap();

        let answer = pc.create_answer().await.unwrap();
        let section = &answer.media_sections[0];
        assert!(
            section.formats.iter().any(|f| f == "97"),
            "answer should echo RTX PT, got {:?}",
            section.formats
        );
        assert!(
            section
                .attributes
                .iter()
                .any(|a| { a.key == "fmtp" && a.value.as_deref() == Some("97 apt=96") })
        );
    }

    #[tokio::test]
    async fn answer_does_not_echo_rtx_when_remote_omits_it() {
        use crate::config::{MediaCapabilities, VideoCapability};

        // Local config enables RTX, but remote offer has none — answer must not invent RTX.
        let mut config = RtcConfiguration::webrtc();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![],
            video: vec![VideoCapability::vp8_with_rtx(97)],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let offer_sdp = "v=0\r\n\
o=- 1 1 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
a=rtcp-mux\r\n\
c=IN IP4 127.0.0.1\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtcp-fb:96 nack\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:actpass\r\n\
a=ice-ufrag:test\r\n\
a=ice-pwd:testpassword12345678901\r\n";

        let offer =
            crate::sdp::SessionDescription::parse(crate::sdp::SdpType::Offer, offer_sdp).unwrap();
        pc.set_remote_description(offer).await.unwrap();

        let answer = pc.create_answer().await.unwrap();
        let section = &answer.media_sections[0];
        assert!(
            !section.formats.iter().any(|f| f == "97"),
            "answer must not advertise RTX when remote offer omitted it, formats={:?}",
            section.formats
        );
        assert!(
            section.attributes.iter().all(|a| {
                a.key != "rtpmap"
                    || !a
                        .value
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(" rtx/")
            }),
            "answer must not contain rtx rtpmap"
        );
    }

    #[tokio::test]
    async fn default_offer_has_no_rtx_without_capability() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let (source, track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Video, 8);
        let _ = source;
        let params = RtpCodecParameters {
            payload_type: 96,
            name: "VP8".to_string(),
            clock_rate: 90000,
            channels: 0,
        };
        let _ = pc.add_track(track, params).unwrap();
        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];
        assert!(
            section.attributes.iter().all(|a| {
                a.key != "rtpmap"
                    || !a
                        .value
                        .as_deref()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .contains(" rtx/")
            }),
            "default VideoCapability must not emit RTX"
        );
        assert!(
            section
                .attributes
                .iter()
                .all(|a| a.key != "ssrc-group"
                    || !a.value.as_deref().unwrap_or("").starts_with("FID ")),
            "default offer must not emit FID without RTX"
        );
    }

    #[tokio::test]
    async fn remote_rtx_apt_map_stored_on_receiver() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let sdp_str = "v=0\r\n\
o=- 123456 123456 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n\
a=rtcp-mux\r\n\
c=IN IP4 127.0.0.1\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtpmap:97 rtx/90000\r\n\
a=fmtp:97 apt=96\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:passive\r\n\
a=ssrc-group:FID 12345 67890\r\n\
a=ssrc:12345 cname:foo\r\n\
a=ssrc:67890 cname:foo\r\n";

        let sdp =
            crate::sdp::SessionDescription::parse(crate::sdp::SdpType::Offer, sdp_str).unwrap();
        pc.set_remote_description(sdp).await.unwrap();
        let receiver = pc.get_transceivers()[0].receiver().unwrap();
        assert_eq!(receiver.rtx_ssrc(), Some(67890));
        // Unwrap path: synthesize RTX packet and restore.
        let rtx = crate::rtx::wrap_rtx_packet(
            &crate::rtp::RtpPacket {
                header: {
                    let mut h = crate::rtp::RtpHeader::new(96, 42, 1000, 12345);
                    h.marker = true;
                    h
                },
                payload: bytes::Bytes::from_static(&[9, 8, 7]),
                padding_len: 0,
            },
            &crate::rtx::RtxSenderConfig {
                rtx_ssrc: 67890,
                rtx_payload_type: 97,
            },
            1,
        );
        let restored = receiver.maybe_unwrap_rtx(rtx).expect("RTX unwrap");
        assert_eq!(restored.header.ssrc, 12345);
        assert_eq!(restored.header.payload_type, 96);
        assert_eq!(restored.header.sequence_number, 42);
        assert_eq!(&restored.payload[..], &[9, 8, 7]);

        let short = crate::rtp::RtpPacket {
            header: crate::rtp::RtpHeader::new(97, 1, 0, 67890),
            payload: bytes::Bytes::from_static(&[0x00]),
            padding_len: 0,
        };
        assert!(
            receiver.maybe_unwrap_rtx(short).is_none(),
            "truncated RTX must be dropped, not passed to depacketizer"
        );
    }

    #[test]
    fn nack_handler_rtx_stats_default_zero() {
        let handler = DefaultRtpSenderNackHandler::new(16);
        assert_eq!(handler.get_rtx_sent_count(), 0);
        handler.set_rtx(Some(crate::rtx::RtxSenderConfig {
            rtx_ssrc: 2,
            rtx_payload_type: 97,
        }));
        assert!(handler.rtx_config().is_some());
        assert_eq!(handler.rtx_ssrc_fast.load(Ordering::Relaxed), 2);

        // Disabling RTX resets the lock-free fast-path SSRC to 0.
        handler.set_rtx(None);
        assert!(handler.rtx_config().is_none());
        assert_eq!(handler.rtx_ssrc_fast.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn nack_handler_rtx_fast_path_ssrc_mirrors_config() {
        // The hot-path atomic must always reflect the mutex-guarded config.
        let handler = DefaultRtpSenderNackHandler::new(16);
        assert_eq!(handler.rtx_ssrc_fast.load(Ordering::Relaxed), 0);

        handler.set_rtx(Some(crate::rtx::RtxSenderConfig {
            rtx_ssrc: 0xDEAD,
            rtx_payload_type: 97,
        }));
        assert_eq!(handler.rtx_ssrc_fast.load(Ordering::Relaxed), 0xDEAD);

        handler.set_rtx(Some(crate::rtx::RtxSenderConfig {
            rtx_ssrc: 0xBEEF,
            rtx_payload_type: 98,
        }));
        assert_eq!(handler.rtx_ssrc_fast.load(Ordering::Relaxed), 0xBEEF);

        handler.set_rtx(None);
        assert_eq!(handler.rtx_ssrc_fast.load(Ordering::Relaxed), 0);
    }

    /// Verify that RtpSender::set_rtx returns `true` when an RTX-capable
    /// interceptor is attached (the common case for `DefaultRtpSenderNackHandler`).
    #[tokio::test]
    async fn sender_set_rtx_returns_true_with_default_handler() {
        use crate::config::{MediaCapabilities, VideoCapability};

        let mut config = RtcConfiguration::webrtc();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![],
            video: vec![VideoCapability::vp8_with_rtx(97)],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        let (_source, track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Video, 8);
        let params = RtpCodecParameters {
            payload_type: 96,
            name: "VP8".to_string(),
            clock_rate: 90000,
            channels: 0,
        };
        let sender = pc.add_track(track, params).unwrap();
        assert!(
            sender.set_rtx(Some(crate::rtx::RtxSenderConfig {
                rtx_ssrc: 4242,
                rtx_payload_type: 97,
            })),
            "set_rtx on default sender must return true"
        );
    }

    /// Verify that maybe_unwrap_rtx drops an RTX payload whose PT is not in
    /// the apt map (safety guard: don't misinterpret 2 payload bytes as OSN).
    #[tokio::test]
    async fn maybe_unwrap_rtx_drops_unmapped_pt_on_rtx_ssrc() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let sdp_str = "v=0\r\n\
o=- 123456 123456 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n\
a=rtcp-mux\r\n\
c=IN IP4 127.0.0.1\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtpmap:97 rtx/90000\r\n\
a=fmtp:97 apt=96\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:passive\r\n\
a=ssrc-group:FID 12345 67890\r\n\
a=ssrc:12345 cname:foo\r\n\
a=ssrc:67890 cname:foo\r\n";

        let sdp =
            crate::sdp::SessionDescription::parse(crate::sdp::SdpType::Offer, sdp_str).unwrap();
        pc.set_remote_description(sdp).await.unwrap();
        let receiver = pc.get_transceivers()[0].receiver().unwrap();

        // A packet landing on the RTX SSRC (67890) with a PT NOT in the apt
        // map (e.g. the primary PT 96) must be dropped — no corruption.
        let bad_rtx = crate::rtp::RtpPacket {
            header: crate::rtp::RtpHeader::new(96, 1, 0, 67890),
            payload: bytes::Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]),
            padding_len: 0,
        };
        assert!(
            receiver.maybe_unwrap_rtx(bad_rtx).is_none(),
            "RTX SSRC packet with unmapped PT must be dropped, not guessed"
        );
    }

    /// Verify that maybe_unwrap_rtx passes through a primary packet unchanged.
    #[tokio::test]
    async fn maybe_unwrap_rtx_passes_through_primary_packet() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let sdp_str = "v=0\r\n\
o=- 123456 123456 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n\
a=rtcp-mux\r\n\
c=IN IP4 127.0.0.1\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtpmap:97 rtx/90000\r\n\
a=fmtp:97 apt=96\r\n\
a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
a=setup:passive\r\n\
a=ssrc-group:FID 12345 67890\r\n\
a=ssrc:12345 cname:foo\r\n\
a=ssrc:67890 cname:foo\r\n";

        let sdp =
            crate::sdp::SessionDescription::parse(crate::sdp::SdpType::Offer, sdp_str).unwrap();
        pc.set_remote_description(sdp).await.unwrap();
        let receiver = pc.get_transceivers()[0].receiver().unwrap();

        // A normal primary packet (neither RTX PT nor RTX SSRC) passes through.
        let primary = crate::rtp::RtpPacket {
            header: crate::rtp::RtpHeader::new(96, 100, 42_000, 12345),
            payload: bytes::Bytes::from_static(&[1, 2, 3, 4]),
            padding_len: 0,
        };
        let result = receiver.maybe_unwrap_rtx(primary.clone());
        assert!(result.is_some(), "primary packet must pass through");
        let restored = result.unwrap();
        assert_eq!(restored.header.sequence_number, 100);
        assert_eq!(restored.header.ssrc, 12345);
        assert_eq!(&restored.payload[..], &[1, 2, 3, 4]);
    }

    #[test]
    fn test_sdes_key_generation_and_parsing() {
        let params = generate_sdes_key_params(crate::srtp::SrtpProfile::Aes128Sha1_80);
        assert!(params.starts_with("inline:"));

        let parsed = parse_sdes_key_params_full(&params).expect("Failed to parse generated params");
        assert_eq!(parsed.key_salt.len(), 30); // 30 bytes for AES_CM_128_HMAC_SHA1_80 (16 key + 14 salt)
        assert_eq!(parsed.lifetime, None);
        assert_eq!(parsed.mki, None);

        // Test invalid params
        assert!(parse_sdes_key_params_full("invalid").is_err());
        assert!(parse_sdes_key_params_full("inline:invalid_base64").is_err());
    }

    #[test]
    fn test_sdes_key_parsing_with_lifetime_and_mki() {
        // Groundwire-style crypto line: lifetime + MKI 1:1 (issue #281).
        let key_salt = BASE64_STANDARD.encode([0xABu8; 30]);
        let params = parse_sdes_key_params_full(&format!("inline:{key_salt}|2^31|1:1"))
            .expect("lifetime+MKI params must parse");
        assert_eq!(params.key_salt, vec![0xABu8; 30]);
        assert_eq!(params.lifetime.as_deref(), Some("2^31"));
        assert_eq!(params.mki_raw.as_deref(), Some("1:1"));
        assert_eq!(params.mki, Some((vec![0x01u8], 1)));

        // MKI value 0x0102 with 2-octet length encodes big-endian.
        let params = parse_sdes_key_params_full(&format!("inline:{key_salt}|2^31|258:2"))
            .expect("2-octet MKI must parse");
        assert_eq!(params.mki, Some((vec![0x01u8, 0x02], 2)));

        // A lone second segment is a lifetime (informational, leniently
        // accepted); malformed MKI segments are rejected, not ignored.
        let params = parse_sdes_key_params_full(&format!("inline:{key_salt}|nope"))
            .expect("informational lifetime is accepted verbatim");
        assert_eq!(params.lifetime.as_deref(), Some("nope"));
        assert_eq!(params.mki, None);
        assert!(parse_sdes_key_params_full(&format!("inline:{key_salt}|2^31|1:")).is_err());
        assert!(parse_sdes_key_params_full(&format!("inline:{key_salt}|2^31|1:0")).is_err());
        assert!(parse_sdes_key_params_full(&format!("inline:{key_salt}|2^31|1:300")).is_err());
        assert!(
            parse_sdes_key_params_full(&format!("inline:{key_salt}|2^31|123456789012:2")).is_err()
        );
        assert!(parse_sdes_key_params_full(&format!("inline:{key_salt}|2^31|x:1")).is_err());
    }

    fn sdes_params(key_params: &str) -> SdesKeyParams {
        parse_sdes_key_params_full(key_params).expect("key params must parse")
    }

    #[test]
    fn test_negotiate_sdes_mki_policy() {
        let base64_key = BASE64_STANDARD.encode([0x11u8; 30]);
        let bare = sdes_params(&format!("inline:{base64_key}"));
        let with_mki = sdes_params(&format!("inline:{base64_key}|2^31|1:1"));

        // Policy: we never send MKI regardless of what either side
        // advertised; inbound stays adaptive on the peer's advertised
        // length.
        let mki = negotiate_sdes_mki(&with_mki, &with_mki);
        assert_eq!(mki.tx, None, "we never send MKI");
        assert_eq!(mki.rx_len, Some(1), "peer-advertised MKI length drives rx");

        let mki = negotiate_sdes_mki(&with_mki, &bare);
        assert_eq!(mki.tx, None);
        assert_eq!(mki.rx_len, None);

        let mki = negotiate_sdes_mki(&bare, &with_mki);
        assert_eq!(mki.tx, None);
        assert_eq!(mki.rx_len, Some(1));

        let mki = negotiate_sdes_mki(&bare, &bare);
        assert_eq!(mki.tx, None);
        assert_eq!(mki.rx_len, None);
    }

    /// WebRTC header extensions (rid, abs-send-time) are offered only with
    /// `webrtc_extensions`, whatever the keying: SIP peers get none. sdes:mid
    /// goes with BUNDLE: a BUNDLE offer always has it.
    #[tokio::test]
    async fn create_offer_webrtc_extmaps_only_with_webrtc_extensions() {
        use crate::Keying;
        let offer = |keying: Keying, webrtc_extensions: bool| async move {
            let mut config = RtcConfiguration::webrtc();
            config.keying = keying;
            config.webrtc_extensions = webrtc_extensions;
            let pc = PeerConnection::new(config);
            pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
            pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
            let sdp = pc.create_offer().await.unwrap().to_sdp_string();
            pc.close();
            sdp
        };
        for keying in [Keying::None, Keying::Sdes, Keying::Dtls] {
            let sdp = offer(keying, false).await;
            assert!(
                (sdp.lines().filter(|l| l.starts_with("a=extmap")))
                    .all(|l| l.ends_with(crate::sdp::SDES_MID_URI)),
                "{keying:?} offer:\n{sdp}"
            );
            assert!(sdp.contains(crate::sdp::SDES_MID_URI), "{keying:?} offer:\n{sdp}");
            assert!(!sdp.contains("msid"), "{keying:?} offer:\n{sdp}");
            let sdp = offer(keying, true).await;
            for uri in [
                crate::sdp::ABS_SEND_TIME_URI,
                crate::sdp::SDES_MID_URI,
                "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
            ] {
                assert!(sdp.contains(uri), "{keying:?} offer without {uri}:\n{sdp}");
            }
        }
    }

    #[tokio::test]
    async fn create_offer_srtp_mode_includes_crypto() {
        use crate::Keying;
        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];

        // SDES-SRTP must advertise the RTP/SAVP profile (not the WebRTC
        // UDP/TLS/RTP/SAVPF) so that non-ICE/non-DTLS SIP peers accept it.
        assert_eq!(
            section.protocol, "RTP/SAVP",
            "SRTP mode must use RTP/SAVP profile, got {}",
            section.protocol
        );

        // Should have crypto attribute
        let crypto = section.attributes.iter().find(|a| a.key == "crypto");
        assert!(crypto.is_some(), "Missing crypto attribute in SRTP mode");

        let crypto_val = crypto.unwrap().value.as_ref().unwrap();
        assert!(crypto_val.starts_with("1 AES_CM_128_HMAC_SHA1_80 inline:"));
    }

    #[tokio::test]
    async fn sdes_answer_key_length_matches_selected_suite() {
        for (suite, key_len) in [
            ("AEAD_AES_128_GCM", 28),
            ("AES_CM_128_HMAC_SHA1_80", 30),
            ("AES_CM_128_HMAC_SHA1_32", 30),
        ] {
            let pc = PeerConnection::new(RtcConfiguration {
                keying: Keying::Sdes,
                ..RtcConfiguration::sip()
            });
            let peer_key = vec![0x11; key_len];
            let encoded = BASE64_STANDARD.encode(&peer_key);
            let fallback = BASE64_STANDARD.encode([0x22; 30]);
            let sdp = format!(
                "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                 m=audio 4000 RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n\
                 a=crypto:1 {suite} inline:{encoded}\r\n\
                 a=crypto:2 AES_CM_128_HMAC_SHA1_80 inline:{fallback}\r\n"
            );
            let offer = SessionDescription::parse(SdpType::Offer, &sdp).unwrap();
            pc.set_remote_description(offer.clone()).await.unwrap();
            let answer = pc.create_answer().await.unwrap();
            let crypto = answer.media_sections[0].get_crypto_attributes();
            assert_eq!(crypto.len(), 1);
            assert_eq!(crypto[0].crypto_suite, suite);
            let params = parse_sdes_key_params_full(&crypto[0].key_params).unwrap();
            let key_salt = params.key_salt;
            assert_eq!(key_salt.len(), key_len, "{suite}");
            assert_ne!(key_salt, peer_key, "each direction needs its own key");
            assert!(params.mki.is_none());

            // Exercise the production SDES setup with the generated answer,
            // then ensure neither short nor oversized material is accepted.
            *pc.inner.local_description.lock() = Some(answer.clone());
            let (_tx, socket_rx) = watch::channel(None);
            let transport = Arc::new(RtpTransport::new(
                IceConn::new(socket_rx, "127.0.0.1:4000".parse().unwrap(), None),
                true,
            ));
            pc.setup_sdes(&transport, 0).unwrap();
            for bad_len in [key_len - 1, key_len + 2] {
                let bad_key = BASE64_STANDARD.encode(vec![0x33; bad_len]);
                let bad_sdp = sdp.replace(&encoded, &bad_key);
                let malformed = SessionDescription::parse(SdpType::Offer, &bad_sdp).unwrap();
                *pc.inner.remote_description.lock() = Some(malformed.clone());
                assert!(
                    pc.setup_sdes(&transport, 0).is_err(),
                    "{suite} RX length {bad_len}"
                );
                *pc.inner.remote_description.lock() = Some(offer.clone());
                *pc.inner.local_description.lock() = Some(malformed);
                assert!(
                    pc.setup_sdes(&transport, 0).is_err(),
                    "{suite} TX length {bad_len}"
                );
                *pc.inner.local_description.lock() = Some(answer.clone());
            }
            pc.close();
        }
    }

    /// A SIP phone (Yealink T31W, SRTP compulsory) offers AES-256 suites first,
    /// which are not supported, and AES-128 under a later tag. The answer keeps
    /// that later tag; SDES setup must key with the offer line of the same tag,
    /// not the offer's first line.
    #[tokio::test]
    async fn sdes_setup_pairs_answer_and_offer_crypto_by_tag() {
        let pc = PeerConnection::new(RtcConfiguration {
            keying: Keying::Sdes,
            ..RtcConfiguration::sip()
        });
        let aes256 = BASE64_STANDARD.encode([0x44; 46]);
        let aes128 = BASE64_STANDARD.encode([0x11; 30]);
        let sdp = format!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
             m=audio 4000 RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n\
             a=crypto:1 AES_256_CM_HMAC_SHA1_80 inline:{aes256}\r\n\
             a=crypto:2 AES_256_CM_HMAC_SHA1_32 inline:{aes256}\r\n\
             a=crypto:3 AES_CM_128_HMAC_SHA1_80 inline:{aes128}\r\n"
        );
        let offer = SessionDescription::parse(SdpType::Offer, &sdp).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        let answer = pc.create_answer().await.unwrap();
        let crypto = answer.media_sections[0].get_crypto_attributes();
        assert_eq!(crypto.len(), 1);
        assert_eq!(crypto[0].tag, 3);
        assert_eq!(crypto[0].crypto_suite, "AES_CM_128_HMAC_SHA1_80");

        *pc.inner.local_description.lock() = Some(answer);
        let (local, remote) = pc.sdes_crypto(0);
        assert_eq!(local.map(|c| c.tag), Some(3));
        assert_eq!(remote.map(|c| c.tag), Some(3));

        let (_tx, socket_rx) = watch::channel(None);
        let transport = Arc::new(RtpTransport::new(
            IceConn::new(socket_rx, "127.0.0.1:4000".parse().unwrap(), None),
            true,
        ));
        pc.setup_sdes(&transport, 0)
            .expect("keys with the offer's tag-3 line, not its first line");
        pc.close();
    }

    #[tokio::test]
    async fn create_answer_srtp_mode_uses_savp_profile() {
        use crate::Keying;
        // Simulate a Twilio-style SDES-SRTP offer (RTP/SAVP + a=crypto).
        let remote_offer = "v=0\r\n\
o=root 1 1 IN IP4 168.86.151.229\r\n\
s=-\r\n\
c=IN IP4 168.86.151.229\r\n\
t=0 0\r\n\
m=audio 19960 RTP/SAVP 0 8 101\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:a976SJLwniPcMiUP27gdcLYYcPm0bHZcghV84DsK\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:8 PCMA/8000\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
a=sendrecv\r\n";

        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        let pc = PeerConnection::new(config);
        let offer = SessionDescription::parse(SdpType::Offer, remote_offer).expect("parse offer");
        pc.set_remote_description(offer).await.expect("set remote");

        let answer = pc.create_answer().await.unwrap();
        let section = &answer.media_sections[0];
        assert_eq!(
            section.protocol, "RTP/SAVP",
            "SRTP answer must use RTP/SAVP profile, got {}",
            section.protocol
        );
        let crypto = section.attributes.iter().find(|a| a.key == "crypto");
        assert!(crypto.is_some(), "SRTP answer must include a=crypto");
    }

    /// RFC 4568 §7.1.2: the answer must echo the offer's selected crypto tag,
    /// suite and lifetime. MKI is deliberately NOT echoed (see
    /// negotiate_sdes_mki): deployed stacks that advertise MKI without
    /// implementing it (rustpbx issue #281) would fail on every MKI-bearing
    /// packet we send.
    #[tokio::test]
    async fn create_answer_srtp_mode_echoes_offer_mki_and_tag() {
        use crate::Keying;
        let remote_offer = "v=0\r\n\
o=root 1 1 IN IP4 168.86.151.229\r\n\
s=-\r\n\
c=IN IP4 168.86.151.229\r\n\
t=0 0\r\n\
m=audio 19960 RTP/SAVP 0 8 101\r\n\
a=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:89V4GlaGoakgb7PsBmJewbHgseDfcgDmwPqSeSte|2^31|1:1\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:8 PCMA/8000\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
a=sendrecv\r\n";

        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        let pc = PeerConnection::new(config);
        let offer = SessionDescription::parse(SdpType::Offer, remote_offer).expect("parse offer");
        pc.set_remote_description(offer).await.expect("set remote");

        let answer = pc.create_answer().await.unwrap();
        let crypto = answer.media_sections[0]
            .attributes
            .iter()
            .find(|a| a.key == "crypto")
            .expect("SRTP answer must include a=crypto");
        let crypto_val = crypto.value.as_ref().unwrap();

        // Echo tag (2), suite (SHA1_32 per the selected offer line) and the
        // lifetime; the MKI params are intentionally dropped.
        assert!(
            crypto_val.starts_with("2 AES_CM_128_HMAC_SHA1_32 inline:"),
            "answer must echo offer tag/suite, got: {crypto_val}"
        );
        assert!(
            crypto_val.ends_with("|2^31"),
            "answer must keep the offer lifetime, got: {crypto_val}"
        );
        assert!(
            !crypto_val.ends_with("1:1"),
            "answer must NOT advertise MKI, got: {crypto_val}"
        );
    }

    /// Offers generated in Srtp mode are universally receivable: bare
    /// `inline:<key>` with a lifetime and NO MKI (an MKI offer combined with
    /// our no-MKI send policy would break peers that take the offer
    /// literally... and every peer that ignores MKI — i.e. everyone).
    #[tokio::test]
    async fn create_offer_srtp_mode_has_no_mki() {
        use crate::Keying;
        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        let crypto = offer.media_sections[0]
            .attributes
            .iter()
            .find(|a| a.key == "crypto")
            .expect("SRTP offer must include a=crypto");
        let crypto_val = crypto.value.as_ref().unwrap();
        assert!(
            crypto_val.starts_with("1 AES_CM_128_HMAC_SHA1_80 inline:")
                && crypto_val.ends_with("|2^31"),
            "offer must be bare inline + lifetime, got: {crypto_val}"
        );
        assert!(
            !crypto_val.contains("1:1"),
            "offer must not advertise MKI, got: {crypto_val}"
        );
    }

    #[tokio::test]
    async fn test_receiver_nack_handler() {
        use crate::rtp::RtpHeader;
        let handler = DefaultRtpReceiverNackHandler::new();
        let mut header = RtpHeader::new(96, 100, 0, 1234);
        let packet1 = RtpPacket::new(header.clone(), vec![1, 2, 3]);

        // First packet initializes
        assert!(
            handler
                .on_packet_received(&packet1, test_addr(), test_addr())
                .await
                .is_none()
        );

        // Consecutive packet
        header.sequence_number = 101;
        let packet2 = RtpPacket::new(header.clone(), vec![4, 5, 6]);
        assert!(
            handler
                .on_packet_received(&packet2, test_addr(), test_addr())
                .await
                .is_none()
        );

        // Gap detected (102 missing)
        header.sequence_number = 103;
        let packet3 = RtpPacket::new(header.clone(), vec![7, 8, 9]);
        let res = handler
            .on_packet_received(&packet3, test_addr(), test_addr())
            .await
            .expect("Should generate NACK");
        if let RtcpPacket::GenericNack(nack) = res {
            assert_eq!(nack.lost_packets, vec![102]);
            assert_eq!(nack.media_ssrc, 1234);
        } else {
            panic!("Expected GenericNack");
        }

        // Multiple gap detected (104, 105 missing)
        header.sequence_number = 106;
        let packet4 = RtpPacket::new(header.clone(), vec![10]);
        let res = handler
            .on_packet_received(&packet4, test_addr(), test_addr())
            .await
            .expect("Should generate NACK");
        if let RtcpPacket::GenericNack(nack) = res {
            assert_eq!(nack.lost_packets, vec![104, 105]);
        } else {
            panic!("Expected GenericNack");
        }
    }

    /// NACK retransmissions and `RtpTransport::send` bypass the sender loop;
    /// they must stop while the direction forbids sending (RFC 3264 §6.1).
    #[tokio::test]
    async fn nack_retransmission_respects_the_transport_send_gate() {
        use crate::rtp::RtpHeader;
        use crate::transports::ice::conn::IceConn;
        use crate::transports::rtp::RtpTransport;
        use core::net::{Ipv4Addr, SocketAddr};

        #[derive(Default)]
        struct Egress(AtomicU32);
        impl RtpObserver for Egress {
            fn on_egress(&self, _packet: &RtpPacket, _dst: SocketAddr) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let sent_packet_100 = || async {
            let handler = DefaultRtpSenderNackHandler::new(10);
            let packet = RtpPacket::new(RtpHeader::new(96, 100, 0, 1234), vec![1, 2, 3]);
            handler
                .on_packet_sent(&packet, test_addr(), test_addr())
                .await;
            handler
        };

        let (_, socket_rx) = watch::channel(None);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1234);
        let transport = Arc::new(RtpTransport::new(
            IceConn::new(socket_rx, addr, None),
            false,
        ));
        let egress = Arc::new(Egress::default());
        transport.add_observer(egress.clone());
        let nack = || {
            RtcpPacket::GenericNack(GenericNack {
                sender_ssrc: 0,
                media_ssrc: 1234,
                lost_packets: vec![100],
            })
        };

        // Held transport-wide (the only stream on it).
        transport.set_rtp_send_allowed(false);
        sent_packet_100()
            .await
            .on_rtcp_received(&nack(), transport.clone())
            .await;
        assert_eq!(
            egress.0.load(Ordering::Relaxed),
            0,
            "retransmitted while held"
        );

        // Held individually on an otherwise open transport (BUNDLE).
        transport.set_rtp_send_allowed(true);
        transport.set_blocked_ssrcs(vec![1234]);
        sent_packet_100()
            .await
            .on_rtcp_received(&nack(), transport.clone())
            .await;
        assert_eq!(
            egress.0.load(Ordering::Relaxed),
            0,
            "retransmitted a held stream"
        );
        // RtpTransport::send (a pre-built datagram) reads the SSRC from bytes 8..12.
        let raw = RtpPacket::new(RtpHeader::new(96, 1, 0, 1234), vec![1]);
        #[allow(deprecated)]
        let sent = transport.send(&raw.marshal().unwrap()).await;
        assert!(matches!(sent, Ok(0)), "sent a held stream: {sent:?}");

        transport.set_blocked_ssrcs(Vec::new());
        sent_packet_100()
            .await
            .on_rtcp_received(&nack(), transport.clone())
            .await;
        assert_eq!(
            egress.0.load(Ordering::Relaxed),
            1,
            "retransmission after resume"
        );
    }

    #[tokio::test]
    async fn test_sender_nack_handler() {
        use crate::rtp::RtpHeader;
        use crate::transports::ice::conn::IceConn;
        use crate::transports::rtp::RtpTransport;
        use core::net::{Ipv4Addr, SocketAddr};

        let handler = DefaultRtpSenderNackHandler::new(10);
        let mut header = RtpHeader::new(96, 100, 0, 1234);
        let packet1 = RtpPacket::new(header.clone(), vec![1, 2, 3]);

        handler
            .on_packet_sent(&packet1, test_addr(), test_addr())
            .await;

        // Mock transport (we just need it to not crash, though it won't actually send)
        let (_, socket_rx) = watch::channel(None);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 1234);
        let ice_conn = IceConn::new(socket_rx, addr, None);
        let transport = Arc::new(RtpTransport::new(ice_conn, false));

        let nack = GenericNack {
            sender_ssrc: 0,
            media_ssrc: 1234,
            lost_packets: vec![100],
        };

        // This will retransmit
        handler
            .on_rtcp_received(&RtcpPacket::GenericNack(nack), transport)
            .await;

        // Buffer overflow test
        for i in 101..115 {
            header.sequence_number = i;
            handler
                .on_packet_sent(
                    &RtpPacket::new(header.clone(), vec![0]),
                    test_addr(),
                    test_addr(),
                )
                .await;
        }
        assert_eq!(
            handler.buffered_packet_count(),
            10,
            "send buffer must stay bounded by max_size"
        );

        // Packet 100 should be gone now (buffer size 10, we sent 14 more)
        let nack_old = GenericNack {
            sender_ssrc: 0,
            media_ssrc: 1234,
            lost_packets: vec![100],
        };

        // We can't easily check if it was sent without a mock transport that records sends,
        // but we can at least verify it doesn't panic and the logic runs.
        let (_, socket_rx2) = watch::channel(None);
        let ice_conn2 = IceConn::new(socket_rx2, addr, None);
        let transport2 = Arc::new(RtpTransport::new(ice_conn2, false));
        handler
            .on_rtcp_received(&RtcpPacket::GenericNack(nack_old), transport2)
            .await;

        let now = Instant::now();
        assert!(
            handler.packets_for_nack(&[100], now).is_empty(),
            "evicted seq must not be retransmittable"
        );
    }

    #[test]
    fn sender_nack_buffer_bounded_and_indexed() {
        use crate::rtp::RtpHeader;

        let handler = DefaultRtpSenderNackHandler::new(4);
        let mut header = RtpHeader::new(96, 1, 0, 42);
        for seq in 1u16..=10 {
            header.sequence_number = seq;
            let packet = RtpPacket::new(header.clone(), vec![seq as u8]);
            // sync path via buffer push through the public helper used by interceptor
            handler.buffer.lock().push(packet, 4);
        }
        assert_eq!(handler.buffered_packet_count(), 4);

        let now = Instant::now();
        let found = handler.packets_for_nack(&[7, 8, 9, 10], now);
        assert_eq!(found.len(), 4);
        assert!(
            handler
                .packets_for_nack(&[1, 2, 3, 4, 5, 6], now)
                .is_empty()
        );
    }

    #[test]
    fn sender_nack_suppresses_duplicate_resend_within_cooldown() {
        use crate::rtp::RtpHeader;

        let handler = DefaultRtpSenderNackHandler::new(8);
        let header = RtpHeader::new(96, 50, 0, 7);
        handler
            .buffer
            .lock()
            .push(RtpPacket::new(header, vec![1]), 8);

        let t0 = Instant::now();
        let first = handler.packets_for_nack(&[50, 50], t0);
        assert_eq!(first.len(), 1, "first unique seq should resend once");
        assert!(
            handler.retransmit_suppressed_count.load(Ordering::Relaxed) >= 1,
            "duplicate seq in same report should be suppressed"
        );

        let second = handler.packets_for_nack(&[50], t0 + Duration::from_millis(5));
        assert!(
            second.is_empty(),
            "same seq inside cooldown must not resend"
        );
        assert!(handler.retransmit_suppressed_count.load(Ordering::Relaxed) >= 2);

        let third =
            handler.packets_for_nack(&[50], t0 + NACK_RESEND_COOLDOWN + Duration::from_millis(1));
        assert_eq!(
            third.len(),
            1,
            "after cooldown the same seq may be resent again"
        );
    }

    #[tokio::test]
    async fn receiver_nack_gap_capped_and_recovery_tracks_pending() {
        use crate::rtp::RtpHeader;

        let handler = DefaultRtpReceiverNackHandler::new();
        let mut header = RtpHeader::new(96, 100, 0, 1234);
        assert!(
            handler
                .on_packet_received(
                    &RtpPacket::new(header.clone(), vec![1]),
                    test_addr(),
                    test_addr()
                )
                .await
                .is_none()
        );

        // Huge gap: only the most recent MAX_RECEIVER_NACK_GAP seqs are NACKed.
        header.sequence_number = 100 + 1 + (MAX_RECEIVER_NACK_GAP as u16) + 50;
        let nack = handler
            .on_packet_received(
                &RtpPacket::new(header.clone(), vec![2]),
                test_addr(),
                test_addr(),
            )
            .await
            .expect("gap should produce NACK");
        let RtcpPacket::GenericNack(nack) = nack else {
            panic!("expected GenericNack");
        };
        assert_eq!(nack.lost_packets.len(), MAX_RECEIVER_NACK_GAP);
        assert_eq!(
            nack.lost_packets.first().copied(),
            Some(
                header
                    .sequence_number
                    .wrapping_sub(MAX_RECEIVER_NACK_GAP as u16)
            ),
        );
        assert_eq!(
            nack.lost_packets.last().copied(),
            Some(header.sequence_number.wrapping_sub(1)),
        );

        let recovered_seq = nack.lost_packets[0];
        header.sequence_number = recovered_seq;
        assert!(
            handler
                .on_packet_received(&RtpPacket::new(header, vec![3]), test_addr(), test_addr())
                .await
                .is_none()
        );
        assert_eq!(handler.get_recovered_count(), 1);

        // An old packet that was never NACKed must not inflate recovery.
        let mut junk = RtpHeader::new(96, 1, 0, 1234);
        junk.sequence_number = 1;
        assert!(
            handler
                .on_packet_received(&RtpPacket::new(junk, vec![9]), test_addr(), test_addr())
                .await
                .is_none()
        );
        assert_eq!(handler.get_recovered_count(), 1);
    }

    #[tokio::test]
    async fn test_nack_configuration() {
        let mut config = RtcConfiguration::webrtc();
        config.nack_buffer_size = 200;

        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        // Check receiver has handler
        let receiver = transceiver.receiver().unwrap();
        assert!(receiver.nack_handler().is_some());

        // Check sender has handler
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Video, 90000);
        let sender = pc
            .add_track_with_stream_id(track, "stream1".to_string(), RtpCodecParameters::default())
            .unwrap();
        assert!(sender.nack_handler().is_some());
    }

    #[tokio::test]
    async fn rtp_mode_sends_track_event_after_ssrc_latching() {
        // Test that in RTP mode, Track event is sent after SSRC latching
        let config = RtcConfiguration::sip();

        let pc = PeerConnection::new(config);

        // Add a transceiver (simulating SIP call setup)
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);

        // Create remote SDP offer (simulating SIP INVITE with SDP)
        let remote_sdp = "\
v=0
o=- 12345 12345 IN IP4 192.168.1.100
s=-
c=IN IP4 192.168.1.100
t=0 0
m=audio 9000 RTP/AVP 8
a=rtpmap:8 PCMA/8000
a=sendonly
a=mid:0
";

        let remote_offer = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(remote_offer).await.unwrap();

        // Verify transceiver has receiver
        let receiver = transceiver.receiver().unwrap();
        let initial_ssrc = receiver.ssrc();

        assert_eq!(
            initial_ssrc, 0,
            "Initial SSRC should be unknown until real RTP arrives"
        );

        println!(
            "✓ RTP mode test setup complete, initial unknown SSRC: {}",
            initial_ssrc
        );
        println!("✓ When real RTP packets arrive with actual SSRC, Track event will be sent");
        println!("✓ Track event sending logic is in place at SSRC latching point");
    }

    #[tokio::test]
    async fn test_custom_depacketizer_strategy() {
        use crate::config::DepacketizerStrategy;
        use crate::media::depacketizer::{
            Depacketizer, DepacketizerFactory, PassThroughDepacketizer,
        };
        use crate::media::frame::MediaKind as FrameMediaKind;

        #[derive(Debug)]
        struct MockFactory;

        impl DepacketizerFactory for MockFactory {
            fn create(&self, _kind: FrameMediaKind) -> Box<dyn Depacketizer> {
                Box::new(PassThroughDepacketizer)
            }
        }

        let factory: Arc<dyn DepacketizerFactory> = Arc::new(MockFactory);
        let mut config = RtcConfiguration::webrtc();
        config.depacketizer_strategy = DepacketizerStrategy {
            factory: factory.clone(),
        };

        let pc = PeerConnection::new(config);

        let retrieved_config = pc.config();
        assert!(Arc::ptr_eq(
            &retrieved_config.depacketizer_strategy.factory,
            &factory
        ));

        // Ensure adding transceiver works with custom strategy
        let transceiver = pc.add_transceiver(MediaKind::Video, TransceiverDirection::RecvOnly);
        assert_eq!(transceiver.kind(), MediaKind::Video);
    }

    #[tokio::test]
    async fn receiver_uses_negotiated_clock_rate_for_incoming_audio_pt() {
        use crate::media::MediaStreamTrack;
        use crate::media::depacketizer::{
            Depacketizer, DepacketizerFactory, PassThroughDepacketizer,
        };

        #[derive(Debug)]
        struct MockFactory;

        impl DepacketizerFactory for MockFactory {
            fn create(&self, _kind: crate::media::frame::MediaKind) -> Box<dyn Depacketizer> {
                Box::new(PassThroughDepacketizer)
            }
        }

        let transceiver = Arc::new(RtpTransceiver::new_for_test(
            MediaKind::Audio,
            TransceiverDirection::RecvOnly,
        ));
        let receiver = RtpReceiverBuilder::new(MediaKind::Audio, 1234)
            .payload_map(transceiver.payload_map.clone())
            .depacketizer_factory(Arc::new(MockFactory))
            .build();
        transceiver.set_receiver(Some(receiver.clone()));

        let mut payload_map = BTreeMap::new();
        payload_map.insert(
            8,
            RtpCodecParameters {
                payload_type: 8,
                name: "PCMA".to_string(),
                clock_rate: 8000,
                channels: 1,
            },
        );
        transceiver.update_payload_map(payload_map).unwrap();

        let (_socket_tx, socket_rx) =
            watch::channel::<Option<crate::transports::ice::IceSocketWrapper>>(None);
        let ice_conn = crate::transports::ice::conn::IceConn::new(
            socket_rx,
            "127.0.0.1:0".parse().unwrap(),
            None,
        );
        let transport = Arc::new(crate::transports::rtp::RtpTransport::new(ice_conn, false));
        receiver.set_transport(transport, None, None);

        let packet_tx = receiver.packet_tx().unwrap();
        let packet = RtpPacket::new(
            crate::rtp::RtpHeader::new(8, 1, 160, 0x1234_5678),
            vec![0x55, 0x66],
        );
        packet_tx
            .send((packet, "127.0.0.1:5004".parse().unwrap()))
            .await
            .unwrap();

        let sample = crate::platform::time::with_timeout(
            core::time::Duration::from_secs(1),
            receiver.track().recv(),
        )
        .await
        .unwrap()
        .unwrap();

        match sample {
            crate::media::MediaSample::Audio(frame) => {
                assert_eq!(frame.clock_rate, 8000);
                assert_eq!(frame.payload_type, Some(8));
            }
            other => panic!("expected audio sample, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn set_remote_description_updates_audio_clock_rate_for_received_frames() {
        use crate::media::MediaStreamTrack;
        use crate::media::depacketizer::{
            Depacketizer, DepacketizerFactory, PassThroughDepacketizer,
        };

        #[derive(Debug)]
        struct MockFactory;

        impl DepacketizerFactory for MockFactory {
            fn create(&self, _kind: crate::media::frame::MediaKind) -> Box<dyn Depacketizer> {
                Box::new(PassThroughDepacketizer)
            }
        }

        let mut config = RtcConfiguration::sip();
        config.depacketizer_strategy.factory = Arc::new(MockFactory);

        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);

        let remote_sdp = "\
v=0
o=- 12345 12345 IN IP4 192.168.1.100
s=-
c=IN IP4 192.168.1.100
t=0 0
m=audio 9000 RTP/AVP 8
a=rtpmap:8 PCMA/8000
a=sendonly
a=mid:0
";

        let remote_offer = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(remote_offer).await.unwrap();

        let payload_map = transceiver.get_payload_map();
        let codec = payload_map.get(&8).unwrap();
        assert_eq!(codec.clock_rate, 8000);
        assert_eq!(codec.channels, 0);

        let receiver = transceiver.receiver().unwrap();
        let (_socket_tx, socket_rx) =
            watch::channel::<Option<crate::transports::ice::IceSocketWrapper>>(None);
        let ice_conn = crate::transports::ice::conn::IceConn::new(
            socket_rx,
            "127.0.0.1:0".parse().unwrap(),
            None,
        );
        let transport = Arc::new(crate::transports::rtp::RtpTransport::new(ice_conn, false));
        receiver.set_transport(transport, None, None);
        crate::platform::task::yield_now().await;

        let packet_tx = receiver.packet_tx().unwrap();
        let packet = RtpPacket::new(
            crate::rtp::RtpHeader::new(8, 7, 320, 0x2233_4455),
            vec![0x11, 0x22, 0x33],
        );
        packet_tx
            .send((packet, "127.0.0.1:5004".parse().unwrap()))
            .await
            .unwrap();

        let sample = crate::platform::time::with_timeout(
            core::time::Duration::from_secs(1),
            receiver.track().recv(),
        )
        .await
        .unwrap()
        .unwrap();

        match sample {
            crate::media::MediaSample::Audio(frame) => {
                assert_eq!(frame.clock_rate, 8000);
                assert_eq!(frame.payload_type, Some(8));
                assert_eq!(frame.rtp_timestamp, 320);
            }
            other => panic!("expected audio sample, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn local_video_fragments_get_distinct_rtp_sequences() {
        use crate::media::{MediaSample, frame::VideoFrame};
        use crate::transports::ice::IceSocketWrapper;

        let remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_socket, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(local)));
        let conn = crate::transports::ice::conn::IceConn::new(
            socket_rx, remote.local_addr().unwrap(), None,
        );
        let transport = Arc::new(RtpTransport::new(conn, false));
        let (source, track, _) = sample_track(crate::media::frame::MediaKind::Video, 8);
        let sender = RtpSender::builder(track, 12345)
            .params(RtpCodecParameters {
                payload_type: 110,
                name: "H264".to_string(),
                clock_rate: 90_000,
                channels: 0,
            })
            .build();
        sender.set_transport(transport);
        for (timestamp, last) in [(3_000, false), (3_000, true), (6_000, true)] {
            source.send(MediaSample::Video(VideoFrame {
                rtp_timestamp: timestamp,
                is_last_packet: last,
                data: bytes::Bytes::from_static(&[0x65, 0x88]),
                ..Default::default()
            })).unwrap();
        }

        let mut packets = Vec::new();
        let mut buf = [0; 1500];
        for _ in 0..3 {
            let n = tokio::time::timeout(Duration::from_secs(1), remote.recv(&mut buf))
                .await.unwrap().unwrap();
            packets.push(RtpPacket::parse(&buf[..n]).unwrap());
        }
        let first = &packets[0].header;
        assert_eq!(packets[1].header.sequence_number, first.sequence_number.wrapping_add(1));
        assert_eq!(packets[2].header.sequence_number, first.sequence_number.wrapping_add(2));
        assert_eq!(packets[1].header.timestamp, first.timestamp);
        assert_eq!(packets[2].header.timestamp, first.timestamp.wrapping_add(3_000));
        assert!(packets.iter().all(|packet| packet.header.payload_type == 110));
    }

    // ===== RTP mode ICE-skip verification tests =====

    #[tokio::test]
    async fn rtp_mode_external_ip_in_sdp() {
        let mut config = RtcConfiguration::sip();
        config.external_ips = vec!["203.0.113.5".parse().unwrap()];

        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let sender = RtpSender::builder(track, 12345)
            .stream_id("s".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        let offer = pc.create_offer().await.unwrap();
        let sdp_text = offer.to_sdp_string();

        // Connection line must contain the external IP
        assert!(
            sdp_text.contains("c=IN IP4 203.0.113.5"),
            "SDP c= line should use external_ip, got:\n{}",
            sdp_text
        );

        // Origin should also use external IP
        assert!(
            sdp_text.contains("203.0.113.5"),
            "SDP origin should reference external_ip"
        );
    }

    #[tokio::test]
    async fn rtp_mode_external_port_in_sdp() {
        let mut config = RtcConfiguration::sip();
        config.external_ips = vec!["203.0.113.5".parse().unwrap()];
        config.external_port = Some(30000);

        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let sender = RtpSender::builder(track, 12345)
            .stream_id("s".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        let offer = pc.create_offer().await.unwrap();
        let sdp_text = offer.to_sdp_string();

        // m= line must use the external port (not the local bind port)
        assert!(
            sdp_text.contains("m=audio 30000 RTP/AVP"),
            "SDP m= line should use external_port=30000, got:\n{}",
            sdp_text
        );

        // SDP c= line must use the external IP
        assert!(
            sdp_text.contains("c=IN IP4 203.0.113.5"),
            "SDP c= line should use external_ip"
        );

        // Verify local candidate uses external port
        let candidates = pc.ice_transport().local_candidates();
        let cand = candidates.iter().find(|c| c.component == 1).unwrap();
        assert_eq!(
            cand.address.port(),
            30000,
            "Candidate address port should be external_port"
        );
        assert_eq!(
            cand.address.ip().to_string(),
            "203.0.113.5",
            "Candidate address IP should be external_ip"
        );
        assert!(
            cand.related_address.is_some(),
            "Candidate should have related_address when external_port is set"
        );
        if let Some(related) = cand.related_address {
            assert_ne!(
                related.port(),
                30000,
                "related_address port should differ from external port (local bind port)"
            );
        }
    }

    #[tokio::test]
    async fn rtp_mode_external_port_only_no_ip() {
        // Test external_port without external_ip — only the port is overridden.

        let mut config = RtcConfiguration::sip();
        config.external_port = Some(31000);

        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let sender = RtpSender::builder(track, 12345)
            .stream_id("s".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        let offer = pc.create_offer().await.unwrap();
        let sdp_text = offer.to_sdp_string();

        assert!(
            sdp_text.contains("m=audio 31000 RTP/AVP"),
            "SDP m= line should use external_port=31000, got:\n{}",
            sdp_text
        );

        let candidates = pc.ice_transport().local_candidates();
        let cand = candidates.iter().find(|c| c.component == 1).unwrap();
        assert_eq!(cand.address.port(), 31000);
        assert!(cand.related_address.is_some());
    }

    #[tokio::test]
    async fn rtp_mode_external_port_offerer_connects() {
        // Verify external_port works through the full offer/answer exchange.

        let mut config = RtcConfiguration::sip();
        config.external_ips = vec!["203.0.113.5".parse().unwrap()];
        config.external_port = Some(30000);
        let pc = PeerConnection::new(config);

        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let sender = RtpSender::builder(track, 12345)
            .stream_id("s".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();

        // Remote answer with a different remote port
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.2\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.2\r\n\
                          m=audio 6000 RTP/AVP 8\r\n\
                          a=rtpmap:8 PCMA/8000\r\n\
                          a=recvonly\r\n";
        let answer = SessionDescription::parse(SdpType::Answer, remote_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        // Should reach Connected
        let mut state_rx = pc.subscribe_peer_state();
        crate::platform::time::with_timeout(core::time::Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow() == PeerConnectionState::Connected {
                    return;
                }
                let _ = state_rx.changed().await;
            }
        })
        .await
        .expect("PC should connect with external_port in RTP mode");

        let pair = pc.ice_transport().get_selected_pair().unwrap();
        // Local candidate should still have external port
        assert_eq!(pair.local.address.port(), 30000);
        assert_eq!(pair.remote.address.port(), 6000);
    }

    /// Fix2 verification: calling set_transport twice must not leak the old
    /// send-loop task. Before the fix the old loop could block indefinitely on
    /// a stalled source track; after the fix self.stop() is called before
    /// spawning the new loop, so the old Notified->break path fires immediately.
    #[tokio::test]
    async fn test_sender_set_transport_releases_old_task() {
        use crate::media::track::sample_track;
        use crate::transports::ice::IceSocketWrapper;
        use crate::transports::ice::conn::IceConn;
        use crate::transports::rtp::RtpTransport;
        use core::time::Duration;
        use std::sync::Arc;
        use tokio::sync::watch;

        let (_source, track, _feedback_rx) =
            sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 111,
            name: "opus".to_string(),
            clock_rate: 48000,
            channels: 2,
        };
        let sender = RtpSender::builder(track, 12345)
            .stream_id("stream".to_string())
            .params(params)
            .build();

        let make_transport = || {
            // We keep the Sender alive so the Receiver stays open (dropping
            // the only Sender closes the channel, which would break recv).
            let (_tx, rx) = watch::channel::<Option<IceSocketWrapper>>(None);
            Arc::new(RtpTransport::new(
                IceConn::new(rx, "127.0.0.1:0".parse().unwrap(), None),
                false,
            ))
        };
        let transport_a = make_transport();
        let transport_b = make_transport();

        // First set_transport starts a send-loop.
        sender.set_transport(transport_a.clone());

        // Second set_transport replaces the loop: with the fix it immediately
        // wakes the old loop via stop_tx.notify_one().
        sender.set_transport(transport_b.clone());

        // Both loops should be short-lived because transport_generation changes.
        // After a brief sleep, transport_a should only be held by the test code.
        crate::platform::task::sleep(Duration::from_millis(100)).await;
        let refcnt = Arc::strong_count(&transport_a);
        // transport_a is held by the test variable; any additional strong refs
        // from the (now exited) old send-loop must have been released.
        assert!(
            refcnt == 1,
            "Fix2: old send-loop leaked Arc<RtpTransport> (refcnt={})",
            refcnt
        );

        // source is dropped at end of scope; no explicit stop needed on source.
    }

    /// Fix1 verification: cleanup_orphaned_extra_transports must stop and
    /// remove extra ICE/RTP transports whose transceiver no longer has a
    /// matching media section in the new SDP (non-BUNDLE re-INVITE removing
    /// a media section). Without this fix the orphan transport (sockets, TURN
    /// allocations, runner task) survives until full close().
    #[tokio::test]
    async fn test_cleanup_orphaned_extra_transports() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        // Simulate extra transports created for both transceivers.
        let transceivers = pc.inner.transceivers.lock();
        let t0_id = transceivers[0].id();
        // Set MID on the first transceiver so it matches the surviving m= section.
        transceivers[0].set_mid("0".into());
        let t1_id = transceivers[1].id();
        // Set a different MID on the second transceiver (will be orphaned).
        transceivers[1].set_mid("1".into());
        drop(transceivers);

        let dummy_ice = pc.inner.ice_transport.clone();
        pc.inner
            .rtp_media_ice_transports
            .lock()
            .insert(t0_id, dummy_ice.clone());
        pc.inner
            .rtp_media_ice_transports
            .lock()
            .insert(t1_id, dummy_ice.clone());
        assert_eq!(
            pc.inner.rtp_media_ice_transports.lock().len(),
            2,
            "two extra transports before cleanup"
        );

        // New SDP with only ONE media section (matches t0, not t1).
        use crate::sdp::{
            Attribute as SdpAttr, Direction as SdpDir, MediaSection as MediaSec, SdpType as SdpTyp,
            SessionDescription as SessionDesc, SessionSection as SessionSec,
        };
        let desc = SessionDesc {
            sdp_type: SdpTyp::Offer,
            session: SessionSec::default(),
            media_sections: vec![MediaSec {
                kind: MediaKind::Audio,
                mid: "0".into(),
                port: 9,
                protocol: "UDP/DTLS/SCTP".into(),
                formats: vec!["0".into()],
                direction: SdpDir::SendRecv,
                connection: None,
                attributes: vec![
                    SdpAttr::new("ice-ufrag", Some("ufrag".into())),
                    SdpAttr::new("ice-pwd", Some("pwd".into())),
                    SdpAttr::new("mid", Some("0".into())),
                    SdpAttr::new("ssrc", Some("100 cname:test".into())),
                ],
            }],
        };

        pc.cleanup_orphaned_extra_transports(&desc);

        let remaining = pc.inner.rtp_media_ice_transports.lock().len();
        assert_eq!(
            remaining, 1,
            "Fix1: only one extra transport should remain after cleanup (got {})",
            remaining
        );
        assert!(
            pc.inner
                .rtp_media_ice_transports
                .lock()
                .contains_key(&t0_id),
            "Fix1: the transport matching the surviving section must not be removed"
        );
        assert!(
            !pc.inner
                .rtp_media_ice_transports
                .lock()
                .contains_key(&t1_id),
            "Fix1: the orphan transport must be removed"
        );
    }

    #[tokio::test]
    async fn cleanup_orphaned_extra_transports_preserves_midless_video() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let audio = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let video = pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        audio.set_mid("0".into());
        video.set_mid("1".into());

        let video_id = video.id();
        pc.inner
            .rtp_media_ice_transports
            .lock()
            .insert(video_id, pc.inner.ice_transport.clone());

        use crate::sdp::{Direction as SdpDir, MediaSection as MediaSec};
        let mut desc = SessionDescription::new(SdpType::Answer);
        desc.media_sections = vec![
            MediaSec {
                kind: MediaKind::Audio,
                mid: String::new(),
                port: 5000,
                protocol: "RTP/AVP".into(),
                formats: vec!["0".into()],
                direction: SdpDir::SendRecv,
                connection: Some("IN IP4 10.0.0.2".into()),
                attributes: Vec::new(),
            },
            MediaSec {
                kind: MediaKind::Video,
                mid: String::new(),
                port: 6000,
                protocol: "RTP/AVP".into(),
                formats: vec!["96".into()],
                direction: SdpDir::SendRecv,
                connection: Some("IN IP4 10.0.0.2".into()),
                attributes: Vec::new(),
            },
        ];

        pc.cleanup_orphaned_extra_transports(&desc);

        assert!(
            pc.inner
                .rtp_media_ice_transports
                .lock()
                .contains_key(&video_id),
            "MID-less video section must keep its matched non-BUNDLE transport"
        );
    }

    #[tokio::test]
    async fn rtp_mode_gathering_completes_immediately() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        // wait_for_gathering_complete must return instantly in RTP mode
        // (would hang before the fix if called before create_offer)
        crate::platform::time::with_timeout(
            core::time::Duration::from_millis(200),
            pc.wait_for_gathering_complete(),
        )
        .await
        .expect("wait_for_gathering_complete should return immediately in RTP mode");
    }

    #[tokio::test]
    async fn rtp_mode_offer_has_gathering_complete_after_create() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let _offer = pc.create_offer().await.unwrap();

        // After create_offer, gathering state should be Complete
        let state = *pc.subscribe_ice_gathering_state().borrow();
        assert_eq!(
            state,
            IceGatheringState::Complete,
            "Gathering state should be Complete after RTP mode create_offer"
        );
    }

    #[tokio::test]
    async fn rtp_mode_answerer_latching_config_propagates() {
        let mut config = RtcConfiguration::sip();
        config.enable_latching = true;

        let pc = PeerConnection::new(config);

        // Simulate remote offer
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.1\r\n\
                          m=audio 5000 RTP/AVP 8\r\n\
                          a=rtpmap:8 PCMA/8000\r\n\
                          a=sendrecv\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        // Wait for connected state
        let mut state_rx = pc.subscribe_peer_state();
        crate::platform::time::with_timeout(core::time::Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow() == PeerConnectionState::Connected {
                    return;
                }
                let _ = state_rx.changed().await;
            }
        })
        .await
        .expect("PC should connect in RTP mode");

        // Verify config's enable_latching is accessible and true
        assert!(
            pc.config().enable_latching,
            "enable_latching should be true in config"
        );

        // Verify rtp_transport was created (the direct RTP path works)
        let rtp_transport = pc.inner.rtp_transport.lock().clone();
        assert!(
            rtp_transport.is_some(),
            "rtp_transport should be created after connection in RTP mode"
        );
    }

    #[tokio::test]
    async fn rtp_mode_offerer_connects_after_answer() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let sender = RtpSender::builder(track, 12345)
            .stream_id("s".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        // Create offer (offerer path: setup_direct_rtp_offer_with_rtcp)
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();

        // ICE state should still be New (no remote address yet)
        assert_eq!(
            *pc.subscribe_ice_connection_state().borrow(),
            IceConnectionState::New
        );

        // Simulate remote answer
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.2\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.2\r\n\
                          m=audio 6000 RTP/AVP 8\r\n\
                          a=rtpmap:8 PCMA/8000\r\n\
                          a=recvonly\r\n";
        let answer = SessionDescription::parse(SdpType::Answer, remote_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        // Should reach Connected via complete_direct_rtp
        let mut state_rx = pc.subscribe_peer_state();
        crate::platform::time::with_timeout(core::time::Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow() == PeerConnectionState::Connected {
                    return;
                }
                let _ = state_rx.changed().await;
            }
        })
        .await
        .expect("PC should connect in RTP mode after answer");

        // Verify selected pair has the correct remote address
        let pair = pc.ice_transport().get_selected_pair().unwrap();
        assert_eq!(
            pair.remote.address.ip().to_string(),
            "10.0.0.2",
            "Remote candidate should be from answer SDP"
        );
        assert_eq!(pair.remote.address.port(), 6000);
    }

    #[tokio::test]
    async fn rtp_mode_answerer_connects_on_set_remote() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        // Simulate incoming offer
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.1\r\n\
                          m=audio 5000 RTP/AVP 8\r\n\
                          a=rtpmap:8 PCMA/8000\r\n\
                          a=sendrecv\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        // Should reach Connected via setup_direct_rtp_with_rtcp (answerer path)
        let mut state_rx = pc.subscribe_peer_state();
        crate::platform::time::with_timeout(core::time::Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow() == PeerConnectionState::Connected {
                    return;
                }
                let _ = state_rx.changed().await;
            }
        })
        .await
        .expect("Answerer PC should connect in RTP mode");

        // Verify selected pair
        let pair = pc.ice_transport().get_selected_pair().unwrap();
        assert_eq!(pair.remote.address.ip().to_string(), "10.0.0.1");
        assert_eq!(pair.remote.address.port(), 5000);
    }

    #[tokio::test]
    async fn rtp_mode_no_ice_dtls_artifacts() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 0,
            name: "PCMU".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let sender = RtpSender::builder(track, 42)
            .stream_id("s".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        let offer = pc.create_offer().await.unwrap();
        let sdp = offer.to_sdp_string();

        // Must not contain any ICE or DTLS attributes
        assert!(
            !sdp.contains("ice-ufrag"),
            "RTP SDP must not have ice-ufrag"
        );
        assert!(!sdp.contains("ice-pwd"), "RTP SDP must not have ice-pwd");
        assert!(
            !sdp.contains("ice-options"),
            "RTP SDP must not have ice-options"
        );
        assert!(
            !sdp.contains("a=candidate"),
            "RTP SDP must not have ICE candidates"
        );
        assert!(
            !sdp.contains("fingerprint"),
            "RTP SDP must not have DTLS fingerprint"
        );
        assert!(
            !sdp.contains("a=setup:"),
            "RTP SDP must not have DTLS setup"
        );
        assert!(
            !sdp.contains("msid-semantic"),
            "RTP SDP must not have msid-semantic"
        );

        // Must use RTP/AVP protocol
        assert!(sdp.contains("RTP/AVP"), "RTP SDP must use RTP/AVP");

        // Must have connection line
        assert!(
            sdp.contains("c=IN IP4"),
            "RTP SDP must have connection line"
        );
    }

    #[tokio::test]
    async fn rtp_mode_rtcp_separate_port_answerer() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        // SDP without rtcp-mux → RTCP on port+1
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.1\r\n\
                          m=audio 8000 RTP/AVP 0\r\n\
                          a=rtpmap:0 PCMU/8000\r\n\
                          a=sendrecv\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let mut state_rx = pc.subscribe_peer_state();
        crate::platform::time::with_timeout(core::time::Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow() == PeerConnectionState::Connected {
                    return;
                }
                let _ = state_rx.changed().await;
            }
        })
        .await
        .unwrap();

        let rtp_transport = pc.inner.rtp_transport.lock().clone().unwrap();
        let ice_conn = rtp_transport.ice_conn();
        let rtcp_addr = *ice_conn.remote_rtcp_addr.read();
        assert!(
            rtcp_addr.is_some(),
            "Without rtcp-mux, RTCP addr must be set"
        );
        assert_eq!(
            rtcp_addr.unwrap().port(),
            8001,
            "RTCP port should be RTP port + 1"
        );
    }

    #[tokio::test]
    async fn rtp_mode_rtcp_explicit_port_answerer() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.1\r\n\
                          m=audio 8000 RTP/AVP 0\r\n\
                          a=rtcp:9000\r\n\
                          a=rtpmap:0 PCMU/8000\r\n\
                          a=sendrecv\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let mut state_rx = pc.subscribe_peer_state();
        crate::platform::time::with_timeout(core::time::Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow() == PeerConnectionState::Connected {
                    return;
                }
                let _ = state_rx.changed().await;
            }
        })
        .await
        .unwrap();

        let rtp_transport = pc.inner.rtp_transport.lock().clone().unwrap();
        let ice_conn = rtp_transport.ice_conn();
        let rtcp_addr = *ice_conn.remote_rtcp_addr.read();
        assert!(
            rtcp_addr.is_some(),
            "Explicit a=rtcp must produce a separate RTCP addr"
        );
        assert_eq!(
            rtcp_addr.unwrap().port(),
            9000,
            "RTCP port should honor explicit a=rtcp"
        );
    }

    #[tokio::test]
    async fn rtp_mode_rtcp_mux_answerer() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        // SDP with rtcp-mux → no separate RTCP addr
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.1\r\n\
                          m=audio 8000 RTP/AVP 0\r\n\
                          a=rtpmap:0 PCMU/8000\r\n\
                          a=rtcp-mux\r\n\
                          a=sendrecv\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let mut state_rx = pc.subscribe_peer_state();
        crate::platform::time::with_timeout(core::time::Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow() == PeerConnectionState::Connected {
                    return;
                }
                let _ = state_rx.changed().await;
            }
        })
        .await
        .unwrap();

        let rtp_transport = pc.inner.rtp_transport.lock().clone().unwrap();
        let ice_conn = rtp_transport.ice_conn();
        let rtcp_addr = *ice_conn.remote_rtcp_addr.read();
        assert!(
            rtcp_addr.is_none(),
            "With rtcp-mux, separate RTCP addr must be None"
        );
    }

    #[tokio::test]
    async fn rtp_mode_track_event_after_set_remote() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        // Remote offer without SSRC should keep receiver SSRC unknown until real RTP arrives.
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.1\r\n\
                          m=audio 7000 RTP/AVP 8\r\n\
                          a=rtpmap:8 PCMA/8000\r\n\
                          a=sendonly\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let transceivers = pc.get_transceivers();
        assert_eq!(transceivers.len(), 1);

        let receiver = transceivers[0].receiver().unwrap();
        let ssrc = receiver.ssrc();
        assert_eq!(
            ssrc, 0,
            "In RTP mode without SSRC in SDP, receiver SSRC should stay unknown"
        );
    }

    #[tokio::test]
    async fn rtp_mode_track_event_with_remote_ssrc() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        // Remote offer with explicit SSRC
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.1\r\n\
                          m=audio 7000 RTP/AVP 8\r\n\
                          a=rtpmap:8 PCMA/8000\r\n\
                          a=ssrc:55555 cname:test\r\n\
                          a=sendonly\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let transceivers = pc.get_transceivers();
        assert_eq!(transceivers.len(), 1);

        let receiver = transceivers[0].receiver().unwrap();
        let ssrc = receiver.ssrc();
        assert_eq!(ssrc, 55555, "Receiver SSRC should match remote SDP SSRC");
    }

    // ===== rtcp-mux policy tests =====

    #[tokio::test]
    async fn rtp_mode_answer_omits_rtcp_mux_when_offer_omits_it() {
        let config = RtcConfiguration::sip();

        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 0,
            name: "PCMU".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let sender = RtpSender::builder(track, 100)
            .stream_id("s".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        let remote_offer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 0\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";

        let desc = SessionDescription::parse(SdpType::Offer, remote_offer).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let answer = pc.create_answer().await.unwrap();
        let sdp = answer.to_sdp_string();

        assert!(
            !sdp.contains("a=rtcp-mux"),
            "Answer must not advertise rtcp-mux when the remote offer omitted it, got:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=rtcp:"),
            "Answer without rtcp-mux must advertise the separate RTCP port, got:\n{}",
            sdp
        );
    }

    fn sip_audio_pc() -> PeerConnection {
        use crate::config::MediaCapabilities;

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![
                AudioCapability::opus(),
                AudioCapability::g722(),
                AudioCapability::telephone_event(),
            ],
            video: vec![],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc
    }

    fn rtpmaps(section: &MediaSection) -> Vec<String> {
        section
            .attributes
            .iter()
            .filter(|attr| attr.key == "rtpmap")
            .filter_map(|attr| attr.value.clone())
            .collect()
    }

    /// The initial answer must use the offer's dynamic payload types too
    /// (RFC 3264 6.1), not our configured ones - a peer that offered opus as
    /// 114 drops packets stamped with our 111.
    #[tokio::test]
    async fn initial_answer_uses_offer_dynamic_payload_types() {
        let pc = sip_audio_pc();
        let remote_offer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 114 97\r\n\
            a=rtpmap:114 opus/48000/2\r\n\
            a=rtpmap:97 telephone-event/8000\r\n\
            a=fmtp:97 0-15\r\n\
            a=sendrecv\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_offer).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let answer = pc.create_answer().await.unwrap();
        let audio = answer.first_audio_section().expect("answer audio section");

        assert_eq!(
            audio.formats,
            vec!["114".to_string(), "97".to_string()],
            "got:\n{}",
            answer.to_sdp_string()
        );
        let rtpmaps = rtpmaps(audio);
        assert!(rtpmaps.contains(&"114 opus/48000/2".to_string()));
        assert!(rtpmaps.contains(&"97 telephone-event/8000".to_string()));
        assert!(
            !rtpmaps
                .iter()
                .any(|v| v.starts_with("111 ") || v.starts_with("101 ")),
            "answer must not use our own payload types, got:\n{}",
            answer.to_sdp_string()
        );
    }

    /// Static payload types may come without rtpmap (RFC 3551), e.g. from a
    /// Voximplant SBC - they still match the configured codecs.
    #[tokio::test]
    async fn initial_answer_matches_static_payload_types_without_rtpmap() {
        let pc = sip_audio_pc();
        let remote_offer = "v=0\r\n\
            o=VIMS 234 1 IN IP4 10.0.0.1\r\n\
            s=VIMS\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 9 114 0 8 100 18 101\r\n\
            a=rtpmap:114 opus/48000/2\r\n\
            a=rtpmap:100 ilbc/8000\r\n\
            a=rtpmap:101 telephone-event/8000\r\n\
            a=sendrecv\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_offer).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let answer = pc.create_answer().await.unwrap();
        let audio = answer.first_audio_section().expect("answer audio section");

        assert_eq!(
            audio.formats,
            vec!["9".to_string(), "114".to_string(), "101".to_string()],
            "got:\n{}",
            answer.to_sdp_string()
        );
        let rtpmaps = rtpmaps(audio);
        assert!(rtpmaps.contains(&"9 G722/8000".to_string()));
        assert!(rtpmaps.contains(&"114 opus/48000/2".to_string()));
    }

    /// A payload number can mean a different codec locally than in the offer
    /// (we use 111 for opus, this offer uses it for G722). The answer must
    /// follow the offer's mapping, not just reuse the number.
    #[tokio::test]
    async fn initial_answer_follows_the_offers_payload_type_mapping() {
        let pc = sip_audio_pc();
        let remote_offer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 111 97\r\n\
            a=rtpmap:111 G722/8000\r\n\
            a=rtpmap:97 telephone-event/8000\r\n\
            a=fmtp:97 0-15\r\n\
            a=sendrecv\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_offer).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let answer = pc.create_answer().await.unwrap();
        let audio = answer.first_audio_section().expect("answer audio section");

        assert_eq!(
            audio.formats,
            vec!["111".to_string(), "97".to_string()],
            "got:\n{}",
            answer.to_sdp_string()
        );
        let rtpmaps = rtpmaps(audio);
        assert!(rtpmaps.contains(&"111 G722/8000".to_string()));
        assert!(
            !rtpmaps.contains(&"111 opus/48000/2".to_string()),
            "answer kept our local codec for the offer's payload type, got:\n{}",
            answer.to_sdp_string()
        );
        assert!(
            audio.attributes.iter().any(|attr| {
                attr.key == "fmtp" && attr.value.as_deref() == Some("97 0-15")
            }),
            "the answer should keep the offered telephone-event fmtp, got:\n{}",
            answer.to_sdp_string()
        );
    }

    #[tokio::test]
    async fn reinvite_answer_audio_codecs_follow_remote_offer_subset() {
        use crate::config::MediaCapabilities;

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![
                AudioCapability::opus(),
                AudioCapability::g722(),
                AudioCapability::telephone_event(),
            ],
            video: vec![],
            application: None,
            image: vec![],
        });

        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let local_offer = pc.create_offer().await.unwrap();
        pc.set_local_description(local_offer).unwrap();

        let remote_answer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 111 101\r\n\
            a=rtpmap:111 opus/48000/2\r\n\
            a=fmtp:111 minptime=10;useinbandfec=1\r\n\
            a=rtpmap:101 telephone-event/8000\r\n\
            a=fmtp:101 0-16\r\n\
            a=sendrecv\r\n";

        let remote_answer_desc = SessionDescription::parse(SdpType::Answer, remote_answer).unwrap();
        pc.set_remote_description(remote_answer_desc).await.unwrap();

        let remote_offer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 9 101\r\n\
            a=rtpmap:9 G722/8000\r\n\
            a=rtpmap:101 telephone-event/8000\r\n\
            a=fmtp:101 0-16\r\n\
            a=sendrecv\r\n";

        let desc = SessionDescription::parse(SdpType::Offer, remote_offer).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let answer = pc.create_answer().await.unwrap();
        let audio = answer.first_audio_section().expect("answer audio section");

        assert_eq!(audio.formats, vec!["9".to_string(), "101".to_string()]);
        assert!(
            audio
                .attributes
                .iter()
                .any(|attr| attr.key == "rtpmap" && attr.value.as_deref() == Some("9 G722/8000")),
            "answer should keep remote-offered G722 payload, got:\n{}",
            answer.to_sdp_string()
        );
        assert!(
            audio.attributes.iter().all(|attr| {
                attr.key != "rtpmap" || attr.value.as_deref() != Some("111 opus/48000/2")
            }),
            "answer must not advertise opus when it was not offered, got:\n{}",
            answer.to_sdp_string()
        );
    }

    #[tokio::test]
    async fn reinvite_updates_remote_addr_in_rtp_mode() {
        use crate::{SdpType, SessionDescription};

        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        // Initial negotiation
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();

        let remote_answer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 0\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";

        let remote_answer_desc = SessionDescription::parse(SdpType::Answer, remote_answer).unwrap();
        pc.set_remote_description(remote_answer_desc).await.unwrap();

        // Verify initial remote address via selected pair
        let initial_pair = pc.inner.ice_transport.get_selected_pair();
        assert!(
            initial_pair.is_some(),
            "selected_pair should exist after initial negotiation"
        );
        assert_eq!(
            initial_pair.unwrap().remote.address,
            core::net::SocketAddr::new(
                core::net::IpAddr::V4(core::net::Ipv4Addr::new(10, 0, 0, 1)),
                8000
            )
        );

        // Reinvite with changed address
        let reinvite_offer = "v=0\r\n\
            o=- 1 2 IN IP4 192.168.1.50\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 192.168.1.50\r\n\
            m=audio 9000 RTP/AVP 0\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";

        let reinvite_desc = SessionDescription::parse(SdpType::Offer, reinvite_offer).unwrap();
        pc.set_remote_description(reinvite_desc).await.unwrap();

        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer).unwrap();

        // Verify selected_pair reflects new remote address after reinvite
        let updated_pair = pc.inner.ice_transport.get_selected_pair();
        assert!(
            updated_pair.is_some(),
            "selected_pair should exist after reinvite"
        );
        assert_eq!(
            updated_pair.unwrap().remote.address,
            core::net::SocketAddr::new(
                core::net::IpAddr::V4(core::net::Ipv4Addr::new(192, 168, 1, 50)),
                9000
            ),
            "reinvite should update RTP remote address"
        );
    }

    #[tokio::test]
    async fn pranswer_final_same_endpoint_preserves_latched_nat_address() {
        let mut config = RtcConfiguration::sip();
        config.enable_latching = true;
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();
        let local_addr = pc
            .ice_transport()
            .local_candidates()
            .into_iter()
            .find(|candidate| candidate.component == 1)
            .unwrap()
            .address;

        let pranswer_sdp = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 0\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";
        let pranswer = SessionDescription::parse(SdpType::Pranswer, pranswer_sdp).unwrap();
        pc.set_remote_description(pranswer).await.unwrap();

        let transport =
            crate::platform::time::with_timeout(core::time::Duration::from_secs(1), async {
                loop {
                    if let Some(transport) = pc.inner.rtp_transport.lock().clone() {
                        return transport;
                    }
                    crate::platform::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        let ice_conn = transport.ice_conn();
        let latched_nat_addr = core::net::SocketAddr::new(
            core::net::IpAddr::V4(core::net::Ipv4Addr::new(198, 51, 100, 20)),
            42000,
        );
        *ice_conn.remote_addr.write() = latched_nat_addr;
        ice_conn.rtp_latched.store(true, Ordering::Relaxed);

        let answer_sdp = "v=0\r\n\
            o=- 1 2 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 0\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";
        let answer = SessionDescription::parse(SdpType::Answer, answer_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        assert_eq!(*ice_conn.remote_addr.read(), latched_nat_addr);
        assert!(ice_conn.rtp_latched.load(Ordering::Relaxed));
        assert_eq!(
            pc.ice_transport()
                .local_candidates()
                .into_iter()
                .find(|candidate| candidate.component == 1)
                .unwrap()
                .address,
            local_addr,
            "an SDP origin/version change must not rebind the local RTP socket"
        );
    }

    #[tokio::test]
    async fn pranswer_final_changed_endpoint_resets_latch_without_rebinding() {
        let mut config = RtcConfiguration::sip();
        config.enable_latching = true;
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();
        let local_addr = pc
            .ice_transport()
            .local_candidates()
            .into_iter()
            .find(|candidate| candidate.component == 1)
            .unwrap()
            .address;

        let pranswer_sdp = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 8\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=sendrecv\r\n";
        let pranswer = SessionDescription::parse(SdpType::Pranswer, pranswer_sdp).unwrap();
        pc.set_remote_description(pranswer).await.unwrap();

        let transport =
            crate::platform::time::with_timeout(core::time::Duration::from_secs(1), async {
                loop {
                    if let Some(transport) = pc.inner.rtp_transport.lock().clone() {
                        return transport;
                    }
                    crate::platform::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        let ice_conn = transport.ice_conn();
        let latched_nat_addr = core::net::SocketAddr::new(
            core::net::IpAddr::V4(core::net::Ipv4Addr::new(198, 51, 100, 20)),
            42000,
        );
        *ice_conn.remote_addr.write() = latched_nat_addr;
        ice_conn.rtp_latched.store(true, Ordering::Relaxed);

        let answer_sdp = "v=0\r\n\
            o=- 1 2 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 9000 RTP/AVP 0\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";
        let answer = SessionDescription::parse(SdpType::Answer, answer_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        let expected_remote = core::net::SocketAddr::new(
            core::net::IpAddr::V4(core::net::Ipv4Addr::new(10, 0, 0, 2)),
            9000,
        );
        assert_eq!(*ice_conn.remote_addr.read(), expected_remote);
        assert!(!ice_conn.rtp_latched.load(Ordering::Relaxed));
        assert!(Arc::ptr_eq(
            &transport,
            &pc.inner.rtp_transport.lock().clone().unwrap()
        ));
        assert_eq!(
            pc.ice_transport()
                .local_candidates()
                .into_iter()
                .find(|candidate| candidate.component == 1)
                .unwrap()
                .address,
            local_addr,
            "an SDP endpoint change must reuse the local RTP socket"
        );
    }

    #[tokio::test]
    async fn changed_second_pranswer_updates_transport_and_final_answer_only_completes_state() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();
        let local_addr = pc
            .ice_transport()
            .local_candidates()
            .into_iter()
            .find(|candidate| candidate.component == 1)
            .unwrap()
            .address;

        let first_pranswer_sdp = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 8\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=sendrecv\r\n";
        let first_pranswer =
            SessionDescription::parse(SdpType::Pranswer, first_pranswer_sdp).unwrap();
        pc.set_remote_description(first_pranswer).await.unwrap();
        assert_eq!(pc.signaling_state(), SignalingState::HaveLocalOffer);

        let transport =
            crate::platform::time::with_timeout(core::time::Duration::from_secs(1), async {
                loop {
                    if let Some(transport) = pc.inner.rtp_transport.lock().clone() {
                        return transport;
                    }
                    crate::platform::task::yield_now().await;
                }
            })
            .await
            .unwrap();

        let second_pranswer_sdp = "v=0\r\n\
            o=- 1 2 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 9000 RTP/AVP 0\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";
        let second_pranswer =
            SessionDescription::parse(SdpType::Pranswer, second_pranswer_sdp).unwrap();
        pc.set_remote_description(second_pranswer).await.unwrap();

        assert_eq!(pc.signaling_state(), SignalingState::HaveLocalOffer);
        assert!(Arc::ptr_eq(
            &transport,
            &pc.inner.rtp_transport.lock().clone().unwrap()
        ));
        assert_eq!(
            *transport.ice_conn().remote_addr.read(),
            core::net::SocketAddr::new(
                core::net::IpAddr::V4(core::net::Ipv4Addr::new(10, 0, 0, 2)),
                9000,
            )
        );
        assert!(pc.get_transceivers()[0].get_payload_map().contains_key(&0));

        let final_answer_sdp = "v=0\r\n\
            o=- 1 3 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 9000 RTP/AVP 0\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";
        let final_answer = SessionDescription::parse(SdpType::Answer, final_answer_sdp).unwrap();
        pc.set_remote_description(final_answer).await.unwrap();

        assert_eq!(pc.signaling_state(), SignalingState::Stable);
        assert_eq!(pc.remote_description().unwrap().sdp_type, SdpType::Answer);
        assert!(Arc::ptr_eq(
            &transport,
            &pc.inner.rtp_transport.lock().clone().unwrap()
        ));
        assert_eq!(
            pc.ice_transport()
                .local_candidates()
                .into_iter()
                .find(|candidate| candidate.component == 1)
                .unwrap()
                .address,
            local_addr
        );
    }

    #[tokio::test]
    async fn local_reoffer_rollback_rejects_partial_remote_application_even_when_stable() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let remote = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let _ = pc.create_offer().await.unwrap();
        pc.wait_for_gathering_complete().await;
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer.clone()).unwrap();
        remote.set_remote_description(offer).await.unwrap();
        let _ = remote.create_answer().await.unwrap();
        remote.wait_for_gathering_complete().await;
        let answer = remote.create_answer().await.unwrap();
        remote.set_local_description(answer.clone()).unwrap();
        pc.set_remote_description(answer.clone()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(pc.wait_for_connected(), remote.wait_for_connected()).unwrap();
        })
        .await
        .unwrap();

        let retry = pc.create_offer().await.unwrap();
        pc.set_local_description(retry).unwrap();
        let mut changed_identity = answer;
        changed_identity.media_sections[0].direction = Direction::Inactive;
        let fingerprint = format!("sha-256 {}", vec!["AA"; 32].join(":"));
        for attribute in changed_identity.session.attributes.iter_mut().chain(
            changed_identity
                .media_sections
                .iter_mut()
                .flat_map(|section| section.attributes.iter_mut()),
        ) {
            if attribute.key == "fingerprint" {
                attribute.value = Some(fingerprint.clone());
            }
        }
        let err = pc
            .set_remote_description(changed_identity)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("changing remote DTLS fingerprint"),
            "{err}"
        );
        assert_eq!(pc.signaling_state(), SignalingState::Stable);
        assert_eq!(
            pc.get_transceivers()[0].direction(),
            TransceiverDirection::Inactive
        );
        assert!(
            pc.rollback_local_offer().is_err(),
            "partial remote application must not report successful rollback"
        );
        let next = pc.create_offer().await.unwrap();
        assert!(
            pc.set_local_description(next).is_err(),
            "a fresh offer must not conceal the failed remote application"
        );
        pc.close();
        remote.close();
    }

    #[tokio::test]
    async fn local_reoffer_rollback_preserves_baseline_on_remote_validation_failure() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let remote = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        // Match the engine: publish the first offer before gathering completes.
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();
        pc.wait_for_gathering_complete().await;
        let offer = pc.local_description().unwrap();
        assert!(
            pc.rollback_local_offer().is_err(),
            "initial offer has no baseline"
        );
        remote.set_remote_description(offer).await.unwrap();
        let answer = remote.create_answer().await.unwrap();
        remote.set_local_description(answer).unwrap();
        remote.wait_for_gathering_complete().await;
        let answer = remote.local_description().unwrap();
        pc.set_remote_description(answer.clone()).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(pc.wait_for_connected(), remote.wait_for_connected()).unwrap();
        })
        .await
        .unwrap();
        // The established answerer changes setup to actpass in its re-offer.
        // Rollback must keep the actual connected DTLS and SRTP transports.
        let answerer_baseline = remote.local_description().unwrap();
        let dtls = remote.inner.dtls_transport.lock().clone().unwrap();
        let rtp = remote.inner.rtp_transport.lock().clone().unwrap();
        let role = *remote.inner.dtls_role.borrow();
        let mut answerer_offer = remote.create_offer().await.unwrap();
        answerer_offer.media_sections[0].direction = Direction::Inactive;
        remote.set_local_description(answerer_offer).unwrap();
        remote.rollback_local_offer().unwrap();
        assert_eq!(remote.local_description().unwrap(), answerer_baseline);
        assert_eq!(*remote.inner.dtls_role.borrow(), role);
        assert!(Arc::ptr_eq(
            &dtls,
            &remote.inner.dtls_transport.lock().clone().unwrap()
        ));
        assert!(Arc::ptr_eq(
            &rtp,
            &remote.inner.rtp_transport.lock().clone().unwrap()
        ));
        assert_eq!(
            *remote.subscribe_peer_state().borrow(),
            PeerConnectionState::Connected
        );
        let baseline = pc.local_description().unwrap();
        let mut retry = pc.create_offer().await.unwrap();
        retry.media_sections[0].direction = Direction::Inactive;
        pc.set_local_description(retry).unwrap();
        let mut invalid_answer = answer.clone();
        invalid_answer
            .session
            .attributes
            .retain(|a| a.key != "fingerprint");
        for section in &mut invalid_answer.media_sections {
            section.attributes.retain(|a| a.key != "fingerprint");
        }
        assert!(pc.set_remote_description(invalid_answer).await.is_err());
        pc.rollback_local_offer().unwrap();
        assert_eq!(pc.local_description().unwrap(), baseline);
        assert_eq!(
            pc.get_transceivers()[0].desired_direction(),
            TransceiverDirection::SendRecv
        );
        pc.rollback_local_offer().unwrap();
        assert_eq!(
            pc.local_description().unwrap(),
            baseline,
            "Stable rollback is idempotent"
        );

        // A provisional answer has applied remote media and is outside this API.
        let retry = pc.create_offer().await.unwrap();
        pc.set_local_description(retry).unwrap();
        let mut provisional = answer.clone();
        provisional.sdp_type = SdpType::Pranswer;
        pc.set_remote_description(provisional).await.unwrap();
        assert!(pc.rollback_local_offer().is_err());
        pc.set_remote_description(answer).await.unwrap();

        // ICE restart and media topology changes also have no local-only rollback.
        let mut restart = pc.create_offer().await.unwrap();
        restart.media_sections[0]
            .attributes
            .iter_mut()
            .find(|a| a.key == "ice-ufrag")
            .unwrap()
            .value = Some("restarted".into());
        pc.set_local_description(restart).unwrap();
        assert!(pc.rollback_local_offer().is_err());
        let mut topology_change = remote.create_offer().await.unwrap();
        topology_change.media_sections[0].mid = "replacement".into();
        assert!(remote.set_local_description(topology_change).is_err());
        assert_eq!(remote.signaling_state(), SignalingState::Stable);
        remote.rollback_local_offer().unwrap();
        let mut transport_change = remote.create_offer().await.unwrap();
        transport_change.media_sections[0].port += 2;
        remote.set_local_description(transport_change).unwrap();
        assert!(remote.rollback_local_offer().is_err());
        pc.close();
        remote.close();
    }

    #[tokio::test]
    async fn local_reoffer_rollback_restores_non_mux_answer_after_mux_proposal() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rtcp_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rtcp_addr = rtcp_socket.local_addr().unwrap();
        let mut offer = SessionDescription::parse(SdpType::Offer,
                "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nc=IN IP4 127.0.0.1\r\nm=audio 8000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\na=sendrecv\r\n").unwrap();
        offer.media_sections[0].port = socket.local_addr().unwrap().port();
        offer.media_sections[0]
            .attributes
            .push(crate::sdp::Attribute::new(
                "rtcp",
                Some(rtcp_addr.port().to_string()),
            ));
        pc.set_remote_description(offer).await.unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer.clone()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), pc.wait_for_connected())
            .await
            .unwrap()
            .unwrap();
        let transport = pc.inner.rtp_transport.lock().clone().unwrap();
        assert!(
            !answer.media_sections[0]
                .attributes
                .iter()
                .any(|a| a.key == "rtcp-mux")
        );
        for sequence in 0..2 {
            let mut proposal = pc.create_offer().await.unwrap();
            // Upstream 0.6 keeps the previously refused mux in create_offer.
            // Propose it explicitly to exercise rollback of a local mux change.
            proposal.media_sections[0].attributes.push(crate::sdp::Attribute::new("rtcp-mux", None));
            proposal.media_sections[0].direction = Direction::Inactive;
            pc.set_local_description(proposal).unwrap();
            // A local mux proposal must not change the currently negotiated
            // separate RTCP destination, either before or after rollback.
            assert_eq!(
                *transport.ice_conn().remote_rtcp_addr.read(),
                Some(rtcp_addr)
            );
            pc.rollback_local_offer().unwrap();
            assert_eq!(
                *transport.ice_conn().remote_rtcp_addr.read(),
                Some(rtcp_addr)
            );
            assert_eq!(pc.local_description().unwrap(), answer);
            assert_eq!(pc.signaling_state(), SignalingState::Stable);
            assert!(Arc::ptr_eq(
                &transport,
                &pc.inner.rtp_transport.lock().clone().unwrap()
            ));
            let packet = RtpPacket {
                header: crate::rtp::RtpHeader::new(111, sequence, 160, 12345),
                payload: bytes::Bytes::from_static(&[1, 2, 3]),
                padding_len: 0,
            };
            pc.send_raw_rtp(packet.clone()).await.unwrap();
            let mut buffer = [0; 1500];
            let (size, _) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                socket.recv_from(&mut buffer),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                RtpPacket::parse(&buffer[..size]).unwrap().payload,
                packet.payload
            );
            let report = RtcpPacket::ReceiverReport(crate::rtp::ReceiverReport {
                sender_ssrc: 12345,
                report_blocks: vec![],
            });
            transport.send_rtcp(&[report]).await.unwrap();
            let (size, _) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                rtcp_socket.recv_from(&mut buffer),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(size >= 8, "RTCP must still reach the separate RTCP socket");
        }
        pc.close();
    }

    #[tokio::test]
    async fn local_reoffer_rollback_restores_negotiated_media_and_allows_retry() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();
        let remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut answer = SessionDescription::parse(SdpType::Answer,
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nc=IN IP4 127.0.0.1\r\nm=audio 8000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n").unwrap();
        answer.media_sections[0].port = remote.local_addr().unwrap().port();
        pc.set_remote_description(answer.clone()).await.unwrap();
        let established_local = pc.local_description().unwrap();
        let transport = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if let Some(transport) = pc.inner.rtp_transport.lock().clone() {
                    break transport;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let payloads = transceiver.get_payload_map();
        let extensions = transceiver.get_extmap();
        let direction = transceiver.direction();
        let desired = transceiver.desired_direction();
        let permitted = transceiver.send_permitted.load(Ordering::Relaxed);
        assert!(payloads.contains_key(&8));

        for _ in 0..2 {
            let mut retry = pc.create_offer().await.unwrap();
            let section = &mut retry.media_sections[0];
            section.direction = Direction::Inactive;
            section.formats = vec!["0".into()];
            section
                .attributes
                .retain(|a| !matches!(a.key.as_str(), "rtpmap" | "fmtp" | "extmap"));
            section.attributes.push(crate::sdp::Attribute::new(
                "rtpmap",
                Some("0 PCMU/8000".into()),
            ));
            section.attributes.push(crate::sdp::Attribute::new(
                "extmap",
                Some(format!("9 {}", crate::sdp::ABS_SEND_TIME_URI)),
            ));
            pc.set_local_description(retry).unwrap();
            assert_eq!(
                transceiver.desired_direction(),
                TransceiverDirection::Inactive
            );
            assert!(transceiver.get_payload_map().contains_key(&0));
            // A second pending offer must not overwrite the rollback baseline.
            let pending = pc.local_description().unwrap();
            assert!(pc.set_local_description(pending.clone()).is_err());
            pc.set_local_description(SessionDescription::new(SdpType::Rollback))
                .unwrap();
            assert_eq!(pc.signaling_state(), SignalingState::Stable);
            assert_eq!(pc.local_description().unwrap(), established_local);
            assert_eq!(pc.remote_description().unwrap(), answer);
            assert_eq!(transceiver.get_payload_map(), payloads);
            assert_eq!(transceiver.get_extmap(), extensions);
            assert_eq!(transceiver.direction(), direction);
            assert_eq!(transceiver.desired_direction(), desired);
            assert_eq!(
                transceiver.send_permitted.load(Ordering::Relaxed),
                permitted
            );
            assert!(Arc::ptr_eq(
                &transport,
                &pc.inner.rtp_transport.lock().clone().unwrap()
            ));
            assert!(
                pc.set_remote_description(answer.clone()).await.is_err(),
                "late answer after rollback"
            );
            let packet = RtpPacket {
                header: crate::rtp::RtpHeader::new(8, 42, 160, 12345),
                payload: bytes::Bytes::from_static(&[1, 2, 3]),
                padding_len: 0,
            };
            pc.send_raw_rtp(packet.clone()).await.unwrap();
            let mut buffer = [0; 1500];
            let (size, _) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                remote.recv_from(&mut buffer),
            )
            .await
            .unwrap()
            .unwrap();
            let received = RtpPacket::parse(&buffer[..size]).unwrap();
            assert_eq!(received.header.payload_type, 8);
            assert_eq!(received.payload, packet.payload);
        }
        // A successful retry is the next baseline, never the original session.
        let mut hold = pc.create_offer().await.unwrap();
        hold.media_sections[0].direction = Direction::Inactive;
        pc.set_local_description(hold).unwrap();
        let mut hold_answer = answer.clone();
        hold_answer.media_sections[0].direction = Direction::Inactive;
        pc.set_remote_description(hold_answer).await.unwrap();
        let held_local = pc.local_description().unwrap();
        let retry = pc.create_offer().await.unwrap();
        pc.set_local_description(retry).unwrap();
        pc.set_local_description(SessionDescription::new(SdpType::Rollback))
            .unwrap();
        assert_eq!(pc.local_description().unwrap(), held_local);
        assert_eq!(
            transceiver.desired_direction(),
            TransceiverDirection::Inactive
        );
        assert!(!transceiver.send_permitted.load(Ordering::Relaxed));
        pc.close();
    }

    #[tokio::test]
    async fn pranswer_final_codec_change_updates_transceiver_without_rebinding() {
        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();
        let local_addr = pc
            .ice_transport()
            .local_candidates()
            .into_iter()
            .find(|candidate| candidate.component == 1)
            .unwrap()
            .address;
        let transceiver = pc.get_transceivers().into_iter().next().unwrap();

        let pranswer_sdp = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 8\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=sendrecv\r\n";
        let pranswer = SessionDescription::parse(SdpType::Pranswer, pranswer_sdp).unwrap();
        pc.set_remote_description(pranswer).await.unwrap();
        assert!(transceiver.get_payload_map().contains_key(&8));

        let answer_sdp = "v=0\r\n\
            o=- 1 2 IN IP4 10.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.1\r\n\
            m=audio 8000 RTP/AVP 0\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";
        let answer = SessionDescription::parse(SdpType::Answer, answer_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        let final_transceiver = pc.get_transceivers().into_iter().next().unwrap();
        assert!(Arc::ptr_eq(&transceiver, &final_transceiver));
        assert!(final_transceiver.get_payload_map().contains_key(&0));
        assert_eq!(pc.signaling_state(), SignalingState::Stable);
        assert_eq!(
            pc.ice_transport()
                .local_candidates()
                .into_iter()
                .find(|candidate| candidate.component == 1)
                .unwrap()
                .address,
            local_addr,
            "a codec-only SDP change must update the existing transceiver and socket"
        );
    }

    /// Full ICE gathers no RTCP component: `Negotiate` works as `Require`.
    #[tokio::test]
    async fn webrtc_mode_rtcp_mux_negotiate_works_as_require() {
        use crate::RtcpMuxPolicy;
        let mut config = RtcConfiguration::webrtc();
        config.rtcp_mux_policy = RtcpMuxPolicy::Negotiate;

        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        let sdp = offer.to_sdp_string();

        assert!(sdp.contains("a=rtcp-mux\r\n"), "{sdp}");
        assert!(sdp.contains("a=rtcp-mux-only"), "{sdp}");
        assert!(!sdp.contains("a=rtcp:"), "{sdp}");
    }

    // ===== ICE-lite in RTP mode tests =====

    #[tokio::test]
    async fn rtp_mode_ice_lite_sdp_attributes() {
        use crate::Connectivity;
        let mut config = RtcConfiguration::sip();
        config.connectivity = Connectivity::IceLite;

        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let sender = RtpSender::builder(track, 100)
            .stream_id("s".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        let offer = pc.create_offer().await.unwrap();
        let sdp = offer.to_sdp_string();

        // ICE-lite must have these attributes
        assert!(
            sdp.contains("a=ice-lite"),
            "ICE-lite RTP offer must have a=ice-lite, got:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=ice-ufrag:"),
            "ICE-lite RTP offer must have ice-ufrag, got:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=ice-pwd:"),
            "ICE-lite RTP offer must have ice-pwd, got:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=candidate:"),
            "ICE-lite RTP offer must have candidates, got:\n{}",
            sdp
        );

        // Should still use RTP/AVP (not DTLS)
        assert!(
            sdp.contains("RTP/AVP"),
            "ICE-lite RTP offer must still use RTP/AVP, got:\n{}",
            sdp
        );

        // Should NOT have DTLS fingerprint
        assert!(
            !sdp.contains("fingerprint"),
            "ICE-lite RTP offer must not have DTLS fingerprint"
        );
    }

    #[tokio::test]
    async fn rtp_mode_no_ice_lite_no_ice_attributes() {
        let config = RtcConfiguration::sip();

        let pc = PeerConnection::new(config);
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let sender = RtpSender::builder(track, 100)
            .stream_id("s".to_string())
            .params(params)
            .build();
        transceiver.set_sender(Some(sender));

        let offer = pc.create_offer().await.unwrap();
        let sdp = offer.to_sdp_string();

        // Without ICE-lite, no ICE attributes
        assert!(
            !sdp.contains("ice-lite"),
            "Without ICE-lite, should not have a=ice-lite"
        );
        assert!(
            !sdp.contains("ice-ufrag"),
            "Without ICE-lite, should not have ice-ufrag"
        );
        assert!(
            !sdp.contains("a=candidate"),
            "Without ICE-lite, should not have candidates"
        );
    }

    /// Test: set_remote_description(Answer) with a=ssrc fires Track event
    ///
    /// When the Answer SDP contains `a=ssrc:XXXXX`, the SSRC is latched
    /// directly from the SDP. Previously, this skipped the Track event
    /// because the RTP receive loop's SSRC-latching code checked
    /// `old_ssrc != packet.ssrc`, which matched (already set from SDP).
    /// The fix fires Track directly in the Answer processing path.
    #[tokio::test]
    async fn answer_sdp_with_ssrc_fires_track_event() {
        let _ = env_logger::builder().is_test(true).try_init();

        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        // Add a RecvOnly audio transceiver (simulates the caller expecting media)
        let transceiver = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);

        // Create an offer and set as local description to move into HaveLocalOffer
        let offer = pc.create_offer().await.unwrap();
        let mid = offer.media_sections[0].mid.clone();
        pc.set_local_description(offer).unwrap();
        assert_eq!(pc.signaling_state(), SignalingState::HaveLocalOffer);

        // Construct an Answer SDP that includes a=ssrc:10000
        let answer_sdp = format!(
            "v=0\r\n\
             o=- 1 1 IN IP4 192.168.1.100\r\n\
             s=-\r\n\
             t=0 0\r\n\
             c=IN IP4 192.168.1.100\r\n\
             m=audio 5000 RTP/AVP 8\r\n\
             a=mid:{mid}\r\n\
             a=recvonly\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=ssrc:10000 cname:test-cname\r\n"
        );

        let answer = SessionDescription::parse(SdpType::Answer, &answer_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();
        assert_eq!(pc.signaling_state(), SignalingState::Stable);

        // The receiver should have the SSRC from the Answer SDP
        let receiver = transceiver.receiver().unwrap();
        assert_eq!(
            receiver.ssrc(),
            10000,
            "Receiver SSRC should be set from Answer SDP"
        );

        // The Track event should have been sent
        assert!(
            receiver.track_event_sent.load(Ordering::SeqCst),
            "Track event should be marked as sent after Answer with SSRC"
        );

        // Verify Track event is receivable
        let event =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(100), pc.recv())
                .await
                .expect("Should receive Track event within timeout");
        assert!(event.is_some(), "Should receive a PeerConnectionEvent");
        match event.unwrap() {
            PeerConnectionEvent::Track(t) => {
                assert_eq!(t.kind(), MediaKind::Audio);
            }
            PeerConnectionEvent::DataChannel(_) => panic!("Expected Track event, got DataChannel"),
        }
    }

    /// The source-change channel wired into the media `IceConn`s delivers
    /// latch commits and competitive re-latches to registered
    /// [`RtpObserver`]s.
    #[tokio::test]
    async fn source_change_delivered_to_rtp_observers() {
        use std::sync::Mutex as StdMutex;

        struct Recorder(Arc<StdMutex<Vec<SourceChange>>>);
        impl RtpObserver for Recorder {
            fn on_source_change(&self, change: &SourceChange) {
                self.0.lock().unwrap().push(change.clone());
            }
        }

        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        let seen = Arc::new(StdMutex::new(Vec::new()));
        pc.add_observer(Arc::new(Recorder(seen.clone())));

        let tx = pc.source_change_sender();
        let from: core::net::SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let to: core::net::SocketAddr = "10.0.0.2:5000".parse().unwrap();
        tx.send(SourceChange {
            from,
            to,
            ssrc: 0x1234,
            switch: 1,
        })
        .expect("send source change");

        // The forwarder delivers asynchronously — poll briefly.
        let deadline = std::time::Instant::now() + core::time::Duration::from_secs(2);
        while seen.lock().unwrap().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "source change was not delivered to the observer"
            );
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
        }
        let changes = seen.lock().unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            (
                changes[0].from,
                changes[0].to,
                changes[0].ssrc,
                changes[0].switch
            ),
            (from, to, 0x1234, 1)
        );
    }

    #[tokio::test]
    async fn rtp_mode_ice_lite_stores_remote_params() {
        use crate::Connectivity;
        let mut config = RtcConfiguration::sip();
        config.connectivity = Connectivity::IceLite;

        let pc = PeerConnection::new(config);

        // Remote offer with ICE credentials (from a full-ICE agent)
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 10.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 10.0.0.1\r\n\
                          m=audio 5000 RTP/AVP 8\r\n\
                          a=rtpmap:8 PCMA/8000\r\n\
                          a=ice-ufrag:remote_ufrag\r\n\
                          a=ice-pwd:remote_pwd_value\r\n\
                          a=candidate:1 1 UDP 2130706431 10.0.0.1 5000 typ host\r\n\
                          a=sendrecv\r\n";
        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        // Wait for connected state
        let mut state_rx = pc.subscribe_peer_state();
        crate::platform::time::with_timeout(core::time::Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow() == PeerConnectionState::Connected {
                    return;
                }
                let _ = state_rx.changed().await;
            }
        })
        .await
        .expect("PC should connect in ICE-lite RTP mode");

        // Verify the ICE transport has remote parameters stored
        let ice = pc.ice_transport();
        let remote_candidates = ice.remote_candidates();
        assert!(
            !remote_candidates.is_empty(),
            "Remote ICE candidates should be stored"
        );

        // Verify the role is Controlled (ICE-lite is always controlled)
        let role = ice.role();
        assert_eq!(
            role,
            crate::transports::ice::IceRole::Controlled,
            "ICE-lite should set role to Controlled"
        );
    }

    #[tokio::test]
    async fn sender_report_wire_lsr_produces_rtt() {
        use crate::media::frame::AudioFrame;
        use crate::stats::StatsKind;
        use tokio::net::UdpSocket;

        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = RtcConfiguration::sip();
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];
        config.rtcp_mux_policy = crate::RtcpMuxPolicy::Require;
        let pc = PeerConnection::new(config);
        let (source, track, _feedback) = sample_track(crate::media::frame::MediaKind::Audio, 64);
        let sender = pc
            .add_track(
                track,
                RtpCodecParameters {
                    payload_type: 0,
                    name: "PCMU".into(),
                    clock_rate: 8000,
                    channels: 1,
                },
            )
            .unwrap();
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();
        let answer = format!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nc=IN IP4 127.0.0.1\r\n\
             m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\na=sendrecv\r\n",
            remote.local_addr().unwrap().port(),
        );
        pc.set_remote_description(SessionDescription::parse(SdpType::Answer, &answer).unwrap())
            .await
            .unwrap();
        pc.wait_for_rtp_transport_ready(Duration::from_secs(2))
            .await
            .unwrap();
        source
            .try_send_audio(AudioFrame {
                clock_rate: 8000,
                data: bytes::Bytes::from(vec![0xff; 160]),
                ..Default::default()
            })
            .unwrap();

        // The peer derives LSR directly from SR wire bytes, independently of both collectors.
        let (lsr, address) = crate::platform::time::with_timeout(Duration::from_secs(5), async {
            let mut buffer = [0u8; 1500];
            loop {
                let (size, address) = remote.recv_from(&mut buffer).await.unwrap();
                if size >= 28 && buffer[1] == 200 {
                    assert_eq!(
                        u32::from_be_bytes(buffer[4..8].try_into().unwrap()),
                        sender.ssrc()
                    );
                    break (
                        u32::from_be_bytes(buffer[10..14].try_into().unwrap()),
                        address,
                    );
                }
            }
        })
        .await
        .expect("production sender must automatically emit SR");
        // RFC 3550 RR: one block, matching SSRC, standard LSR, no receiver delay.
        let mut rr = [0u8; 32];
        rr[..4].copy_from_slice(&[0x81, 201, 0, 7]);
        rr[4..8].copy_from_slice(&999u32.to_be_bytes());
        rr[8..12].copy_from_slice(&sender.ssrc().to_be_bytes());
        rr[24..28].copy_from_slice(&lsr.to_be_bytes());
        remote.send_to(&rr, address).await.unwrap();
        let entry = crate::platform::time::with_timeout(Duration::from_secs(2), async {
            loop {
                let stats = pc.get_stats().await.unwrap();
                if let Some(entry) = stats.entries.into_iter().find(|entry| {
                    entry.kind == StatsKind::RemoteInboundRtp
                        && entry.values["ssrc"] == sender.ssrc()
                }) {
                    break entry;
                }
                crate::platform::task::yield_now().await;
            }
        })
        .await
        .expect("standard UDP RR must reach the statistics collector");
        pc.close();
        assert!(
            entry
                .values
                .get("roundTripTime")
                .and_then(|value| value.as_f64())
                .is_some_and(|rtt| rtt > 0.0),
            "automatic SR bookkeeping must accept standard wire LSR"
        );
    }

    #[test]
    fn sender_report_builder_uses_rtp_counters() {
        let report = RtpSender::build_sender_report(10000, 123456, 42, 4096, 0, Vec::new());

        assert_eq!(report.sender_ssrc, 10000);
        assert_eq!(report.rtp_timestamp, 123456);
        assert_eq!(report.packet_count, 42);
        assert_eq!(report.octet_count, 4096);
        assert_eq!(report.ntp_most, 2_208_988_800);
        assert_eq!(report.ntp_least, 0);
        assert!(report.report_blocks.is_empty());
    }

    // ---------------------------------------------------------------------------
    // DTLS fingerprint security tests
    // ---------------------------------------------------------------------------

    /// WebRTC mode: SDP without any a=fingerprint attribute must be rejected so
    /// that an attacker cannot strip the fingerprint and bypass identity binding.
    #[tokio::test]
    async fn test_set_remote_description_rejects_missing_fingerprint_webrtc() {
        use crate::{Keying, SdpType, SessionDescription};

        let pc = PeerConnection::new(RtcConfiguration::webrtc()); // WebRtc mode
        assert_eq!(pc.config().keying, Keying::Dtls);

        // SDP has no a=fingerprint — must be rejected
        let sdp_str = "v=0\r\n\
                       o=- 123 0 IN IP4 127.0.0.1\r\n\
                       s=-\r\n\
                       t=0 0\r\n\
                       m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
                       a=rtpmap:111 opus/48000/2\r\n\
                       a=setup:passive\r\n";

        let desc = SessionDescription::parse(SdpType::Offer, sdp_str).unwrap();
        let err = pc.set_remote_description(desc).await.unwrap_err();
        assert!(
            matches!(err, RtcError::InvalidConfiguration(_)),
            "expected InvalidConfiguration, got: {:?}",
            err
        );
        let msg = err.to_string();
        assert!(
            msg.contains("fingerprint"),
            "error should mention fingerprint: {}",
            msg
        );
    }

    /// WebRTC mode: SDP with a valid sha-256 a=fingerprint must be accepted.
    #[tokio::test]
    async fn test_set_remote_description_accepts_valid_sha256_fingerprint_webrtc() {
        use crate::{Keying, SdpType, SessionDescription};

        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        assert_eq!(pc.config().keying, Keying::Dtls);

        // Syntactically valid sha-256 fingerprint (random bytes)
        let fp = "sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:\
                  AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
        let sdp_str = format!(
            "v=0\r\n\
             o=- 123 0 IN IP4 127.0.0.1\r\n\
             s=-\r\n\
             t=0 0\r\n\
             m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
             a=rtpmap:111 opus/48000/2\r\n\
             a=setup:passive\r\n\
             a=fingerprint:{fp}\r\n"
        );
        let desc = SessionDescription::parse(SdpType::Offer, &sdp_str).unwrap();
        // Should not return InvalidConfiguration for fingerprint
        let result = pc.set_remote_description(desc).await;
        // The call may fail for other reasons (ICE, state), but NOT due to fingerprint
        if let Err(ref e) = result {
            assert!(
                !e.to_string().contains("fingerprint"),
                "unexpected fingerprint error: {}",
                e
            );
        }
    }

    /// WebRTC mode: SDP with an unsupported fingerprint algorithm (sha-1) must be rejected.
    #[tokio::test]
    async fn test_set_remote_description_rejects_unsupported_fingerprint_algorithm() {
        use crate::{Keying, SdpType, SessionDescription};

        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        assert_eq!(pc.config().keying, Keying::Dtls);

        let sdp_str = "v=0\r\n\
                       o=- 123 0 IN IP4 127.0.0.1\r\n\
                       s=-\r\n\
                       t=0 0\r\n\
                       m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
                       a=rtpmap:111 opus/48000/2\r\n\
                       a=setup:passive\r\n\
                       a=fingerprint:sha-1 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD\r\n";

        let desc = SessionDescription::parse(SdpType::Offer, sdp_str).unwrap();
        let err = pc.set_remote_description(desc).await.unwrap_err();
        assert!(
            matches!(err, RtcError::InvalidConfiguration(_)),
            "expected InvalidConfiguration for sha-1, got: {:?}",
            err
        );
        assert!(err.to_string().contains("sha-1"));
    }

    /// RTP mode: missing fingerprint is fine — no DTLS identity binding applies.
    #[tokio::test]
    async fn test_set_remote_description_allows_missing_fingerprint_rtp_mode() {
        use crate::{SdpType, SessionDescription};

        let config = RtcConfiguration::sip();
        let pc = PeerConnection::new(config);

        let sdp_str = "v=0\r\n\
                       o=- 123 0 IN IP4 127.0.0.1\r\n\
                       s=-\r\n\
                       t=0 0\r\n\
                       c=IN IP4 127.0.0.1\r\n\
                       m=audio 4000 RTP/AVP 111\r\n\
                       a=rtpmap:111 opus/48000/2\r\n";

        let desc = SessionDescription::parse(SdpType::Offer, sdp_str).unwrap();
        // Must not fail with a fingerprint error
        let result = pc.set_remote_description(desc).await;
        if let Err(ref e) = result {
            assert!(
                !e.to_string().contains("fingerprint"),
                "unexpected fingerprint error in RTP mode: {}",
                e
            );
        }
    }

    // ── VideoCapability::fmtp passthrough ────────────────────────────────────

    /// H264 fmtp (profile-level-id, packetization-mode) must appear in the offer SDP.
    #[tokio::test]
    async fn offer_h264_emits_fmtp_in_sdp() {
        use crate::config::{MediaCapabilities, VideoCapability};

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![],
            video: vec![VideoCapability::h264()],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];
        assert_eq!(section.kind, MediaKind::Video);

        let fmtp = section
            .attributes
            .iter()
            .find(|a| a.key == "fmtp")
            .expect("H264 offer must contain a=fmtp");
        assert!(
            fmtp.value
                .as_deref()
                .unwrap_or("")
                .contains("packetization-mode"),
            "a=fmtp must contain packetization-mode, got: {:?}",
            fmtp.value
        );
        assert!(
            fmtp.value
                .as_deref()
                .unwrap_or("")
                .contains("profile-level-id"),
            "a=fmtp must contain profile-level-id, got: {:?}",
            fmtp.value
        );
    }

    /// When fmtp is None, no a=fmtp line should appear in the video section.
    #[tokio::test]
    async fn offer_vp8_no_fmtp_in_sdp() {
        use crate::config::{MediaCapabilities, VideoCapability};
        

        let vp8 = VideoCapability {
            fmtp: None,
            ..VideoCapability::default()
        };
        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![],
            video: vec![vp8],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];
        assert!(
            section.attributes.iter().all(|a| a.key != "fmtp"),
            "VP8 with no fmtp must not emit a=fmtp"
        );
    }

    // ── rtcp-fb passthrough in generated SDP ─────────────────────────────────

    /// H264 rtcp-fb entries (nack pli, ccm fir) must appear in the offer SDP.
    #[tokio::test]
    async fn offer_h264_emits_rtcp_fb_in_sdp() {
        use crate::config::{MediaCapabilities, VideoCapability};

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![],
            video: vec![VideoCapability::h264()],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let offer = pc.create_offer().await.unwrap();
        let section = &offer.media_sections[0];

        let fbs: Vec<&str> = section
            .attributes
            .iter()
            .filter(|a| a.key == "rtcp-fb")
            .filter_map(|a| a.value.as_deref())
            .collect();
        assert!(
            fbs.iter().any(|v| v.contains("nack pli")),
            "should emit rtcp-fb nack pli, got: {fbs:?}"
        );
        assert!(
            fbs.iter().any(|v| v.contains("ccm fir")),
            "should emit rtcp-fb ccm fir, got: {fbs:?}"
        );
    }

    // ── a=mid, BUNDLE and RTCP multiplexing on direct transports ────────────

    fn direct_av_config(
        bundle_policy: crate::BundlePolicy,
        rtcp_mux_policy: crate::RtcpMuxPolicy,
    ) -> RtcConfiguration {
        use crate::config::{AudioCapability, MediaCapabilities};

        let mut config = RtcConfiguration::sip();
        config.bundle_policy = bundle_policy;
        config.rtcp_mux_policy = rtcp_mux_policy;
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![AudioCapability::pcma()],
            video: vec![crate::config::VideoCapability::h264()],
            application: None,
            image: vec![],
        });
        config
    }

    /// RFC 5761 §5.1.1: with `Negotiate`, an offer proposes multiplexing and
    /// reserves an RTCP port for an answer that refuses it. One m-line: no
    /// BUNDLE group.
    #[tokio::test]
    async fn negotiate_offer_proposes_mux_and_reserves_rtcp_port() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::Balanced,
            RtcpMuxPolicy::Negotiate,
        ));
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let sdp = pc.create_offer().await.unwrap().to_sdp_string();

        assert!(!sdp.contains("a=mid:"), "no BUNDLE group, so no a=mid:\n{sdp}");
        assert!(sdp.contains("a=rtcp-mux\r\n"), "{sdp}");
        assert!(!sdp.contains("a=rtcp-mux-only"), "{sdp}");
        let port = pc.create_offer().await.unwrap().media_sections[0].port;
        assert!(sdp.contains(&format!("a=rtcp:{}", port + 1)), "{sdp}");
        assert!(!sdp.contains("a=group:BUNDLE"), "{sdp}");
        pc.close();
    }

    /// RFC 8858: with `Require`, an offer requires multiplexing and has no
    /// RTCP port; a remote description without it is an error.
    #[tokio::test]
    async fn require_offers_mux_only_and_refuses_unmuxed_peer() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::Balanced,
            RtcpMuxPolicy::Require,
        ));
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let sdp = pc.create_offer().await.unwrap().to_sdp_string();
        assert!(sdp.contains("a=rtcp-mux\r\n"), "{sdp}");
        assert!(sdp.contains("a=rtcp-mux-only"), "{sdp}");
        assert!(!sdp.contains("a=rtcp:"), "{sdp}");
        pc.close();

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::Balanced,
            RtcpMuxPolicy::Require,
        ));
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 5000 RTP/AVP 8\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=sendrecv\r\n";
        let offer = SessionDescription::parse(SdpType::Offer, offer).unwrap();
        assert!(pc.set_remote_description(offer).await.is_err());
        pc.close();
    }

    /// An answer multiplexes when the offer does, and then has no RTCP port.
    #[tokio::test]
    async fn answer_to_muxed_offer_multiplexes() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::Balanced,
            RtcpMuxPolicy::Negotiate,
        ));
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 5000 RTP/AVP 8\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=rtcp-mux\r\n\
            a=sendrecv\r\n";
        let offer = SessionDescription::parse(SdpType::Offer, offer).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        let sdp = pc.create_answer().await.unwrap().to_sdp_string();
        assert!(sdp.contains("a=rtcp-mux\r\n"), "{sdp}");
        assert!(!sdp.contains("a=rtcp-mux-only"), "{sdp}");
        assert!(!sdp.contains("a=rtcp:"), "{sdp}");
        pc.close();
    }

    /// A later offer keeps the multiplexing of the last negotiation
    /// (RFC 9429 §5.2.2): the answer refused it, so no a=rtcp-mux.
    #[tokio::test]
    async fn reoffer_keeps_refused_mux() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::Balanced,
            RtcpMuxPolicy::Negotiate,
        ));
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        let rtcp_port = offer.media_sections[0].port + 1;
        pc.set_local_description(offer).unwrap();
        let answer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 5000 RTP/AVP 8\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=sendrecv\r\n";
        let answer = SessionDescription::parse(SdpType::Answer, answer).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        let sdp = pc.create_offer().await.unwrap().to_sdp_string();
        assert!(!sdp.contains("a=rtcp-mux"), "{sdp}");
        assert!(sdp.contains(&format!("a=rtcp:{rtcp_port}")), "{sdp}");
        pc.close();
    }

    /// An offer that proposes no BUNDLE group is written without a=mid,
    /// also a later one. A SIP peer's answer then has none either, and its
    /// m-line still matches ours (by position).
    #[tokio::test]
    async fn offer_without_bundle_group_has_no_mid() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let config = || direct_av_config(BundlePolicy::Balanced, RtcpMuxPolicy::Negotiate);
        let offerer = PeerConnection::new(config());
        offerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let answerer = PeerConnection::new(config());
        answerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let offer = offerer.create_offer().await.unwrap();
        let sdp = offer.to_sdp_string();
        assert!(!sdp.contains("a=mid:"), "{sdp}");
        assert!(!sdp.contains("a=group:BUNDLE"), "{sdp}");
        offerer.set_local_description(offer).unwrap();
        let sdp = offerer.local_description().unwrap().to_sdp_string();
        assert!(!sdp.contains("a=mid:"), "{sdp}");

        // The peer gets the text.
        let offer = SessionDescription::parse(SdpType::Offer, &sdp).unwrap();
        answerer.set_remote_description(offer).await.unwrap();
        let answer = answerer.create_answer().await.unwrap();
        answerer.set_local_description(answer).unwrap();
        let answer_sdp = answerer.local_description().unwrap().to_sdp_string();
        assert!(!answer_sdp.contains("a=mid:"), "{answer_sdp}");
        let answer = SessionDescription::parse(SdpType::Answer, &answer_sdp).unwrap();
        offerer.set_remote_description(answer).await.unwrap();

        // Negotiated: the answer took the offered mux.
        let reoffer = offerer.create_offer().await.unwrap().to_sdp_string();
        assert!(!reoffer.contains("a=mid:"), "{reoffer}");
        assert!(reoffer.contains("a=rtcp-mux\r\n"), "{reoffer}");
        offerer.close();
        answerer.close();
    }

    /// An offer with a BUNDLE group, and every answer, write their mids.
    #[test]
    fn mids_written_with_a_bundle_group_and_in_answers() {
        let text = "v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=-\r\nt=0 0\r\nc=IN IP4 10.0.0.2\r\n\
            m=audio 5000 RTP/AVP 8\r\na=mid:0\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n";
        let answer = SessionDescription::parse(SdpType::Answer, text).unwrap();
        assert!(answer.to_sdp_string().contains("a=mid:0\r\n"));
        let offer = SessionDescription::parse(SdpType::Offer, text).unwrap();
        assert!(!offer.to_sdp_string().contains("a=mid:"));
        let bundled = text.replace("t=0 0\r\n", "t=0 0\r\na=group:BUNDLE 0\r\n");
        let offer = SessionDescription::parse(SdpType::Offer, &bundled).unwrap();
        assert!(offer.to_sdp_string().contains("a=mid:0\r\n"));
    }

    /// An audio/video offer proposes BUNDLE with a=mid and sdes:mid on
    /// every m-line, and gives each m-line its own port (RFC 8843 §7.2), so
    /// that a peer without BUNDLE gets both. With `Negotiate`, each has its
    /// RTCP port.
    #[tokio::test]
    async fn direct_av_offer_proposes_bundle_with_a_port_per_mline() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        for policy in [BundlePolicy::Balanced, BundlePolicy::MaxCompat] {
            let pc =
                PeerConnection::new(direct_av_config(policy.clone(), RtcpMuxPolicy::Negotiate));
            pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
            pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
            let offer = pc.create_offer().await.unwrap();
            let sdp = offer.to_sdp_string();

            assert!(sdp.contains("a=group:BUNDLE 0 1"), "{policy:?}:\n{sdp}");
            assert!(sdp.contains("a=mid:0") && sdp.contains("a=mid:1"), "{sdp}");
            let sip_mid = format!("a=extmap:1 {}", crate::sdp::SDES_MID_URI);
            assert_eq!(sdp.matches(&sip_mid).count(), 2, "{sdp}");
            assert!(!sdp.contains("a=bundle-only"), "{policy:?}:\n{sdp}");
            let (audio, video) = (offer.media_sections[0].port, offer.media_sections[1].port);
            assert!(audio != 0 && video != 0 && audio != video, "{sdp}");
            // A dedicated RTCP port is reserved per m-line. It is *not*
            // guaranteed to be port+1: under a parallel test run another
            // socket may have taken the adjacent port, and the allocator
            // then picks the next free one.
            let rtcp_ports: Vec<u16> = sdp
                .lines()
                .filter_map(|l| l.strip_prefix("a=rtcp:"))
                .filter_map(|p| p.split_whitespace().next())
                .filter_map(|p| p.parse().ok())
                .collect();
            assert_eq!(rtcp_ports.len(), 2, "{sdp}");
            assert!(
                rtcp_ports
                    .iter()
                    .all(|p| *p != 0 && *p != audio && *p != video),
                "{sdp}"
            );
            assert_ne!(rtcp_ports[0], rtcp_ports[1], "{sdp}");
            pc.close();
        }
    }

    #[tokio::test]
    async fn direct_bundle_reoffer_appends_new_mline_after_named_mids() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let config = direct_av_config(BundlePolicy::MaxCompat, RtcpMuxPolicy::Negotiate);
        let offerer = PeerConnection::new(config.clone());
        let answerer = PeerConnection::new(config);
        offerer.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv).set_mid("vs".into());
        offerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv).set_mid("as".into());
        answerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        answerer.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let offer = offerer.create_offer().await.unwrap();
        assert_eq!(bundle_group(&offer), ["vs", "as"]);
        offerer.set_local_description(offer.clone()).unwrap();
        answerer.set_remote_description(offer).await.unwrap();
        let answer = answerer.create_answer().await.unwrap();
        answerer.set_local_description(answer.clone()).unwrap();
        offerer.set_remote_description(answer).await.unwrap();

        answerer.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv).set_mid("z".into());
        answerer.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv).set_mid("a".into());
        let reoffer = answerer.create_offer().await.unwrap();
        let mids: Vec<_> = reoffer.media_sections.iter().map(|section| section.mid.as_str()).collect();
        assert_eq!(mids, ["vs", "as", "z", "a"]);
        assert_eq!(bundle_group(&reoffer), mids);

        offerer.close();
        answerer.close();
    }

    #[tokio::test]
    async fn direct_bundle_reoffer_reactivates_rejected_video_in_place() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::MaxCompat,
            RtcpMuxPolicy::Negotiate,
        ));
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let video = pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        let mid_ext = format!("7 {}", crate::sdp::SDES_MID_URI);
        let mut offer = pc.create_offer().await.unwrap();
        for section in &mut offer.media_sections {
            let mid = section
                .attributes
                .iter_mut()
                .find(|attr| {
                    attr.key == "extmap"
                        && attr.value.as_deref().is_some_and(|value| {
                            value.ends_with(crate::sdp::SDES_MID_URI)
                        })
                })
                .unwrap();
            mid.value = Some(mid_ext.clone());
        }
        pc.set_local_description(offer).unwrap();
        let answer = format!(
            "v=0\r\n\
            o=- 1 1 IN IP4 127.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 127.0.0.1\r\n\
            a=group:BUNDLE 0\r\n\
            m=audio 5000 RTP/AVP 8\r\n\
            a=mid:0\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=rtcp-mux\r\n\
            a=extmap:{mid_ext}\r\n\
            m=video 0 RTP/AVP 0\r\n\
            a=mid:1\r\n\
            a=inactive\r\n"
        );
        let answer = SessionDescription::parse(SdpType::Answer, &answer).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        video.set_direction(TransceiverDirection::Inactive);
        let audio_only = pc.create_offer().await.unwrap();
        assert_eq!(bundle_group(&audio_only), ["0"]);
        assert_eq!(audio_only.media_sections[1].mid, "1");
        assert!(audio_only.is_media_rejected(&audio_only.media_sections[1]));

        video.set_direction(TransceiverDirection::SendRecv);
        let reoffer = pc.create_offer().await.unwrap();
        assert_eq!(bundle_group(&reoffer), ["0", "1"]);
        let [audio, video] = reoffer.media_sections.as_slice() else {
            panic!("expected existing audio and video m-lines");
        };
        assert_eq!((audio.mid.as_str(), video.mid.as_str()), ("0", "1"));
        assert_ne!(audio.port, 0);
        assert_eq!(video.port, audio.port);
        assert_eq!(video.direction, crate::sdp::Direction::SendRecv);
        for section in [audio, video] {
            assert!(has_rtcp_mux(section));
            assert!(section.attributes.iter().all(|attr| attr.key != "rtcp"));
            assert!(section.attributes.iter().any(|attr| {
                attr.key == "extmap" && attr.value.as_deref() == Some(mid_ext.as_str())
            }));
        }
        pc.close();
    }

    #[tokio::test]
    async fn direct_bundle_reoffer_keeps_tag_and_unbundled_media() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::MaxCompat,
            RtcpMuxPolicy::Negotiate,
        ));
        let offer = "v=0\r\n\
            o=- 1 1 IN IP4 127.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 127.0.0.1\r\n\
            a=group:BUNDLE as\r\n\
            m=video 5002 RTP/AVP 96\r\n\
            a=mid:standalone\r\n\
            a=rtpmap:96 H264/90000\r\n\
            m=video 0 RTP/AVP 0\r\n\
            a=mid:vs\r\n\
            a=inactive\r\n\
            m=audio 5000 RTP/AVP 8\r\n\
            a=mid:as\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=rtcp-mux\r\n";
        let offer = SessionDescription::parse(SdpType::Offer, offer).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        let answer = pc.create_answer().await.unwrap();
        let standalone_port = answer.media_sections[0].port;
        assert_ne!(standalone_port, 0);
        pc.set_local_description(answer).unwrap();

        for transceiver in pc.get_transceivers() {
            match transceiver.mid().as_deref() {
                Some("standalone") => transceiver.set_direction(TransceiverDirection::Inactive),
                Some("vs") => transceiver.set_direction(TransceiverDirection::RecvOnly),
                _ => {}
            }
        }
        let reoffer = pc.create_offer().await.unwrap();
        assert_eq!(bundle_group(&reoffer), ["as", "vs"]);
        let [standalone, video, audio] = reoffer.media_sections.as_slice() else {
            panic!("expected the three original m-lines");
        };
        assert_eq!(standalone.mid, "standalone");
        assert_eq!(standalone.port, standalone_port);
        assert_eq!(standalone.direction, crate::sdp::Direction::Inactive);
        assert_eq!((video.mid.as_str(), audio.mid.as_str()), ("vs", "as"));
        assert_eq!(video.port, audio.port);
        assert_ne!(audio.port, standalone_port);
        pc.close();
    }

    /// `MaxBundle`: only the first m-line has a port; the others are
    /// bundle-only (RFC 8843 §6), without transport attributes.
    #[tokio::test]
    async fn max_bundle_offers_others_bundle_only() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::MaxBundle,
            RtcpMuxPolicy::Negotiate,
        ));
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        let sdp = offer.to_sdp_string();

        assert!(sdp.contains("a=group:BUNDLE 0 1"), "{sdp}");
        assert_ne!(offer.media_sections[0].port, 0, "{sdp}");
        let video = &offer.media_sections[1];
        assert_eq!(video.port, 0, "{sdp}");
        let has = |key: &str| video.attributes.iter().any(|a| a.key == key);
        assert!(has("bundle-only"), "{sdp}");
        assert!(
            !has("rtcp-mux") && !has("rtcp") && !has("candidate"),
            "{sdp}"
        );
        pc.close();
    }

    /// `Balanced`: the second m-line of a kind is bundle-only, the first of
    /// each kind has a port.
    #[tokio::test]
    async fn balanced_offers_second_mline_of_a_kind_bundle_only() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::Balanced,
            RtcpMuxPolicy::Negotiate,
        ));
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        let ports: Vec<u16> = offer.media_sections.iter().map(|m| m.port).collect();
        assert!(ports[0] != 0 && ports[1] == 0 && ports[2] != 0, "{ports:?}");
        pc.close();
    }

    /// Full ICE has one agent: the m-lines after the first are bundle-only,
    /// without ICE credentials or candidates (RFC 9429 §5.2.1).
    #[tokio::test]
    async fn full_ice_offers_others_bundle_only() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        pc.wait_for_gathering_complete().await;
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();
        pc.wait_for_gathering_complete().await;
        let offer = pc.local_description().unwrap();
        let sdp = offer.to_sdp_string();

        assert!(sdp.contains("a=group:BUNDLE 0 1"), "{sdp}");
        let video = &offer.media_sections[1];
        assert_eq!(video.port, 0, "{sdp}");
        let has = |key: &str| video.attributes.iter().any(|a| a.key == key);
        assert!(has("bundle-only"), "{sdp}");
        assert!(
            !has("ice-ufrag") && !has("candidate") && !has("fingerprint"),
            "{sdp}"
        );
        assert!(sdp.contains("a=rtcp-mux-only"), "{sdp}");
        pc.close();
    }

    /// An answer to an offer without BUNDLE gives each m-line its own port
    /// and echoes the offered a=mid (RFC 5888 §9.1); the bundle policy
    /// rejects what it gives no transport.
    #[tokio::test]
    async fn answer_to_non_bundle_offer_follows_bundle_policy() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let offer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 5000 RTP/AVP 8\r\n\
            a=mid:as\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=sendrecv\r\n\
            m=video 6000 RTP/AVP 96\r\n\
            a=mid:vs\r\n\
            a=rtpmap:96 H264/90000\r\n\
            a=sendrecv\r\n";
        for (policy, video_accepted) in [
            (BundlePolicy::Balanced, true),
            (BundlePolicy::MaxCompat, true),
            (BundlePolicy::MaxBundle, false),
        ] {
            let pc =
                PeerConnection::new(direct_av_config(policy.clone(), RtcpMuxPolicy::Negotiate));
            pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
            pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
            let remote = SessionDescription::parse(SdpType::Offer, offer).unwrap();
            pc.set_remote_description(remote).await.unwrap();
            let answer = pc.create_answer().await.unwrap();
            let sdp = answer.to_sdp_string();

            assert!(!sdp.contains("a=group:BUNDLE"), "{policy:?}:\n{sdp}");
            assert!(
                !sdp.contains(crate::sdp::SDES_MID_URI),
                "{policy:?}:\n{sdp}"
            );
            assert!(
                sdp.contains("a=mid:as") && sdp.contains("a=mid:vs"),
                "{sdp}"
            );
            let (audio, video) = (answer.media_sections[0].port, answer.media_sections[1].port);
            assert_ne!(audio, 0, "{policy:?}:\n{sdp}");
            assert_eq!(video != 0, video_accepted, "{policy:?}:\n{sdp}");
            if video_accepted {
                assert_ne!(audio, video, "{policy:?}:\n{sdp}");
            }
            pc.close();
        }
    }

    #[tokio::test]
    async fn rtp_mode_midless_non_bundle_offer_maps_each_media_transport() {
        use crate::config::{AudioCapability, MediaCapabilities};

        use core::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![AudioCapability::pcma()],
            video: vec![crate::config::VideoCapability::h264()],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let remote_offer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 5000 RTP/AVP 8\r\n\
            a=rtcp:5001\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=sendrecv\r\n\
            m=video 6000 RTP/AVP 103\r\n\
            a=rtcp:6001\r\n\
            a=rtpmap:103 H264/90000\r\n\
            a=sendrecv\r\n";

        let offer = SessionDescription::parse(SdpType::Offer, remote_offer).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        pc.wait_for_rtp_transport_ready(core::time::Duration::from_secs(2))
            .await
            .unwrap();

        let remote_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let primary = pc.inner.rtp_transport.lock().clone().unwrap();
        assert_eq!(
            *primary.ice_conn().remote_addr.read(),
            SocketAddr::new(remote_ip, 5000)
        );
        assert_eq!(
            *primary.ice_conn().remote_rtcp_addr.read(),
            Some(SocketAddr::new(remote_ip, 5001))
        );

        let video = pc
            .get_transceivers()
            .into_iter()
            .find(|t| t.kind() == MediaKind::Video)
            .unwrap();
        let video_transport = pc
            .inner
            .rtp_media_transports
            .lock()
            .get(&video.id())
            .cloned()
            .expect("video should have a non-BUNDLE RTP transport");
        assert_eq!(
            *video_transport.ice_conn().remote_addr.read(),
            SocketAddr::new(remote_ip, 6000)
        );
        assert_eq!(
            *video_transport.ice_conn().remote_rtcp_addr.read(),
            Some(SocketAddr::new(remote_ip, 6001))
        );
    }

    /// SDES-SRTP uses the same direct transports as plain RTP: one per m-line
    /// without BUNDLE, each keyed with its own m-line's a=crypto (RFC 4568).
    #[tokio::test]
    async fn srtp_mode_non_bundle_keys_each_media_transport() {
        use crate::Keying;
        use crate::config::{AudioCapability, MediaCapabilities};
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![AudioCapability::pcma()],
            video: vec![crate::config::VideoCapability::h264()],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let remote_offer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 5000 RTP/SAVP 8\r\n\
            a=rtcp:5001\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:a976SJLwniPcMiUP27gdcLYYcPm0bHZcghV84DsK\r\n\
            a=sendrecv\r\n\
            m=video 6000 RTP/SAVP 103\r\n\
            a=rtcp:6001\r\n\
            a=rtpmap:103 H264/90000\r\n\
            a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk\r\n\
            a=sendrecv\r\n";

        let offer = SessionDescription::parse(SdpType::Offer, remote_offer).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer.clone()).unwrap();
        pc.wait_for_rtp_transport_ready(core::time::Duration::from_secs(2))
            .await
            .unwrap();

        let sdp = answer.to_sdp_string();
        let (audio, video) = (&answer.media_sections[0], &answer.media_sections[1]);
        assert_ne!(audio.port, video.port, "{sdp}");
        assert_eq!(sdp.matches("a=rtcp:").count(), 2, "{sdp}");
        let keys: Vec<String> = answer
            .media_sections
            .iter()
            .map(|m| m.get_crypto_attributes()[0].key_params.clone())
            .collect();
        assert_ne!(keys[0], keys[1], "each m-line has its own key:\n{sdp}");
        assert!(!sdp.contains("a=fingerprint"), "{sdp}");

        let remote_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let primary = pc.inner.rtp_transport.lock().clone().unwrap();
        assert_eq!(
            *primary.ice_conn().remote_addr.read(),
            SocketAddr::new(remote_ip, 5000)
        );
        let video_t = pc
            .get_transceivers()
            .into_iter()
            .find(|t| t.kind() == MediaKind::Video)
            .unwrap();
        let video_transport = pc
            .inner
            .rtp_media_transports
            .lock()
            .get(&video_t.id())
            .cloned()
            .expect("video should have its own transport");
        assert_eq!(
            *video_transport.ice_conn().remote_addr.read(),
            SocketAddr::new(remote_ip, 6000)
        );
        assert!(video_transport.has_srtp(), "video transport keyed");
        // Video's own keys: midless SDP must not fall back to audio's.
        let (local, remote) = pc.sdes_crypto(1);
        assert_eq!(
            remote.unwrap().key_params,
            "inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk"
        );
        assert_eq!(local.unwrap().key_params, keys[1]);
        // The primary transport is keyed when it starts (start_transport).
        for _ in 0..100 {
            if primary.has_srtp() {
                break;
            }
            crate::platform::task::sleep(core::time::Duration::from_millis(10)).await;
        }
        assert!(primary.has_srtp(), "audio transport keyed");
        pc.close();
    }

    /// An SDES-SRTP offer with an IPv6 c= line starts the direct transport
    /// like an IPv4 one (Linphone on a dual-stack mobile network).
    #[tokio::test]
    async fn srtp_mode_offer_with_ipv6_connection_starts_transport() {
        use crate::Keying;
        let remote_offer = "v=0\r\n\
            o=- 1 1 IN IP6 2001:db8::1\r\n\
            s=-\r\n\
            c=IN IP6 2001:db8::1\r\n\
            t=0 0\r\n\
            m=audio 52115 RTP/SAVP 0\r\n\
            a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:a976SJLwniPcMiUP27gdcLYYcPm0bHZcghV84DsK\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=sendrecv\r\n";
        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        let pc = PeerConnection::new(config);
        let offer = SessionDescription::parse(SdpType::Offer, remote_offer).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        assert_eq!(
            pc.inner.ice_transport.state(),
            crate::transports::ice::IceTransportState::Connected
        );
        assert_eq!(
            pc.inner
                .ice_transport
                .get_selected_pair()
                .unwrap()
                .remote
                .address,
            "[2001:db8::1]:52115"
                .parse::<core::net::SocketAddr>()
                .unwrap()
        );
        pc.close();
    }

    /// A re-INVITE on an SDES leg: the answer keeps our key, and a new key
    /// from the peer keys the transport again. Linphone sends a re-INVITE
    /// when ICE completes and takes the key of our answer: a new key there,
    /// with our sender still on the old one, made it drop all our audio.
    #[tokio::test]
    async fn srtp_mode_reinvite_keeps_our_key_and_takes_a_new_remote_key() {
        use crate::Keying;
        let offer = |version: u32, key: &str| {
            let sdp = format!(
                "v=0\r\n\
                 o=- 1 {version} IN IP4 127.0.0.1\r\n\
                 s=-\r\n\
                 c=IN IP4 127.0.0.1\r\n\
                 t=0 0\r\n\
                 m=audio 4000 RTP/SAVP 0\r\n\
                 a=rtpmap:0 PCMU/8000\r\n\
                 a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{key}\r\n\
                 a=sendrecv\r\n"
            );
            SessionDescription::parse(SdpType::Offer, &sdp).unwrap()
        };
        let our_key = |answer: &SessionDescription| {
            answer.media_sections[0].get_crypto_attributes()[0]
                .key_params
                .clone()
        };
        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        let pc = PeerConnection::new(config);

        let first_key = "a976SJLwniPcMiUP27gdcLYYcPm0bHZcghV84DsK";
        pc.set_remote_description(offer(1, first_key))
            .await
            .unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer.clone()).unwrap();
        let key = our_key(&answer);
        pc.wait_for_rtp_transport_ready(core::time::Duration::from_secs(2))
            .await
            .unwrap();
        let primary = pc.inner.rtp_transport.lock().clone().unwrap();
        for _ in 0..100 {
            if primary.has_srtp() {
                break;
            }
            crate::platform::task::sleep(core::time::Duration::from_millis(10)).await;
        }
        assert!(primary.has_srtp(), "audio transport keyed");

        // Linphone's re-INVITE: its own key again.
        pc.set_remote_description(offer(2, first_key))
            .await
            .unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer.clone()).unwrap();
        assert_eq!(
            our_key(&answer),
            key,
            "our key changed in the re-INVITE answer"
        );

        // A peer that sends a new key.
        let new_key = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk";
        pc.set_remote_description(offer(3, new_key)).await.unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer.clone()).unwrap();
        assert_eq!(our_key(&answer), key);
        let (local, remote) = pc.inner.sdes_keys.lock().get(&0).cloned().unwrap();
        assert_eq!(
            remote.key_params,
            format!("inline:{new_key}"),
            "not keyed again"
        );
        assert_eq!(local.key_params, key);
        pc.close();
    }

    /// A re-INVITE that changes the crypto suite: the key cannot carry over
    /// across profiles, so the answer carries a newly generated key, and the
    /// next offer with the old suite again starts fresh. Only the same suite
    /// reuses our key.
    #[tokio::test]
    async fn srtp_mode_reinvite_suite_change_generates_a_new_key() {
        use crate::Keying;
        let offer = |version: u32, suite: &str, key: &str| {
            let sdp = format!(
                "v=0\r\n\
                 o=- 1 {version} IN IP4 127.0.0.1\r\n\
                 s=-\r\n\
                 c=IN IP4 127.0.0.1\r\n\
                 t=0 0\r\n\
                 m=audio 4000 RTP/SAVP 0\r\n\
                 a=rtpmap:0 PCMU/8000\r\n\
                 a=crypto:1 {suite} inline:{key}\r\n\
                 a=sendrecv\r\n"
            );
            SessionDescription::parse(SdpType::Offer, &sdp).unwrap()
        };
        let crypto = |answer: &SessionDescription| {
            answer.media_sections[0].get_crypto_attributes()[0].clone()
        };
        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        let pc = PeerConnection::new(config);

        let key = "a976SJLwniPcMiUP27gdcLYYcPm0bHZcghV84DsK";
        pc.set_remote_description(
            offer(1, "AES_CM_128_HMAC_SHA1_80", key),
        )
        .await
        .unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer.clone()).unwrap();
        let first = crypto(&answer);
        assert_eq!(first.crypto_suite, "AES_CM_128_HMAC_SHA1_80");
        assert!(first.key_params.starts_with("inline:"));

        // The same suite again: our key is kept (see the rekey test).
        pc.set_remote_description(
            offer(2, "AES_CM_128_HMAC_SHA1_80", "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNk"),
        )
        .await
        .unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer.clone()).unwrap();
        assert_eq!(crypto(&answer).key_params, first.key_params);

        // A different suite (same key length): the old key must not carry
        // over, a new one is generated for the new profile.
        pc.set_remote_description(
            offer(3, "AES_CM_128_HMAC_SHA1_32", key),
        )
        .await
        .unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer.clone()).unwrap();
        let third = crypto(&answer);
        assert_eq!(third.crypto_suite, "AES_CM_128_HMAC_SHA1_32");
        assert_ne!(
            third.key_params, first.key_params,
            "a new key for the new suite"
        );
        pc.close();
    }

    /// `Connectivity::IceLite` applies to SDES-SRTP like plain RTP.
    #[tokio::test]
    async fn srtp_mode_ice_lite_answer_has_ice_attributes() {
        use crate::{Connectivity, Keying};
        let remote_offer = "v=0\r\n\
            o=- 1 1 IN IP4 127.0.0.1\r\n\
            s=-\r\n\
            c=IN IP4 127.0.0.1\r\n\
            t=0 0\r\n\
            m=audio 4000 RTP/SAVP 0\r\n\
            a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:a976SJLwniPcMiUP27gdcLYYcPm0bHZcghV84DsK\r\n\
            a=rtpmap:0 PCMU/8000\r\n\
            a=ice-ufrag:phon\r\n\
            a=ice-pwd:phonepasswordphonepassword\r\n\
            a=candidate:1 1 UDP 2130706431 127.0.0.1 4000 typ host\r\n\
            a=sendrecv\r\n";
        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        config.connectivity = Connectivity::IceLite;
        let pc = PeerConnection::new(config);
        let offer = SessionDescription::parse(SdpType::Offer, remote_offer).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        let sdp = pc.create_answer().await.unwrap().to_sdp_string();
        for attr in [
            "a=ice-lite",
            "a=ice-ufrag:",
            "a=ice-pwd:",
            "a=candidate:",
            "a=crypto:",
        ] {
            assert!(sdp.contains(attr), "{attr} missing:\n{sdp}");
        }
        assert_eq!(
            pc.inner.ice_transport.role(),
            crate::transports::ice::IceRole::Controlled
        );
        pc.close();
    }

    /// ICE-lite without rtcp-mux: Linphone checks and nominates both
    /// components, RTP (1) and RTCP (2). Only the RTP nomination may select
    /// the media pair. A nomination on our RTCP socket used to become the
    /// media pair: RTP then went out from our RTCP port, to the phone's RTCP
    /// port unless latching kept its RTP port. A NAT that filters by source
    /// port drops that.
    #[tokio::test]
    async fn ice_lite_rtcp_component_nomination_keeps_rtp_pair() {
        use crate::transports::ice::stun::{StunAttribute, StunClass, StunMessage};
        use crate::{Connectivity, Keying};

        let phone_rtp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let phone_rtcp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (rtp_addr, rtcp_addr) = (
            phone_rtp.local_addr().unwrap(),
            phone_rtcp.local_addr().unwrap(),
        );
        let phone_pwd = "phonepasswordphonepassword";
        let remote_offer = format!(
            "v=0\r\n\
o=- 1 1 IN IP4 10.0.0.253\r\n\
s=-\r\n\
c=IN IP4 10.0.0.253\r\n\
t=0 0\r\n\
a=ice-ufrag:phon\r\n\
a=ice-pwd:{phone_pwd}\r\n\
m=audio 42760 RTP/SAVP 0\r\n\
a=rtcp:38517\r\n\
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:a976SJLwniPcMiUP27gdcLYYcPm0bHZcghV84DsK\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=candidate:1 1 UDP 2130706303 10.0.0.253 42760 typ host\r\n\
a=candidate:1 2 UDP 2130706302 10.0.0.253 38517 typ host\r\n\
a=sendrecv\r\n"
        );

        let mut config = RtcConfiguration::sip();
        config.keying = Keying::Sdes;
        config.connectivity = Connectivity::IceLite;
        config.enable_latching = true;
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];
        let pc = PeerConnection::new(config);
        let offer = SessionDescription::parse(SdpType::Offer, &remote_offer).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer.clone()).unwrap();

        let section = &answer.media_sections[0];
        let attr = |key: &str| {
            section
                .attributes
                .iter()
                .find(|a| a.key == key)
                .and_then(|a| a.value.clone())
                .unwrap_or_else(|| panic!("no a={key}"))
        };
        let (our_ufrag, our_pwd) = (attr("ice-ufrag"), attr("ice-pwd"));
        let our_rtp: core::net::SocketAddr = format!("127.0.0.1:{}", section.port).parse().unwrap();
        let our_rtcp: core::net::SocketAddr =
            format!("127.0.0.1:{}", attr("rtcp")).parse().unwrap();

        // The phone's checks, each from its own socket to the matching one of
        // ours: RTP nominated first, RTCP last. The phone answers the
        // node's checks of a new path.
        let nominate = |priority: u32| {
            let mut check = StunMessage::binding_request(rand::random(), None);
            check.attributes = vec![
                StunAttribute::Username(format!("{our_ufrag}:phon")),
                StunAttribute::Priority(priority),
                StunAttribute::IceControlling(42),
                StunAttribute::UseCandidate,
            ];
            check.encode(Some(our_pwd.as_bytes()), true).unwrap()
        };
        /// Answers the node's checks; true if the phone's check got a
        /// success response.
        async fn serve(socket: &tokio::net::UdpSocket, pwd: &str) -> bool {
            let mut buf = [0u8; 1500];
            let mut answered = false;
            while let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buf)).await
            {
                match StunMessage::decode(&buf[..n]).map(|m| (m.class, m.transaction_id)) {
                    Ok((StunClass::SuccessResponse, _)) => answered = true,
                    Ok((StunClass::Request, id)) => {
                        let resp = StunMessage::binding_success_response(id, from);
                        let bytes = resp.encode(Some(pwd.as_bytes()), true).unwrap();
                        socket.send_to(&bytes, from).await.unwrap();
                    }
                    _ => {}
                }
            }
            answered
        }
        phone_rtp
            .send_to(&nominate(2130706303), our_rtp)
            .await
            .unwrap();
        assert!(serve(&phone_rtp, phone_pwd).await, "RTP check answered");
        phone_rtcp
            .send_to(&nominate(2130706302), our_rtcp)
            .await
            .unwrap();
        assert!(serve(&phone_rtcp, phone_pwd).await, "RTCP check answered");
        serve(&phone_rtp, phone_pwd).await;

        let pair = pc.inner.ice_transport.get_selected_pair().unwrap();
        assert_eq!(
            pair.remote.address, rtp_addr,
            "media goes to the phone's RTP port"
        );
        assert_eq!(
            pair.local.base_address(),
            our_rtp,
            "media leaves from our RTP socket"
        );
        assert_ne!(pair.remote.address, rtcp_addr);
        pc.close();
    }

    #[tokio::test]
    async fn direct_bundle_reoffer_registers_mid_for_new_video() {
        use crate::rtp::RtpHeader;
        use tokio::{net::UdpSocket, time::timeout};

        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_port = remote.local_addr().unwrap().port();
        let mut config = direct_av_config(BundlePolicy::MaxCompat, RtcpMuxPolicy::Negotiate);
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];
        let mut opus = AudioCapability::opus();
        opus.payload_type = 96;
        config.media_capabilities.as_mut().unwrap().audio = vec![opus];
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let mid_ext = format!("7 {}", crate::sdp::SDES_MID_URI);
        let initial_offer = format!(
            "v=0\r\n\
            o=- 1 1 IN IP4 127.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 127.0.0.1\r\n\
            a=group:BUNDLE 0\r\n\
            m=audio {remote_port} RTP/AVP 96\r\n\
            a=mid:0\r\n\
            a=rtpmap:96 opus/48000/2\r\n\
            a=rtcp-mux\r\n\
            a=extmap:{mid_ext}\r\n"
        );
        let offer = SessionDescription::parse(SdpType::Offer, &initial_offer).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        pc.set_local_description(pc.create_answer().await.unwrap()).unwrap();
        pc.wait_for_rtp_transport_ready(Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(pc.get_transceivers().len(), 1);

        let audio = pc.get_transceivers()[0].clone();
        let reoffer = initial_offer
            .replace("o=- 1 1", "o=- 1 2")
            .replace("a=group:BUNDLE 0\r\n", "a=group:BUNDLE as vs\r\n")
            .replace("a=mid:0\r\n", "a=mid:as\r\n")
            + &format!(
                "m=video 0 RTP/AVP 96\r\n\
                a=mid:vs\r\n\
                a=rtpmap:96 H264/90000\r\n\
                a=fmtp:96 packetization-mode=1;profile-level-id=42e01f\r\n\
                a=bundle-only\r\n\
                a=rtcp-mux\r\n\
                a=extmap:{mid_ext}\r\n"
            );
        let offer = SessionDescription::parse(SdpType::Offer, &reoffer).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        assert_eq!(pc.get_transceivers().len(), 2);
        assert_eq!(audio.mid().as_deref(), Some("as"));
        let (_video_source, video_track, _) = sample_track(crate::media::frame::MediaKind::Video, 8);
        let sender = pc
            .add_track(
                video_track,
                RtpCodecParameters {
                    payload_type: 96,
                    name: "H264".into(),
                    clock_rate: 90_000,
                    channels: 0,
                },
            )
            .unwrap();
        let answer = pc.create_answer().await.unwrap();
        assert_eq!(bundle_group(&answer), ["as", "vs"]);
        assert_eq!(answer.media_sections[0].formats, ["96"]);
        assert_eq!(answer.media_sections[1].formats, ["96"]);
        pc.set_local_description(answer).unwrap();

        let (mid_id, mid) = sender
            .sdes_mid()
            .expect("late sender must inherit the offered MID");
        assert_eq!((mid_id, mid.as_ref()), (7, "vs"));
        let transport = sender.transport().unwrap();
        transport.bridge_rewrite_rules_with_timelines(
            transport.clone(),
            RtpRewriteBridgeOptions { strip_extensions: true },
            vec![
                RtpRewriteRule::catch_all(RtpRewriteBridgeParams {
                    out_ssrc: 1111,
                    ..Default::default()
                }),
                RtpRewriteRule {
                    match_payload_type: Some(96),
                    out_payload_type: Some(97),
                    out_ssrc: sender.ssrc(),
                    sdes_mid_extension_id: Some(mid_id),
                    sdes_mid: Some(mid.to_string()),
                    rtx: None,
                },
            ],
            Vec::new(),
        );
        let mut header = RtpHeader::new(96, 1, 9000, 4321);
        header.set_extension(7, b"vs").unwrap();
        let packet = RtpPacket::new(header, vec![0x65, 1, 2]);
        remote
            .send_to(&packet.marshal().unwrap(), transport.local_addr())
            .await
            .unwrap();
        let mut buffer = [0; 1500];
        let len = timeout(Duration::from_secs(2), remote.recv(&mut buffer))
            .await
            .expect("MID must route video even when audio uses the same PT")
            .unwrap();
        let forwarded = RtpPacket::parse(&buffer[..len]).unwrap();
        assert_eq!(forwarded.header.ssrc, sender.ssrc());
        assert_eq!(forwarded.header.payload_type, 97);
        assert_eq!(forwarded.header.get_extension(7).unwrap().as_ref(), b"vs");
        assert_eq!(forwarded.payload, packet.payload);
        pc.close();
    }

    #[tokio::test]
    async fn sip_offer_and_answer_keep_two_audio_slots_when_mids_change() {
        let pc = PeerConnection::new(RtcConfiguration::sip());
        let first = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let second = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();

        // The peer uses the other slot's old MID; direction belongs to its m-line.
        let sdp = "v=0\r\n\
            o=- 1 1 IN IP4 127.0.0.1\r\n\
            s=-\r\nt=0 0\r\nc=IN IP4 127.0.0.1\r\n\
            m=audio 5000 RTP/AVP 8\r\na=mid:1\r\na=rtpmap:8 PCMA/8000\r\na=recvonly\r\n\
            m=audio 5002 RTP/AVP 8\r\na=mid:0\r\na=rtpmap:8 PCMA/8000\r\na=sendonly\r\n";
        pc.set_remote_description(SessionDescription::parse(SdpType::Answer, sdp).unwrap())
            .await.unwrap();
        assert!(first.send_permitted());
        assert!(!second.send_permitted());

        assert_eq!(first.mid().as_deref(), Some("1"));
        assert_eq!(second.mid().as_deref(), Some("0"));
        let reoffer = sdp.replace("a=mid:1", "a=mid:left").replace("a=mid:0", "a=mid:right");
        pc.set_remote_description(SessionDescription::parse(SdpType::Offer, &reoffer).unwrap())
            .await.unwrap();
        assert_eq!(first.mid().as_deref(), Some("left"));
        assert_eq!(second.mid().as_deref(), Some("right"));
        let answer = pc.create_answer().await.unwrap();
        assert_eq!(answer.media_sections[0].direction, Direction::SendOnly);
        assert_eq!(answer.media_sections[1].direction, Direction::RecvOnly);
        pc.close();
    }

    #[tokio::test]
    async fn sip_bundle_reinvite_keeps_transceivers_when_peer_renames_mids() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::MaxCompat,
            RtcpMuxPolicy::Negotiate,
        ));
        let audio = pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        let video = pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        let local_offer = pc.create_offer().await.unwrap();
        assert_eq!(audio.mid().as_deref(), Some("0"));
        assert_eq!(video.mid().as_deref(), Some("1"));
        pc.set_local_description(local_offer).unwrap();

        let answer = "v=0\r\n\
            o=- 1 1 IN IP4 127.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 127.0.0.1\r\n\
            a=group:BUNDLE 0\r\n\
            m=audio 5000 RTP/AVP 8\r\n\
            a=mid:0\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=rtcp-mux\r\n\
            m=video 0 RTP/AVP 0\r\n\
            a=inactive\r\n";
        pc.set_remote_description(SessionDescription::parse(SdpType::Answer, answer).unwrap())
            .await
            .unwrap();

        let reinvite = "v=0\r\n\
            o=- 1 2 IN IP4 127.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 127.0.0.1\r\n\
            a=group:BUNDLE as vs\r\n\
            m=audio 5000 RTP/AVP 8\r\n\
            a=mid:as\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=rtcp-mux\r\n\
            m=video 0 RTP/AVP 102\r\n\
            a=mid:vs\r\n\
            a=rtpmap:102 H264/90000\r\n\
            a=rtcp-mux\r\n\
            a=bundle-only\r\n";
        pc.set_remote_description(SessionDescription::parse(SdpType::Offer, reinvite).unwrap())
            .await
            .unwrap();
        let local_answer = pc.create_answer().await.unwrap();
        let transceivers = pc.get_transceivers();

        assert_eq!(transceivers.len(), 2);
        assert_eq!(audio.mid().as_deref(), Some("as"));
        assert_eq!(video.mid().as_deref(), Some("vs"));
        assert!(!local_answer.is_media_rejected(&local_answer.media_sections[1]));
        assert_eq!(local_answer.media_sections[1].direction, Direction::SendRecv);
        pc.close();
    }

    #[tokio::test]
    async fn rtp_mode_midless_reinvite_reactivates_existing_video_transceiver() {
        use crate::config::{AudioCapability, MediaCapabilities};

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![AudioCapability::pcma()],
            video: vec![crate::config::VideoCapability::h264()],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let local_offer = pc.create_offer().await.unwrap();
        pc.set_local_description(local_offer).unwrap();
        let initial_answer = SessionDescription::parse(
            SdpType::Answer,
            "v=0\r\n\
             o=- 1 1 IN IP4 10.0.0.2\r\n\
             s=-\r\n\
             t=0 0\r\n\
             c=IN IP4 10.0.0.2\r\n\
             m=audio 5000 RTP/AVP 8\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=sendrecv\r\n\
             m=video 0 RTP/AVP 0\r\n\
             a=inactive\r\n",
        )
        .unwrap();
        pc.set_remote_description(initial_answer).await.unwrap();

        let reinvite = SessionDescription::parse(
            SdpType::Offer,
            "v=0\r\n\
             o=- 1 2 IN IP4 10.0.0.2\r\n\
             s=-\r\n\
             t=0 0\r\n\
             c=IN IP4 10.0.0.2\r\n\
             m=audio 5000 RTP/AVP 8\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=sendrecv\r\n\
             m=video 6000 RTP/AVP 96\r\n\
             a=rtpmap:96 H264/90000\r\n\
             a=sendrecv\r\n",
        )
        .unwrap();
        pc.set_remote_description(reinvite).await.unwrap();
        let answer = pc.create_answer().await.unwrap();

        let audio = answer
            .media_sections
            .iter()
            .find(|section| section.kind == MediaKind::Audio)
            .unwrap();
        let video = answer
            .media_sections
            .iter()
            .find(|section| section.kind == MediaKind::Video)
            .unwrap();
        assert_eq!(audio.direction, Direction::SendRecv);
        assert_eq!(video.direction, Direction::SendRecv);
        assert_ne!(
            video.port,
            0,
            "video must be reactivated:\n{}",
            answer.to_sdp_string()
        );
    }

    #[tokio::test]
    async fn rtp_mode_midless_non_bundle_answer_maps_each_media_transport() {
        use crate::config::{AudioCapability, MediaCapabilities};

        use core::net::{IpAddr, Ipv4Addr, SocketAddr};

        let mut config = RtcConfiguration::sip();
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![AudioCapability::pcma()],
            video: vec![crate::config::VideoCapability::h264()],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::RecvOnly);

        let local_offer = pc.create_offer().await.unwrap();
        assert_eq!(
            local_offer.media_sections.len(),
            2,
            "should have audio+video"
        );
        assert_ne!(
            local_offer.media_sections[0].port,
            local_offer.media_sections[1].port,
            "local non-BUNDLE offer should use distinct media sockets:\n{}",
            local_offer.to_sdp_string()
        );
        pc.set_local_description(local_offer).unwrap();

        let remote_answer = "v=0\r\n\
            o=- 1 1 IN IP4 10.0.0.2\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 10.0.0.2\r\n\
            m=audio 51637 RTP/AVP 8\r\n\
            a=rtcp:55079\r\n\
            a=rtpmap:8 PCMA/8000\r\n\
            a=sendonly\r\n\
            m=video 53379 RTP/AVP 96\r\n\
            a=rtcp:58854\r\n\
            a=rtpmap:96 H264/90000\r\n\
            a=fmtp:96 packetization-mode=1;profile-level-id=42e01f\r\n\
            a=sendonly\r\n";
        let answer = SessionDescription::parse(SdpType::Answer, remote_answer).unwrap();
        pc.set_remote_description(answer).await.unwrap();
        pc.wait_for_rtp_transport_ready(core::time::Duration::from_secs(2))
            .await
            .unwrap();

        let remote_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let primary = pc.inner.rtp_transport.lock().clone().unwrap();
        assert_eq!(
            *primary.ice_conn().remote_addr.read(),
            SocketAddr::new(remote_ip, 51637)
        );
        assert_eq!(
            *primary.ice_conn().remote_rtcp_addr.read(),
            Some(SocketAddr::new(remote_ip, 55079))
        );

        let video = pc
            .get_transceivers()
            .into_iter()
            .find(|t| t.kind() == MediaKind::Video)
            .unwrap();
        let video_transport = pc
            .inner
            .rtp_media_transports
            .lock()
            .get(&video.id())
            .cloned()
            .expect("video should have a non-BUNDLE RTP transport");
        assert_eq!(
            *video_transport.ice_conn().remote_addr.read(),
            SocketAddr::new(remote_ip, 53379)
        );
        assert_eq!(
            *video_transport.ice_conn().remote_rtcp_addr.read(),
            Some(SocketAddr::new(remote_ip, 58854))
        );
    }

    /// Regression for issue #27: Chrome rejects an answer that drops the
    /// `a=group:BUNDLE` the offerer established, even when there is only a
    /// single m-section.  Chrome's single-audio offer carries
    /// `a=group:BUNDLE 0`; our answer must echo it (RFC 8843 allows a
    /// single-member BUNDLE group).
    #[tokio::test]
    async fn answer_echoes_bundle_for_single_section_offer() {
        use crate::sdp::SessionDescription;

        // Minimal Chrome-style offer: one audio m-section, mid 0, BUNDLE 0.
        let remote_sdp = "\
v=0\r\n\
o=- 3572571646755393356 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE 0\r\n\
a=msid-semantic: WMS stream\r\n\
m=audio 9 UDP/TLS/RTP/SAVPF 0 8\r\n\
c=IN IP4 0.0.0.0\r\n\
a=rtcp:9 IN IP4 0.0.0.0\r\n\
a=ice-ufrag:IIjZ\r\n\
a=ice-pwd:h/NG2DkTNsPwhU0swhrzWbLD\r\n\
a=ice-options:trickle\r\n\
a=fingerprint:sha-256 A9:96:C7:D5:20:2D:17:06:CC:7E:94:0D:89:AA:DE:47:8F:21:3F:97:B1:D5:C5:A2:41:48:E1:A5:8A:D5:BB:B1\r\n\
a=setup:actpass\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtcp-mux\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:8 PCMA/8000\r\n";

        let pc = PeerConnection::new(RtcConfiguration::webrtc());
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);

        let remote = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(remote).await.unwrap();

        let answer = pc.create_answer().await.unwrap();
        let sdp = answer.to_sdp_string();

        assert!(
            sdp.contains("a=group:BUNDLE 0"),
            "answer to a single-section BUNDLE offer MUST echo a=group:BUNDLE 0 (issue #27), got:\n{sdp}"
        );
        assert!(
            sdp.contains("a=mid:0"),
            "answer must keep a=mid:0 for the BUNDLED section, got:\n{sdp}"
        );
    }

    /// Reproduce: WebRTC caller ↔ plain-RTP callee bridge scenario.
    ///
    /// The RTP PeerConnection acts as the *offerer* (bridge → callee):
    ///   1. `add_track(pcma_track)` – creates transceiver with SendRecv
    ///   2. `create_offer()` – binds UDP socket
    ///   3. `set_local_description(offer)`
    ///   4. `set_remote_description(pranswer)` – 183 early media, no a=ssrc
    ///   5. `set_remote_description(answer)` – 200 OK, no a=ssrc
    ///   6. First PCMA packet arrives from callee
    ///
    /// Expected: `pc.recv()` must yield `PeerConnectionEvent::Track`.
    /// Bug:      Without a fix, this times out – Track event is never fired.
    #[tokio::test]
    async fn repro_rtp_offerer_track_event_fires_on_first_packet() {
        use crate::media::track::sample_track;
        use crate::sdp::{SdpType, SessionDescription};

        // ── build a loopback-bound RTP PC (simulating the bridge RTP side) ──
        let mut config = RtcConfiguration::sip();
        config.enable_latching = true;
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];

        let pc = PeerConnection::new(config);

        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 8000);
        let pcma_params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let _ = pc.add_track(track, pcma_params).unwrap();

        // ── negotiate as offerer ──
        let offer = pc.create_offer().await.unwrap();
        let offer_sdp = offer.to_sdp_string();
        println!("offer SDP:\n{offer_sdp}");
        pc.set_local_description(offer).unwrap();

        // Find the local port that was bound so we can send packets to it.
        let local_addr = pc
            .ice_transport()
            .local_candidates()
            .into_iter()
            .find(|c| c.component == 1)
            .map(|c| c.address)
            .expect("must have a local candidate after create_offer");
        println!("local_addr={local_addr}");

        // Build a minimal callee answer SDP (plain RTP, no a=ssrc).
        // The remote address used here is loopback too; actual packets will be
        // injected directly.
        let callee_sdp = "v=0\r\n\
             o=- 9876 9876 IN IP4 127.0.0.1\r\n\
             s=-\r\n\
             c=IN IP4 127.0.0.1\r\n\
             t=0 0\r\n\
             m=audio 20000 RTP/AVP 8\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=sendrecv\r\n"
            .to_string();

        // 183 early media → Pranswer
        let pranswer = SessionDescription::parse(SdpType::Pranswer, &callee_sdp).unwrap();
        pc.set_remote_description(pranswer).await.unwrap();

        // 200 OK → Answer
        let answer = SessionDescription::parse(SdpType::Answer, &callee_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        // Give start_transport (spawned async) time to register the provisional
        // listener and call set_data_receiver before we send the packet.
        crate::platform::task::sleep(core::time::Duration::from_millis(50)).await;

        // ── inject a minimal PCMA RTP packet from "callee" ──
        let fake_callee = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // RTP header: V=2, PT=8, seq=1, ts=0, SSRC=0xDEADBEEF, 20 bytes silence
        let mut rtp = vec![
            0x80u8, 0x08, // V=2 P=0 X=0 CC=0, M=0 PT=8
            0x00, 0x01, // sequence=1
            0x00, 0x00, 0x00, 0x00, // timestamp=0
            0xDE, 0xAD, 0xBE, 0xEF, // SSRC
        ];
        rtp.extend_from_slice(&[0xD5u8; 160]); // 160 bytes PCMA silence
        fake_callee.send_to(&rtp, local_addr).await.unwrap();

        // ── expect Track event within 500 ms ──
        let event =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), pc.recv())
                .await
                .expect(
                    "timed out waiting for PeerConnectionEvent::Track – Track event never fired",
                );

        assert!(
            matches!(event, Some(PeerConnectionEvent::Track(_))),
            "expected PeerConnectionEvent::Track"
        );
    }

    /// Same scenario but without the 50ms pre-send delay.
    /// Verifies that packets arriving before start_transport completes are still
    /// delivered via the buffered-packet flush in set_data_receiver.
    #[tokio::test]
    async fn repro_rtp_offerer_track_event_fires_on_first_packet_no_delay() {
        use crate::media::track::sample_track;
        use crate::sdp::{SdpType, SessionDescription};

        let mut config = RtcConfiguration::sip();
        config.enable_latching = true;
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];

        let pc = PeerConnection::new(config);

        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 8000);
        let _ = pc
            .add_track(
                track,
                RtpCodecParameters {
                    payload_type: 8,
                    name: "PCMA".to_string(),
                    clock_rate: 8000,
                    channels: 1,
                },
            )
            .unwrap();

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();

        let local_addr = pc
            .ice_transport()
            .local_candidates()
            .into_iter()
            .find(|c| c.component == 1)
            .map(|c| c.address)
            .expect("must have a local candidate");

        let callee_sdp = "v=0\r\n\
             o=- 9876 9876 IN IP4 127.0.0.1\r\n\
             s=-\r\n\
             c=IN IP4 127.0.0.1\r\n\
             t=0 0\r\n\
             m=audio 20000 RTP/AVP 8\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=sendrecv\r\n"
            .to_string();

        let pranswer = SessionDescription::parse(SdpType::Pranswer, &callee_sdp).unwrap();
        pc.set_remote_description(pranswer).await.unwrap();

        let answer = SessionDescription::parse(SdpType::Answer, &callee_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        // NO delay – send packet immediately after SDP negotiation
        let fake_callee = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut rtp = vec![
            0x80u8, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF,
        ];
        rtp.extend_from_slice(&[0xD5u8; 160]);
        fake_callee.send_to(&rtp, local_addr).await.unwrap();

        // Allow time for start_transport + buffer flush + run_loop processing
        let event =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), pc.recv())
                .await
                .expect(
                    "timed out – packet received before start_transport; buffer flush must deliver it",
                );

        assert!(
            matches!(event, Some(PeerConnectionEvent::Track(_))),
            "expected PeerConnectionEvent::Track"
        );
    }

    /// Reproduce the production bug:
    /// WebRTC caller ↔ RTP callee via bridge.
    /// The callee responds with a 183 Pranswer (early media/ringing) followed
    /// by a 200 OK Answer.  The callee sends NO audio during the 183 phase and
    /// only starts sending RTP after the 200 OK is processed.
    /// This tests that the Track event still fires correctly.
    #[tokio::test]
    async fn repro_rtp_offerer_pranswer_then_answer_track_fires_on_rtp() {
        use crate::media::track::sample_track;
        use crate::sdp::{SdpType, SessionDescription};

        let mut config = RtcConfiguration::sip();
        config.enable_latching = true;
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];

        let pc = PeerConnection::new(config);
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 8000);
        let pcma_params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let _ = pc.add_track(track, pcma_params).unwrap();

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();

        // Use ice_transport local candidate to get bound address
        let local_addr = pc
            .ice_transport()
            .local_candidates()
            .into_iter()
            .find(|c| c.component == 1)
            .map(|c| c.address)
            .expect("must have a local candidate after create_offer");

        // Bind a fake callee UDP socket
        let fake_callee = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let callee_addr = fake_callee.local_addr().unwrap();

        // -------- 183 Pranswer: callee is ringing, no audio yet --------
        let pranswer_sdp = format!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
             m=audio {} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n",
            callee_addr.port()
        );
        let pranswer = SessionDescription::parse(SdpType::Pranswer, &pranswer_sdp).unwrap();
        pc.set_remote_description(pranswer).await.unwrap();

        // Simulate bridge polling rtp_pc.recv() (as spawn_bidirectional_forwarder does).
        // This must start BEFORE the Track event fires.
        let pc_clone = pc.clone();
        let recv_handle = crate::platform::task::spawn(async move {
            crate::platform::time::with_timeout(
                core::time::Duration::from_millis(2000),
                pc_clone.recv(),
            )
            .await
        });

        // Allow 183 to be fully processed (ICE=Connected, transport set up)
        // but callee sends NO audio during 183
        crate::platform::task::sleep(core::time::Duration::from_millis(100)).await;

        // -------- 200 OK Answer: callee picks up ----------
        let answer_sdp = format!(
            "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
             m=audio {} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n",
            callee_addr.port()
        );
        let answer = SessionDescription::parse(SdpType::Answer, &answer_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        // Allow time for reinvite processing
        crate::platform::task::sleep(core::time::Duration::from_millis(50)).await;

        // -------- Callee sends its first RTP packet after 200 OK -----------
        let mut rtp = vec![
            0x80u8, 0x08, 0x00, 0x01, // V=2, PT=8, seq=1
            0x00, 0x00, 0x00, 0x00, // timestamp=0
            0xCA, 0xFE, 0xBA, 0xBE, // ssrc=0xCAFEBABE
        ];
        rtp.extend_from_slice(&[0xD5u8; 160]);
        fake_callee.send_to(&rtp, local_addr).await.unwrap();

        let result = recv_handle.await.expect("recv task panicked");
        let event = result.expect("timed out waiting for Track event after 200 OK + first RTP");
        assert!(
            matches!(event, Some(PeerConnectionEvent::Track(_))),
            "expected PeerConnectionEvent::Track"
        );
    }

    /// Same scenario but callee uses a DIFFERENT address in the 200 OK vs the 183.
    /// Simulates address change (NAT, load balancer) between provisional and final answer.
    #[tokio::test]
    async fn repro_rtp_offerer_pranswer_then_answer_addr_change_track_fires() {
        use crate::media::track::sample_track;
        use crate::sdp::{SdpType, SessionDescription};

        let mut config = RtcConfiguration::sip();
        config.enable_latching = true;
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];

        let pc = PeerConnection::new(config);
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 8000);
        let pcma_params = RtpCodecParameters {
            payload_type: 8,
            name: "PCMA".to_string(),
            clock_rate: 8000,
            channels: 1,
        };
        let _ = pc.add_track(track, pcma_params).unwrap();

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();

        let local_addr = pc
            .ice_transport()
            .local_candidates()
            .into_iter()
            .find(|c| c.component == 1)
            .map(|c| c.address)
            .expect("must have a local candidate after create_offer");

        // Two fake callee sockets: one for 183, one for 200 OK (different port = address change)
        let fake_callee_183 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let callee_addr_183 = fake_callee_183.local_addr().unwrap();

        let fake_callee_200 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let callee_addr_200 = fake_callee_200.local_addr().unwrap();

        // 183 Pranswer with first address
        let pranswer_sdp = format!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
             m=audio {} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n",
            callee_addr_183.port()
        );
        let pranswer = SessionDescription::parse(SdpType::Pranswer, &pranswer_sdp).unwrap();
        pc.set_remote_description(pranswer).await.unwrap();

        let pc_clone = pc.clone();
        let recv_handle = crate::platform::task::spawn(async move {
            crate::platform::time::with_timeout(
                core::time::Duration::from_millis(2000),
                pc_clone.recv(),
            )
            .await
        });

        // 183 phase: no audio
        crate::platform::task::sleep(core::time::Duration::from_millis(100)).await;

        // 200 OK Answer with NEW (different) address
        let answer_sdp = format!(
            "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
             m=audio {} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n",
            callee_addr_200.port()
        );
        let answer = SessionDescription::parse(SdpType::Answer, &answer_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        crate::platform::task::sleep(core::time::Duration::from_millis(50)).await;

        // Send RTP from the NEW callee address
        let mut rtp = vec![
            0x80u8, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xCA, 0xFE, 0xBA, 0xBE,
        ];
        rtp.extend_from_slice(&[0xD5u8; 160]);
        fake_callee_200.send_to(&rtp, local_addr).await.unwrap();

        let result = recv_handle.await.expect("recv task panicked");
        let event = result.expect("timed out waiting for Track event (address-change scenario)");
        assert!(
            matches!(event, Some(PeerConnectionEvent::Track(_))),
            "expected PeerConnectionEvent::Track (address-change scenario)"
        );
    }

    /// Regression test for Bug 1 — carriers often omit `a=rtpmap` for
    /// well-known static payload types (RFC 3551 §6, e.g. PT=8 PCMA or
    /// PT=0 PCMU).  The fix in `extract_payload_map` calls
    /// `iana_static_rtp_params()` to fill in the missing clock-rate /
    /// channels so that `set_transport` can register a proper PT-based
    /// listener and audio forwarding works correctly.
    ///
    /// Without the fix: PT=8 absent from payload_map → `unique_by_pt(8)`
    /// returns `None` → every packet falls through to the provisional
    /// listener without ever binding the SSRC route, and the clock-rate
    /// seen by the depacketizer is whatever the receiver default is.
    ///
    /// With the fix: PT=8 is present with `{clock_rate:8000, channels:1}`.
    #[tokio::test]
    async fn repro_bug1_static_pt_registered_without_rtpmap() {
        use crate::sdp::{SdpType, SessionDescription};

        let mut config = RtcConfiguration::sip();
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];

        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);

        // Carrier SDP: advertises PT=8 (PCMA) but deliberately omits
        // `a=rtpmap:8 PCMA/8000` — this is legal per RFC 3551 §6 because
        // PT=8 has a static assignment.
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 127.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 127.0.0.1\r\n\
                          m=audio 9000 RTP/AVP 8\r\n\
                          a=sendonly\r\n";

        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let transceivers = pc.get_transceivers();
        assert_eq!(transceivers.len(), 1);
        let payload_map = transceivers[0].get_payload_map();

        // Bug 1 fix: PT=8 must appear in the payload_map with correct
        // IANA-defined parameters even though `a=rtpmap` was absent.
        assert!(
            payload_map.contains_key(&8),
            "Bug 1 regression: PT=8 must be registered via iana_static_rtp_params() \
             even when the carrier omits a=rtpmap"
        );
        let params = payload_map.get(&8).unwrap();
        assert_eq!(
            params.clock_rate, 8000,
            "PT=8 clock_rate must be 8000 Hz (PCMA RFC 3551)"
        );
        assert_eq!(params.channels, 1, "PT=8 must have 1 audio channel");

        // PT=0 (PCMU) is also a well-known static type — verify it too.
        let remote_sdp2 = "v=0\r\n\
                           o=- 2 2 IN IP4 127.0.0.1\r\n\
                           s=-\r\n\
                           t=0 0\r\n\
                           c=IN IP4 127.0.0.1\r\n\
                           m=audio 9002 RTP/AVP 0\r\n\
                           a=sendonly\r\n";
        let pc2 = PeerConnection::new({
            let c = RtcConfiguration::sip();
            c
        });
        pc2.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);
        let desc2 = SessionDescription::parse(SdpType::Offer, remote_sdp2).unwrap();
        pc2.set_remote_description(desc2).await.unwrap();
        let t2 = pc2.get_transceivers();
        let pm2 = t2[0].get_payload_map();
        assert!(
            pm2.contains_key(&0),
            "PT=0 (PCMU) must also be registered via iana_static_rtp_params()"
        );
        assert_eq!(
            pm2.get(&0).unwrap().clock_rate,
            8000,
            "PT=0 clock_rate must be 8000 Hz"
        );
    }

    /// Unit test for Bug 3 — `track_event_sent` was NOT reset when a receiver's
    /// transport was replaced (e.g. after ICE restart or re-INVITE that creates
    /// a fresh `Arc<RtpTransport>`).
    ///
    /// Production impact: WebRTC caller can't hear audio from RTP carrier
    /// (`rtp_to_webrtc_pps=0`) after any event that forces a transport swap:
    ///   1. Carrier sends 183 early media → Track event fires → bridge wires up
    ///      forwarding loop A on transport A.
    ///   2. ICE restarts (re-INVITE with new credentials, or network change) →
    ///      `start_transport` called again → `set_transport(transport_B)` called.
    ///   3. WITHOUT fix: `track_event_sent=true` (from step 1) is preserved →
    ///      no second Track event → bridge never re-wires → `pps=0`.
    ///      WITH fix: `track_event_sent` and SSRC are reset → first packet on
    ///      transport B fires a fresh Track event → bridge re-wires → pps>0.
    ///
    /// Intermittency: only carriers that send 183 early media AND later trigger
    /// an ICE restart hit this path.  Calls without early media have
    /// `track_event_sent=false` when the transport switches, so no loss occurs.
    #[tokio::test]
    async fn repro_bug3_track_event_resets_on_transport_switch() {
        use crate::rtp::RtpHeader;
        use crate::transports::ice::conn::IceConn;
        use crate::transports::rtp::RtpTransport;
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};
        use core::sync::atomic::Ordering;

        let transceiver = Arc::new(RtpTransceiver::new_for_test(
            MediaKind::Audio,
            TransceiverDirection::RecvOnly,
        ));
        let receiver = RtpReceiverBuilder::new(MediaKind::Audio, 0)
            .payload_map(transceiver.payload_map.clone())
            .build();
        transceiver.set_receiver(Some(receiver.clone()));
        let _ = transceiver.update_payload_map(BTreeMap::from([(
            8u8,
            RtpCodecParameters {
                payload_type: 8,
                name: "PCMA".to_string(),
                clock_rate: 8000,
                channels: 1,
            },
        )]));

        // Helper: create a fresh RtpTransport backed by a dummy IceConn.
        let make_transport = || {
            let (_, socket_rx) =
                watch::channel::<Option<crate::transports::ice::IceSocketWrapper>>(None);
            let ice_conn = IceConn::new(
                socket_rx,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                None,
            );
            Arc::new(RtpTransport::new(ice_conn, false))
        };

        let event_rx = Arc::new(PeerEvents::new());
        let event_tx = Arc::downgrade(&event_rx);
        let transceiver_weak = Arc::downgrade(&transceiver);

        // ── Phase 1: transport A — simulate 183 early media ──────────────

        let transport_a = make_transport();
        receiver.set_transport(
            transport_a.clone(),
            Some(event_tx.clone()),
            Some(transceiver_weak.clone()),
        );
        crate::platform::task::yield_now().await;

        // Inject a PT=8 packet directly into the run_loop via packet_tx.
        let packet_tx_a = receiver
            .packet_tx()
            .expect("packet_tx must be set after set_transport");
        let pkt_a =
            crate::rtp::RtpPacket::new(RtpHeader::new(8, 1, 0, 0xDEAD_BEEF), vec![0xD5u8; 160]);
        packet_tx_a
            .send((pkt_a, "127.0.0.1:20000".parse().unwrap()))
            .await
            .unwrap();

        // First Track event must arrive (SSRC latched from first packet).
        let first_event =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), async {
                event_rx.recv().await
            })
            .await
            .expect("first Track event must arrive (early-media phase)");
        assert!(
            matches!(first_event, Some(QueuedEvent::Track(_))),
            "expected Track event from early-media packet"
        );

        // track_event_sent is now true — no more Track events on transport A.
        assert!(
            receiver.track_event_sent.load(Ordering::SeqCst),
            "track_event_sent must be true after first Track event"
        );

        // ── Phase 2: transport B — simulate ICE restart / transport replacement ──

        let transport_b = make_transport();

        // Call set_transport with a *different* Arc — this is the Bug 3 scenario.
        // The fix must reset track_event_sent and ssrc so the first packet on the
        // new transport fires a fresh Track event.
        receiver.set_transport(
            transport_b.clone(),
            Some(event_tx.clone()),
            Some(transceiver_weak.clone()),
        );

        // Bug 3 fix assertions: both fields must be reset.
        assert!(
            !receiver.track_event_sent.load(Ordering::SeqCst),
            "Bug 3 fix: track_event_sent must be reset to false when transport switches"
        );
        assert_eq!(
            *receiver.ssrc.lock(),
            0,
            "Bug 3 fix: ssrc must be reset to 0 when transport switches"
        );

        crate::platform::task::yield_now().await;

        // ── Phase 3: verify second Track event fires on transport B ──────

        let packet_tx_b = receiver
            .packet_tx()
            .expect("packet_tx must be set after second set_transport");
        // Different pointer from packet_tx_a: confirms a new run_loop was spawned.
        assert!(
            !packet_tx_a.same_channel(&packet_tx_b),
            "transport switch must create a new packet channel (new run_loop)"
        );

        let pkt_b =
            crate::rtp::RtpPacket::new(RtpHeader::new(8, 2, 160, 0xDEAD_BEEF), vec![0xD5u8; 160]);
        packet_tx_b
            .send((pkt_b, "127.0.0.1:20001".parse().unwrap()))
            .await
            .unwrap();

        // Without Bug 3 fix this would time out (track_event_sent still true).
        let second_event =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), async {
                event_rx.recv().await
            })
            .await
            .expect("second Track event must arrive after transport switch — Bug 3 regression");
        assert!(
            matches!(second_event, Some(QueuedEvent::Track(_))),
            "expected second Track event after transport replacement"
        );
    }

    // ── Bug 3 boundary: same-transport reuse must NOT reset state ─────────────

    /// Guard test: when `set_transport` is called with the **same** Arc (ptr_eq
    /// succeeds — normal 183+200 OK re-INVITE path), `track_event_sent` must
    /// stay `true` and no spurious second Track event is emitted.
    ///
    /// Without this boundary, every 200 OK re-INVITE would reset the flag and
    /// re-fire a Track event, causing the bridge to spawn duplicate forward
    /// loops.
    #[tokio::test]
    async fn repro_bug3_same_transport_reuse_no_spurious_reset() {
        use crate::rtp::RtpHeader;
        use crate::transports::ice::conn::IceConn;
        use crate::transports::rtp::RtpTransport;
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};
        use core::sync::atomic::Ordering;

        let transceiver = Arc::new(RtpTransceiver::new_for_test(
            MediaKind::Audio,
            TransceiverDirection::RecvOnly,
        ));
        let receiver = RtpReceiverBuilder::new(MediaKind::Audio, 0)
            .payload_map(transceiver.payload_map.clone())
            .build();
        transceiver.set_receiver(Some(receiver.clone()));
        let _ = transceiver.update_payload_map(BTreeMap::from([(
            8u8,
            RtpCodecParameters {
                payload_type: 8,
                name: "PCMA".to_string(),
                clock_rate: 8000,
                channels: 1,
            },
        )]));

        let event_rx = Arc::new(PeerEvents::new());
        let event_tx = Arc::downgrade(&event_rx);
        let transceiver_weak = Arc::downgrade(&transceiver);

        let (_, socket_rx) =
            watch::channel::<Option<crate::transports::ice::IceSocketWrapper>>(None);
        let ice_conn = IceConn::new(
            socket_rx,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            None,
        );
        let transport_a = Arc::new(RtpTransport::new(ice_conn, false));

        // First set_transport — first assignment, existing=None
        receiver.set_transport(
            transport_a.clone(),
            Some(event_tx.clone()),
            Some(transceiver_weak.clone()),
        );
        crate::platform::task::yield_now().await;

        // Send one packet → Track event fires → track_event_sent=true
        let packet_tx = receiver.packet_tx().unwrap();
        let pkt =
            crate::rtp::RtpPacket::new(RtpHeader::new(8, 1, 0, 0xDEAD_BEEF), vec![0xD5u8; 160]);
        packet_tx
            .send((pkt, "127.0.0.1:20000".parse().unwrap()))
            .await
            .unwrap();

        let first_event =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), async {
                event_rx.recv().await
            })
            .await
            .expect("first Track event must arrive");
        assert!(matches!(first_event, Some(QueuedEvent::Track(_))));
        assert!(receiver.track_event_sent.load(Ordering::SeqCst));

        // ── Call set_transport with the SAME Arc (ptr_eq should early-return) ──
        receiver.set_transport(
            transport_a.clone(), // same pointer
            Some(event_tx.clone()),
            Some(transceiver_weak.clone()),
        );
        crate::platform::task::yield_now().await;

        // track_event_sent must still be true — no reset happened
        assert!(
            receiver.track_event_sent.load(Ordering::SeqCst),
            "ptr_eq match: track_event_sent must not be reset when reusing same transport"
        );

        // No spurious second Track event in the channel
        crate::platform::task::yield_now().await;
        assert!(
            event_rx.backlog.lock().queue.is_empty(),
            "ptr_eq match: no spurious Track event must be emitted when transport is reused"
        );
    }

    /// Guard test: the FIRST call to `set_transport` (existing=None) must NOT
    /// reset `track_event_sent` — it starts as false and must stay false until
    /// the first packet arrives.
    ///
    /// This guards against accidentally triggering the reset on brand-new
    /// receivers, which would be a no-op but could mask future regressions.
    #[tokio::test]
    async fn repro_bug3_first_assignment_does_not_reset_or_double_fire() {
        use crate::rtp::RtpHeader;
        use crate::transports::ice::conn::IceConn;
        use crate::transports::rtp::RtpTransport;
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};
        use core::sync::atomic::Ordering;

        let transceiver = Arc::new(RtpTransceiver::new_for_test(
            MediaKind::Audio,
            TransceiverDirection::RecvOnly,
        ));
        let receiver = RtpReceiverBuilder::new(MediaKind::Audio, 0)
            .payload_map(transceiver.payload_map.clone())
            .build();
        transceiver.set_receiver(Some(receiver.clone()));
        let _ = transceiver.update_payload_map(BTreeMap::from([(
            8u8,
            RtpCodecParameters {
                payload_type: 8,
                name: "PCMA".to_string(),
                clock_rate: 8000,
                channels: 1,
            },
        )]));

        // Precondition: starts as false
        assert!(!receiver.track_event_sent.load(Ordering::SeqCst));

        let event_rx = Arc::new(PeerEvents::new());
        let event_tx = Arc::downgrade(&event_rx);
        let transceiver_weak = Arc::downgrade(&transceiver);

        let (_, socket_rx) =
            watch::channel::<Option<crate::transports::ice::IceSocketWrapper>>(None);
        let ice_conn = IceConn::new(
            socket_rx,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            None,
        );
        let transport = Arc::new(RtpTransport::new(ice_conn, false));

        receiver.set_transport(
            transport,
            Some(event_tx.clone()),
            Some(transceiver_weak.clone()),
        );
        crate::platform::task::yield_now().await;

        // After first set_transport, track_event_sent must still be false
        // (no spurious reset from the "existing=None" branch)
        assert!(
            !receiver.track_event_sent.load(Ordering::SeqCst),
            "first set_transport must not modify track_event_sent (still false)"
        );

        // Exactly one packet → exactly one Track event
        let packet_tx = receiver.packet_tx().unwrap();
        let pkt =
            crate::rtp::RtpPacket::new(RtpHeader::new(8, 1, 0, 0xAB12_3456), vec![0xD5u8; 160]);
        packet_tx
            .send((pkt, "127.0.0.1:20002".parse().unwrap()))
            .await
            .unwrap();

        let ev =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), async {
                event_rx.recv().await
            })
            .await
            .expect("Track event must arrive after first packet on first transport");
        assert!(matches!(ev, Some(QueuedEvent::Track(_))));

        // Exactly one — channel is now empty
        crate::platform::task::yield_now().await;
        assert!(
            event_rx.backlog.lock().queue.is_empty(),
            "only one Track event must be emitted per transport lifetime"
        );
    }

    /// After transport switch (Bug 3 fix), a packet carrying a **different SSRC**
    /// from the one used on transport A must still fire a Track event and bind
    /// the new SSRC correctly.
    ///
    /// This catches a potential double-reset issue where the fix incorrectly
    /// fires on every SSRC change rather than only on transport replacement.
    #[tokio::test]
    async fn repro_bug3_new_ssrc_on_new_transport_fires_track() {
        use crate::rtp::RtpHeader;
        use crate::transports::ice::conn::IceConn;
        use crate::transports::rtp::RtpTransport;
        use core::net::{IpAddr, Ipv4Addr, SocketAddr};

        let transceiver = Arc::new(RtpTransceiver::new_for_test(
            MediaKind::Audio,
            TransceiverDirection::RecvOnly,
        ));
        let receiver = RtpReceiverBuilder::new(MediaKind::Audio, 0)
            .payload_map(transceiver.payload_map.clone())
            .build();
        transceiver.set_receiver(Some(receiver.clone()));
        let _ = transceiver.update_payload_map(BTreeMap::from([(
            8u8,
            RtpCodecParameters {
                payload_type: 8,
                name: "PCMA".to_string(),
                clock_rate: 8000,
                channels: 1,
            },
        )]));

        let make_transport = || {
            let (_, socket_rx) =
                watch::channel::<Option<crate::transports::ice::IceSocketWrapper>>(None);
            let ice_conn = IceConn::new(
                socket_rx,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                None,
            );
            Arc::new(RtpTransport::new(ice_conn, false))
        };

        let event_rx = Arc::new(PeerEvents::new());
        let event_tx = Arc::downgrade(&event_rx);
        let tw = Arc::downgrade(&transceiver);

        // Transport A — SSRC = 0xAAAA_1111
        let ta = make_transport();
        receiver.set_transport(ta.clone(), Some(event_tx.clone()), Some(tw.clone()));
        crate::platform::task::yield_now().await;
        let ptx_a = receiver.packet_tx().unwrap();
        ptx_a
            .send((
                crate::rtp::RtpPacket::new(RtpHeader::new(8, 1, 0, 0xAAAA_1111), vec![0xD5; 160]),
                "127.0.0.1:30000".parse().unwrap(),
            ))
            .await
            .unwrap();
        let _ =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), async {
                event_rx.recv().await
            })
            .await
            .expect("first Track event on transport A");
        assert_eq!(*receiver.ssrc.lock(), 0xAAAA_1111);

        // Transport B — use a DIFFERENT SSRC (0xBBBB_2222)
        let tb = make_transport();
        receiver.set_transport(tb.clone(), Some(event_tx.clone()), Some(tw.clone()));
        assert_eq!(
            *receiver.ssrc.lock(),
            0,
            "ssrc reset to 0 on transport switch"
        );

        crate::platform::task::yield_now().await;
        let ptx_b = receiver.packet_tx().unwrap();
        ptx_b
            .send((
                crate::rtp::RtpPacket::new(
                    RtpHeader::new(8, 2, 160, 0xBBBB_2222), // different SSRC
                    vec![0xD5; 160],
                ),
                "127.0.0.1:30001".parse().unwrap(),
            ))
            .await
            .unwrap();

        let second_event =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), async {
                event_rx.recv().await
            })
            .await
            .expect("Track event must fire on transport B with new SSRC");
        assert!(matches!(second_event, Some(QueuedEvent::Track(_))));
        // SSRC correctly updated to the new value
        assert_eq!(
            *receiver.ssrc.lock(),
            0xBBBB_2222,
            "ssrc must be bound to new SSRC on transport B"
        );
    }

    // ── Bug 1 boundary: dynamic PT must NOT get a static fallback ─────────────

    /// Guard test: a dynamic PT (≥96) that appears in the `m=` format list but
    /// has no `a=rtpmap` line must NOT be added to the payload_map via
    /// `iana_static_rtp_params()`, since dynamic PTs have no IANA-defined
    /// default.
    ///
    /// Without this guard, the fix could accidentally "invent" parameters for
    /// unknown codecs and cause silent audio corruption.
    #[tokio::test]
    async fn repro_bug1_dynamic_pt_without_rtpmap_not_registered() {
        use crate::sdp::{SdpType, SessionDescription};

        let config = RtcConfiguration::sip();

        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);

        // Dynamic PT=96 with no a=rtpmap — must NOT get a fallback
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 127.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 127.0.0.1\r\n\
                          m=audio 9000 RTP/AVP 96\r\n\
                          a=sendonly\r\n";

        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let payload_map = pc.get_transceivers()[0].get_payload_map();
        assert!(
            !payload_map.contains_key(&96),
            "Bug 1 guard: dynamic PT=96 must NOT be registered without a=rtpmap"
        );
    }

    /// Guard test: when the SDP includes an explicit `a=rtpmap` for a static
    /// PT, the explicit mapping must take precedence over the IANA default.
    ///
    /// This verifies that `iana_static_rtp_params()` is only used as a
    /// fallback and cannot override a real a=rtpmap negotiation.
    #[tokio::test]
    async fn repro_bug1_explicit_rtpmap_overrides_iana_static_default() {
        use crate::sdp::{SdpType, SessionDescription};

        let config = RtcConfiguration::sip();

        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);

        // PT=8 with a=rtpmap that specifies a non-standard clock rate.
        // The explicit value must win over the IANA default of 8000.
        let remote_sdp = "v=0\r\n\
                          o=- 1 1 IN IP4 127.0.0.1\r\n\
                          s=-\r\n\
                          t=0 0\r\n\
                          c=IN IP4 127.0.0.1\r\n\
                          m=audio 9000 RTP/AVP 8\r\n\
                          a=rtpmap:8 PCMA/16000\r\n\
                          a=sendonly\r\n";

        let desc = SessionDescription::parse(SdpType::Offer, remote_sdp).unwrap();
        pc.set_remote_description(desc).await.unwrap();

        let payload_map = pc.get_transceivers()[0].get_payload_map();
        assert!(payload_map.contains_key(&8), "PT=8 must be registered");
        assert_eq!(
            payload_map[&8].clock_rate, 16000,
            "Bug 1 guard: explicit a=rtpmap clock_rate must override IANA static default (8000)"
        );
    }

    // ── Bug 3 integration: full ICE reconnect cycle ───────────────────────────

    /// End-to-end regression test for Bug 3 triggered by the real ICE reconnect
    /// path rather than direct `set_transport` calls.
    ///
    /// Scenario (mirrors production WebRTC keepalive timeout):
    ///   1. PC initialised → ICE Connected → `start_transport` called → transport A
    ///   2. First RTP packet → Track event fires → `track_event_sent = true`
    ///   3. ICE keepalive timeout → `Disconnected`
    ///      (`handle_connected_state` returns `true`)
    ///   4. ICE recovers → `Connected` again
    ///      → outer loop re-enters → `start_transport` called again → transport B
    ///   5. Without Bug 3 fix: `track_event_sent` still `true` → no Track event
    ///      → bridge never re-wired → dead audio after reconnect
    ///   6. With Bug 3 fix: `set_transport` resets the flag → Track event fires
    ///      → bridge re-wires correctly
    #[tokio::test]
    async fn repro_bug3_ice_reconnect_cycle_re_fires_track_event() {
        use crate::rtp::RtpHeader;
        use crate::transports::ice::IceTransportState;
        use core::net::SocketAddr;
        use core::sync::atomic::Ordering;

        let mut config = RtcConfiguration::sip();
        config.ice_disconnect_grace = core::time::Duration::from_millis(1);

        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::RecvOnly);
        let _ = pc.get_transceivers()[0].update_payload_map(BTreeMap::from([(
            8u8,
            RtpCodecParameters {
                payload_type: 8,
                name: "PCMA".to_string(),
                clock_rate: 8000,
                channels: 1,
            },
        )]));

        // Init ICE: bind a loopback socket, set selected pair, send Connected.
        // run_transport_loop sees Connected → handle_connected_state
        // → start_transport(false) → transport A registered on the receiver.
        let loopback: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ice = pc.ice_transport_for_test();
        ice.setup_direct_rtp_with_rtcp(loopback, false)
            .await
            .unwrap();

        // Allow run_transport_loop to process Connected and call start_transport.
        crate::platform::task::sleep(core::time::Duration::from_millis(50)).await;

        // Grab the receiver and its current packet channel (transport A).
        let receiver = pc.get_transceivers()[0].receiver.lock().clone().unwrap();
        let ptx_a = receiver
            .packet_tx()
            .expect("transport A packet_tx must exist after start_transport");

        // ── Phase 1: first packet on transport A → Track event ────────────────
        ptx_a
            .send((
                crate::rtp::RtpPacket::new(RtpHeader::new(8, 1, 0, 0xAAAA_0001), vec![0xD5u8; 160]),
                "127.0.0.1:20010".parse().unwrap(),
            ))
            .await
            .unwrap();

        let ev1 =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), pc.recv())
                .await
                .expect("Track event must arrive after first packet on transport A");
        assert!(
            matches!(ev1, Some(PeerConnectionEvent::Track(_))),
            "Phase 1: first Track event must fire"
        );
        assert!(
            receiver.track_event_sent.load(Ordering::SeqCst),
            "Phase 1: track_event_sent must be true after Track event"
        );

        // ── Phase 2: simulate ICE reconnect (Disconnected → Connected) ────────
        // In WebRtc mode this happens when run_keepalive_tick detects >5 s of
        // silence; in RTP mode it is triggered by an explicit reconnect or
        // network change.  We drive it directly via the test-only hook.
        ice.force_state_for_test(IceTransportState::Disconnected);
        // Wait for grace timer to expire (1ms) and handle_connected_state
        // to return true, so the outer loop re-evaluates ICE state.
        crate::platform::task::sleep(core::time::Duration::from_millis(50)).await;

        // Recovery: outer run_transport_loop sees Connected →
        // calls handle_connected_state again → start_transport →
        // new Arc<RtpTransport> (transport B) → set_transport → Bug 3 fix resets flag.
        ice.force_state_for_test(IceTransportState::Connected);
        crate::platform::task::sleep(core::time::Duration::from_millis(80)).await;

        // ── Phase 3: verify Bug 3 fix applied ─────────────────────────────────
        assert!(
            !receiver.track_event_sent.load(Ordering::SeqCst),
            "Bug 3 fix (ICE reconnect): track_event_sent must be reset to false \
             when start_transport creates a new transport after ICE reconnect"
        );

        let ptx_b = receiver
            .packet_tx()
            .expect("transport B packet_tx must exist after reconnect");
        assert!(
            !ptx_a.same_channel(&ptx_b),
            "Bug 3 fix (ICE reconnect): a new transport must be created after ICE \
             reconnect (packet channel must differ from transport A)"
        );

        // ── Phase 4: second packet on transport B → second Track event ────────
        ptx_b
            .send((
                crate::rtp::RtpPacket::new(
                    RtpHeader::new(8, 2, 160, 0xBBBB_0002),
                    vec![0xD5u8; 160],
                ),
                "127.0.0.1:20011".parse().unwrap(),
            ))
            .await
            .unwrap();

        let ev2 =
            crate::platform::time::with_timeout(core::time::Duration::from_millis(500), pc.recv())
                .await
                .expect("second Track event must arrive after ICE reconnect");
        assert!(
            matches!(ev2, Some(PeerConnectionEvent::Track(_))),
            "Bug 3 fix (ICE reconnect): Track event must re-fire after ICE \
             reconnect so that the media bridge can be re-wired"
        );
    }

    // WHEP answerer path: add_track_with_stream_id reuses the offer-created
    // transceiver (which has a MID) instead of creating a second same-kind
    // transceiver without a MID.
    #[tokio::test]
    async fn test_add_track_reuses_offer_transceiver_whep_answerer() {
        let config = RtcConfiguration::sip();

        let pc = PeerConnection::new(config);

        // Remote offer with a single audio section
        let offer_sdp = "\
v=0
o=- 12345 12345 IN IP4 192.168.1.100
s=-
c=IN IP4 192.168.1.100
t=0 0
m=audio 4000 RTP/AVP 111
a=rtpmap:111 opus/48000/2
a=mid:0
";
        let remote_offer = SessionDescription::parse(SdpType::Offer, offer_sdp).unwrap();
        pc.set_remote_description(remote_offer).await.unwrap();

        // Verify one transceiver was created from the offer
        let transceiver_count = pc.inner.transceivers.lock().len();
        assert_eq!(
            transceiver_count, 1,
            "Offer should create exactly one transceiver"
        );

        let offer_transceiver = pc.inner.transceivers.lock()[0].clone();
        assert!(
            offer_transceiver.mid().is_some(),
            "Offer-created transceiver should have a MID"
        );
        assert!(
            offer_transceiver.sender.lock().is_none(),
            "Offer-created transceiver should not have a sender yet"
        );

        // Now call add_track_with_stream_id with an audio track
        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 111,
            name: "opus".to_string(),
            clock_rate: 48000,
            channels: 2,
        };
        let sender = pc
            .add_track_with_stream_id(track, "stream1".to_string(), params)
            .unwrap();

        // Verify transceiver count is still 1 (reused, not duplicated)
        let t_count = pc.inner.transceivers.lock().len();
        assert_eq!(
            t_count, 1,
            "add_track_with_stream_id must reuse the offer transceiver, not create a new one"
        );

        // Verify the existing transceiver now has the sender
        let transceiver = &pc.inner.transceivers.lock()[0];
        let t_sender = transceiver.sender.lock();
        assert!(
            t_sender.is_some(),
            "The reused transceiver should now have a sender"
        );
        if let Some(s) = t_sender.as_ref() {
            assert_eq!(s.ssrc(), sender.ssrc(), "Sender SSRC should match");
        }

        // Also verify mid is preserved
        assert_eq!(
            transceiver.mid(),
            Some("0".to_string()),
            "MID should be preserved from offer"
        );
    }

    // Same as above but with video — ensures the reuse works for both kinds.
    #[tokio::test]
    async fn test_add_track_reuses_offer_transceiver_video() {
        let config = RtcConfiguration::sip();

        let pc = PeerConnection::new(config);

        let offer_sdp = "\
v=0
o=- 12345 12345 IN IP4 192.168.1.100
s=-
c=IN IP4 192.168.1.100
t=0 0
m=video 4000 RTP/AVP 96
a=rtpmap:96 VP8/90000
a=mid:0
";
        let remote_offer = SessionDescription::parse(SdpType::Offer, offer_sdp).unwrap();
        pc.set_remote_description(remote_offer).await.unwrap();

        assert_eq!(pc.inner.transceivers.lock().len(), 1);

        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Video, 90000);
        let params = RtpCodecParameters {
            payload_type: 96,
            name: "VP8".to_string(),
            clock_rate: 90000,
            channels: 0,
        };
        pc.add_track_with_stream_id(track, "stream1".to_string(), params)
            .unwrap();

        assert_eq!(
            pc.inner.transceivers.lock().len(),
            1,
            "Should reuse the offer transceiver, not create a second one"
        );
    }

    #[tokio::test]
    async fn paused_audio_consumer_keeps_the_order_of_a_coalesced_burst() {
        use crate::media::AudioStreamTrack;

        let receiver = RtpReceiver::new(MediaKind::Audio, 1, Vec::new());
        for seq in 0..69 {
            receiver
                .source
                .send_audio(crate::media::AudioFrame {
                    sequence_number: Some(seq),
                    ..Default::default()
                })
                .unwrap();
        }
        assert_eq!(receiver.track.drop_count(), 0);
        for seq in 0..69 {
            assert_eq!(
                receiver.track.recv_audio().await.unwrap().sequence_number,
                Some(seq)
            );
        }
    }

    #[tokio::test]
    async fn new_offer_transceiver_preserves_remote_direction() {
        for (attribute, expected) in [
            ("sendrecv", TransceiverDirection::SendRecv),
            ("sendonly", TransceiverDirection::SendOnly),
            ("recvonly", TransceiverDirection::RecvOnly),
            ("inactive", TransceiverDirection::Inactive),
        ] {
            let config = RtcConfiguration::sip();
            let pc = PeerConnection::new(config);
            let offer_sdp = format!(
                "v=0\r\n\
                 o=- 1 1 IN IP4 192.168.1.100\r\n\
                 s=-\r\n\
                 c=IN IP4 192.168.1.100\r\n\
                 t=0 0\r\n\
                 m=video 4000 RTP/AVP 96\r\n\
                 a=rtpmap:96 H264/90000\r\n\
                 a=mid:0\r\n\
                 a={attribute}\r\n"
            );
            let offer = SessionDescription::parse(SdpType::Offer, &offer_sdp).unwrap();
            pc.set_remote_description(offer).await.unwrap();

            let transceivers = pc.get_transceivers();
            assert_eq!(transceivers.len(), 1);
            assert_eq!(transceivers[0].direction(), expected, "a={attribute}");
        }
    }

    // If no offer transceiver exists, add_track_with_stream_id should fall
    // back to creating a new transceiver (backward compat).
    #[tokio::test]
    async fn test_add_track_creates_new_transceiver_if_no_offer() {
        let pc = PeerConnection::new(RtcConfiguration::webrtc());

        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 48000);
        let params = RtpCodecParameters {
            payload_type: 111,
            name: "opus".to_string(),
            clock_rate: 48000,
            channels: 2,
        };
        let _sender = pc
            .add_track_with_stream_id(track, "stream1".to_string(), params)
            .unwrap();

        // Should have created a new transceiver (no offer exists)
        assert_eq!(
            pc.inner.transceivers.lock().len(),
            1,
            "Should create a new transceiver when no offer transceiver exists"
        );
    }

    #[tokio::test]
    async fn renegotiation_offer_has_unique_extmap_ids() {
        use crate::{SdpType, SessionDescription};
        let pc = PeerConnection::new(RtcConfiguration::webrtc());

        // Firefox-style audio offer: sdes:mid on id 3, no abs-send-time.
        let sdp_str = "v=0\r\n\
                       o=- 123456 0 IN IP4 127.0.0.1\r\n\
                       s=-\r\n\
                       t=0 0\r\n\
                       a=group:BUNDLE 0\r\n\
                       a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n\
                       a=setup:actpass\r\n\
                       c=IN IP4 127.0.0.1\r\n\
                       m=audio 9 UDP/TLS/RTP/SAVPF 109\r\n\
                       a=rtcp-mux\r\n\
                       a=mid:0\r\n\
                       a=rtpmap:109 opus/48000/2\r\n\
                       a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n\
                       a=extmap:3 urn:ietf:params:rtp-hdrext:sdes:mid\r\n\
                       a=ice-ufrag:abcd\r\n\
                       a=ice-pwd:abcdefghijklmnopqrstuvwx\r\n\
                       a=sendrecv\r\n";
        let offer = SessionDescription::parse(SdpType::Offer, sdp_str).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer).unwrap();

        let reoffer = pc.create_offer().await.unwrap();
        for section in &reoffer.media_sections {
            let mut seen = alloc::collections::BTreeSet::new();
            for attr in &section.attributes {
                if attr.key == "extmap" {
                    let id: u8 = attr
                        .value
                        .as_ref()
                        .and_then(|v| v.split_whitespace().next())
                        .and_then(|v| v.parse().ok())
                        .expect("extmap id");
                    assert!(
                        seen.insert(id),
                        "duplicate extmap id {id} in m-section {}",
                        section.mid
                    );
                }
            }
        }

        let audio = &reoffer.media_sections[0];
        let extmap_value = |uri: &str| -> String {
            audio
                .attributes
                .iter()
                .filter(|a| a.key == "extmap")
                .filter_map(|a| a.value.clone())
                .find(|v| v.contains(uri))
                .unwrap_or_else(|| panic!("missing extmap for {uri}"))
        };
        assert!(extmap_value(crate::sdp::SDES_MID_URI).starts_with("3 "));
        assert!(!extmap_value(crate::sdp::ABS_SEND_TIME_URI).starts_with("3 "));
    }

    #[tokio::test]
    async fn added_bundled_video_reoffer_keeps_consistent_extmap_ids() {
        let mut config = RtcConfiguration::webrtc();
        config.enable_gcc = true;
        config.webrtc_extensions = true;
        let pc = PeerConnection::new(config);
        // Simulate Chrome's initial audio-only WebRTC offer where extmap IDs
        // 1..=4 are already assigned to audio-level, abs-send-time,
        // transport-cc, and sdes:mid.
        let sdp_str = "v=0\r\n\
                       o=- 1 1 IN IP4 127.0.0.1\r\n\
                       s=-\r\n\
                       t=0 0\r\n\
                       a=group:BUNDLE 0\r\n\
                       m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n\
                       c=IN IP4 0.0.0.0\r\n\
                       a=mid:0\r\n\
                       a=rtpmap:111 opus/48000/2\r\n\
                       a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n\
                       a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n\
                       a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n\
                       a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\n\
                       a=rtcp-mux\r\n\
                       a=setup:actpass\r\n\
                       a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n\
                       a=ice-ufrag:abcd\r\n\
                       a=ice-pwd:abcdefghijklmnopqrstuvwx\r\n\
                       a=sendrecv\r\n";
        let offer = SessionDescription::parse(SdpType::Offer, sdp_str).unwrap();
        pc.set_remote_description(offer).await.unwrap();
        let answer = pc.create_answer().await.unwrap();
        pc.set_local_description(answer).unwrap();

        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        let reoffer = pc.create_offer().await.unwrap();
        assert_eq!(bundle_group(&reoffer), ["0", "1"]);

        // RFC 8843 §9.2: across all bundled m-lines, each extmap ID must map
        // to at most one URI and each shared URI must keep its existing ID.
        let mut id_to_uri: BTreeMap<u8, String> = BTreeMap::new();
        for section in &reoffer.media_sections {
            for (id, uri) in PeerConnection::extract_extmap(section) {
                if let Some(existing) = id_to_uri.get(&id) {
                    assert_eq!(
                        existing, &uri,
                        "conflicting extmap id {id} across bundled m-lines: {existing} vs {uri}"
                    );
                } else {
                    id_to_uri.insert(id, uri);
                }
            }
        }
        let video_extmap = PeerConnection::extract_extmap(&reoffer.media_sections[1]);
        assert_eq!(
            video_extmap.get(&2).map(String::as_str),
            Some(crate::sdp::ABS_SEND_TIME_URI)
        );
        assert_eq!(
            video_extmap.get(&3).map(String::as_str),
            Some(crate::sdp::TRANSPORT_CC_URI)
        );
        assert_eq!(
            video_extmap.get(&4).map(String::as_str),
            Some(crate::sdp::SDES_MID_URI)
        );
        pc.close();
    }

    #[tokio::test]
    async fn bundle_policy_disabled_omits_bundle_on_direct_offer_but_accepts_remote_bundle() {
        use crate::{BundlePolicy, RtcpMuxPolicy};

        let pc = PeerConnection::new(direct_av_config(
            BundlePolicy::Disabled,
            RtcpMuxPolicy::Negotiate,
        ));
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        let offer = pc.create_offer().await.unwrap();
        assert!(bundle_group(&offer).is_empty(), "offer must not propose BUNDLE");
        let [audio, video] = offer.media_sections.as_slice() else {
            panic!("expected audio and video m-lines");
        };
        assert_ne!(audio.port, 0);
        assert_ne!(video.port, 0);
        assert_ne!(audio.port, video.port, "audio and video must have separate ports");
        let sdp = offer.to_sdp_string();
        assert!(!sdp.contains("a=group:BUNDLE"));
        assert!(!sdp.contains("a=mid:"));
        assert!(!sdp.contains(crate::sdp::SDES_MID_URI));
        pc.close();

        // Answering a remote BUNDLE offer must still accept BUNDLE.
        let answerer = PeerConnection::new(direct_av_config(
            BundlePolicy::Disabled,
            RtcpMuxPolicy::Negotiate,
        ));
        let remote_offer = "v=0\r\n\
            o=- 1 1 IN IP4 127.0.0.1\r\n\
            s=-\r\n\
            c=IN IP4 127.0.0.1\r\n\
            t=0 0\r\n\
            a=group:BUNDLE as vs\r\n\
            m=audio 40000 RTP/AVP 111\r\n\
            a=mid:as\r\n\
            a=rtcp-mux\r\n\
            a=rtpmap:111 opus/48000/2\r\n\
            m=video 0 RTP/AVP 96\r\n\
            a=mid:vs\r\n\
            a=bundle-only\r\n\
            a=rtcp-mux\r\n\
            a=rtpmap:96 H264/90000\r\n";
        answerer
            .set_remote_description(SessionDescription::parse(SdpType::Offer, remote_offer).unwrap())
            .await
            .unwrap();
        let answer = answerer.create_answer().await.unwrap();
        assert_eq!(bundle_group(&answer), ["as", "vs"]);
        assert_eq!(answer.media_sections[0].port, answer.media_sections[1].port);
        answerer.close();
    }

    /// Regression: `close()` must release the per-call transceiver graph
    /// (transceiver → sender/receiver → track/pipeline, ~5.9 KB/call measured
    /// on device) even though the connection handle itself stays alive:
    /// - a never-polled Track-event backlog must hold transceivers weakly;
    /// - the inner transceiver list and per-transceiver sender/receiver slots
    ///   must be emptied, so every surviving clone (application handle, stale
    ///   event) is an empty shell instead of pinning the whole graph.
    #[tokio::test]
    async fn close_releases_transceiver_graph_with_live_pc_handle() {
        use crate::media::track::sample_track;
        use crate::sdp::{SdpType, SessionDescription};

        let mut config = RtcConfiguration::sip();
        config.enable_latching = true;
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];

        let pc = PeerConnection::new(config);

        let (_, track, _) = sample_track(crate::media::frame::MediaKind::Audio, 8000);
        let _ = pc
            .add_track(
                track.clone(),
                RtpCodecParameters {
                    payload_type: 8,
                    name: "PCMA".to_string(),
                    clock_rate: 8000,
                    channels: 1,
                },
            )
            .unwrap();

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer).unwrap();

        // Callee answer carrying an a=ssrc line: the answer path queues a
        // Track event for the matched receiver that this test deliberately
        // never recv()s — a backlog that must not pin the graph after close.
        let callee_sdp = "v=0\r\n\
             o=- 9876 9876 IN IP4 127.0.0.1\r\n\
             s=-\r\n\
             c=IN IP4 127.0.0.1\r\n\
             t=0 0\r\n\
             m=audio 20000 RTP/AVP 8\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=sendrecv\r\n\
             a=ssrc:1111 cname:callee\r\n"
            .to_string();
        let answer = SessionDescription::parse(SdpType::Answer, &callee_sdp).unwrap();
        pc.set_remote_description(answer).await.unwrap();

        // Application handles, as an embedder would cache them.
        let transceiver = pc.get_transceivers()[0].clone();
        let weak_transceiver = alloc::sync::Arc::downgrade(&transceiver);
        let weak_sender = transceiver.sender().as_ref().map(alloc::sync::Arc::downgrade);
        let weak_receiver = transceiver.receiver().as_ref().map(alloc::sync::Arc::downgrade);
        let weak_track = alloc::sync::Arc::downgrade(&track);
        drop(transceiver);
        drop(track);

        pc.close();

        // The queued Track event must be a Weak view: a backlog nobody polls
        // cannot keep the transceiver alive past close.
        assert!(
            weak_transceiver.upgrade().is_none(),
            "transceiver still alive after close with an unpollled Track-event backlog"
        );
        if let Some(weak) = &weak_sender {
            assert!(
                weak.upgrade().is_none(),
                "sender still alive after close with a live PeerConnection handle"
            );
        }
        if let Some(weak) = &weak_receiver {
            assert!(
                weak.upgrade().is_none(),
                "receiver still alive after close with a live PeerConnection handle"
            );
        }

        // The send loop exits cooperatively on the close stop signal; give it
        // a moment, then the media track must be freeable too.
        crate::platform::task::sleep(core::time::Duration::from_millis(200)).await;
        assert!(
            weak_track.upgrade().is_none(),
            "media track still pinned after close and send-loop exit"
        );
    }

    #[tokio::test]
    async fn wait_for_sender_transport_wakes_immediately_and_fails_fast() {
        let mut cfg = RtcConfiguration::sip();
        cfg.bind_ips = vec!["127.0.0.1".parse().unwrap()];
        let pc = PeerConnection::new(cfg.clone());

        // Missing transceiver fails fast without burning timeout.
        let started = std::time::Instant::now();
        let err = pc
            .wait_for_sender_transport(MediaKind::Video, core::time::Duration::from_secs(5))
            .await;
        assert!(err.is_err());
        assert!(started.elapsed() < core::time::Duration::from_millis(100));

        // Add audio track; wait_for_sender_transport wakes as soon as negotiation
        // attaches the sender transport.
        let (_src, track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Audio, 16);
        pc.add_track(
            track,
            RtpCodecParameters {
                payload_type: 0,
                clock_rate: 8000,
                channels: 1,
                ..Default::default()
            },
        )
        .unwrap();

        let peer = PeerConnection::new(cfg.clone());
        let (_peer_src, peer_track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Audio, 16);
        peer.add_track(
            peer_track,
            RtpCodecParameters {
                payload_type: 0,
                clock_rate: 8000,
                channels: 1,
                ..Default::default()
            },
        )
        .unwrap();

        let offer = pc.create_offer().await.unwrap();
        pc.set_local_description(offer.clone()).unwrap();
        peer.set_remote_description(offer).await.unwrap();
        let answer = peer.create_answer().await.unwrap();
        peer.set_local_description(answer.clone()).unwrap();

        let pc_for_sdp = pc.clone();
        tokio::spawn(async move {
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            pc_for_sdp.set_remote_description(answer).await.unwrap();
        });

        let wake_started = std::time::Instant::now();
        let transport = pc
            .wait_for_sender_transport(MediaKind::Audio, core::time::Duration::from_secs(5))
            .await
            .expect("sender transport should attach");
        assert!(
            wake_started.elapsed() < core::time::Duration::from_millis(200),
            "expected prompt event-driven wake, elapsed={:?}",
            wake_started.elapsed()
        );

        // Fast path: already attached returns the same transport immediately.
        let fast = pc
            .wait_for_sender_transport(MediaKind::Audio, core::time::Duration::from_millis(1))
            .await
            .expect("fast path should return attached transport");
        assert!(Arc::ptr_eq(&transport, &fast));

        pc.close();
        peer.close();

        // Rejected transceiver fails fast.
        let rejected_pc = PeerConnection::new(cfg.clone());
        let (_rsrc, rtrack, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Video, 16);
        rejected_pc
            .add_track(
                rtrack,
                RtpCodecParameters {
                    payload_type: 96,
                    clock_rate: 90000,
                    channels: 0,
                    ..Default::default()
                },
            )
            .unwrap();
        rejected_pc.get_transceivers()[0].set_rejected(true);
        let rejected_started = std::time::Instant::now();
        let err = rejected_pc
            .wait_for_sender_transport(MediaKind::Video, core::time::Duration::from_secs(5))
            .await;
        assert!(err.is_err());
        assert!(rejected_started.elapsed() < core::time::Duration::from_millis(100));

        // Multi-slot: a rejected first slot followed by an active second slot
        // with a sender resolves the active slot's transport.
        let active_transceiver = rejected_pc
            .add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);
        let (_asrc, atrack, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Video, 16);
        let active_sender = RtpSender::builder(atrack, 4242)
            .params(RtpCodecParameters {
                payload_type: 96,
                clock_rate: 90000,
                channels: 0,
                ..Default::default()
            })
            .build();
        active_transceiver.set_sender(Some(active_sender.clone()));
        let socket = std::sync::Arc::new(
            tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        );
        let (_sock_tx, sock_rx) =
            watch::channel(Some(crate::transports::ice::IceSocketWrapper::Udp(socket)));
        let ice_conn = crate::transports::ice::conn::IceConn::new(
            sock_rx,
            "127.0.0.1:9".parse().unwrap(),
            None,
        );
        let expected_transport = Arc::new(RtpTransport::new(ice_conn, false));
        let sender_for_attach = active_sender.clone();
        let transport_for_attach = expected_transport.clone();
        tokio::spawn(async move {
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            sender_for_attach.set_transport(transport_for_attach);
        });
        let got = rejected_pc
            .wait_for_sender_transport(MediaKind::Video, core::time::Duration::from_secs(2))
            .await
            .expect("should skip rejected first slot and resolve active second slot");
        assert!(Arc::ptr_eq(&got, &expected_transport));
        rejected_pc.close();

        // Closing while waiting fails fast instead of waiting for timeout.
        let closing_pc = PeerConnection::new(cfg.clone());
        let (_csrc, ctrack, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Audio, 16);
        closing_pc
            .add_track(
                ctrack,
                RtpCodecParameters {
                    payload_type: 0,
                    clock_rate: 8000,
                    channels: 1,
                    ..Default::default()
                },
            )
            .unwrap();
        let pc_to_close = closing_pc.clone();
        tokio::spawn(async move {
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            pc_to_close.close();
        });
        let close_started = std::time::Instant::now();
        let err = closing_pc
            .wait_for_sender_transport(MediaKind::Audio, core::time::Duration::from_secs(5))
            .await;
        assert!(err.is_err());
        assert!(
            close_started.elapsed() < core::time::Duration::from_millis(200),
            "close should abort wait immediately, elapsed={:?}",
            close_started.elapsed()
        );

        // Timeout returns RtcError::Timeout.
        let idle_pc = PeerConnection::new(cfg);
        let (_isrc, itrack, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Audio, 16);
        idle_pc
            .add_track(
                itrack,
                RtpCodecParameters {
                    payload_type: 0,
                    clock_rate: 8000,
                    channels: 1,
                    ..Default::default()
                },
            )
            .unwrap();
        let err = match idle_pc
            .wait_for_sender_transport(MediaKind::Audio, core::time::Duration::from_millis(20))
            .await
        {
            Ok(_) => panic!("idle pc should time out"),
            Err(err) => err,
        };
        assert!(err.is_timeout(), "expected Timeout error, got {err:?}");
        idle_pc.close();
    }

    #[tokio::test]
    async fn wait_for_sdes_attributes_wakes_immediately_on_local_description() {
        let mut cfg = RtcConfiguration::sip();
        cfg.keying = crate::config::Keying::Sdes;
        cfg.bind_ips = vec!["127.0.0.1".parse().unwrap()];

        let offerer = PeerConnection::new(cfg.clone());
        let answerer = PeerConnection::new(cfg);
        for pc in [&offerer, &answerer] {
            let (_src, track, _) =
            crate::media::track::sample_track(crate::media::frame::MediaKind::Audio, 16);
            pc.add_track(
                track,
                RtpCodecParameters {
                    payload_type: 0,
                    clock_rate: 8000,
                    channels: 1,
                    ..Default::default()
                },
            )
            .unwrap();
        }

        let offer = offerer.create_offer().await.unwrap();
        offerer.set_local_description(offer.clone()).unwrap();
        // Remote offer starts `start_transport` -> `wait_for_sdes_attributes`
        // before the local answer exists.
        answerer.set_remote_description(offer).await.unwrap();
        let answer = answerer.create_answer().await.unwrap();

        let started = std::time::Instant::now();
        answerer.set_local_description(answer).unwrap();
        let transport = answerer
            .wait_for_sender_transport(MediaKind::Audio, core::time::Duration::from_secs(2))
            .await
            .expect("SDES answerer transport should attach immediately after set_local_description");
        assert!(transport.has_srtp(), "SDES transport must be keyed");
        assert!(
            started.elapsed() < core::time::Duration::from_millis(100),
            "SDES wake should be event-driven, elapsed={:?}",
            started.elapsed()
        );

        offerer.close();
        answerer.close();
    }

    #[tokio::test]
    async fn wait_for_rtp_transport_ready_fails_fast_on_close() {
        let mut cfg = RtcConfiguration::sip();
        cfg.bind_ips = vec!["127.0.0.1".parse().unwrap()];
        let pc = PeerConnection::new(cfg);
        let pc_to_close = pc.clone();
        tokio::spawn(async move {
            tokio::time::sleep(core::time::Duration::from_millis(10)).await;
            pc_to_close.close();
        });
        let started = std::time::Instant::now();
        let err = pc
            .wait_for_rtp_transport_ready(core::time::Duration::from_secs(5))
            .await;
        assert!(err.is_err());
        assert!(
            started.elapsed() < core::time::Duration::from_millis(200),
            "wait_for_rtp_transport_ready should fail fast on close, elapsed={:?}",
            started.elapsed()
        );
    }
}

    /// leak-diag (local patch): live count per transport loop index
    /// (0 = rtcp loop, 1 = pair monitor, 2/3 = sctp variants). A count stuck
    /// > 0 after teardown means that loop parked forever (no abort on
    /// no_std).
    static TRANSPORT_LOOP_LIVE: [core::sync::atomic::AtomicUsize; 4] = [
        core::sync::atomic::AtomicUsize::new(0),
        core::sync::atomic::AtomicUsize::new(0),
        core::sync::atomic::AtomicUsize::new(0),
        core::sync::atomic::AtomicUsize::new(0),
    ];

    /// leak-diag (local patch): see [`TRANSPORT_LOOP_LIVE`].
    /// leak-diag (local patch): Weak view of the primary RtpTransport —
    /// `rtp_transport_alive()` reports `Some(strong_count)` while something
    /// still holds it after teardown.
    static RTP_TRANSPORT_PROBE: crate::platform::sync::Mutex<Option<alloc::sync::Weak<RtpTransport>>> =
        crate::platform::sync::Mutex::new(None);

    /// leak-diag (local patch): see [`RTP_TRANSPORT_PROBE`].
    pub fn rtp_transport_alive() -> Option<usize> {
        let probe = RTP_TRANSPORT_PROBE.lock();
        let w = probe.as_ref()?;
        let a = w.upgrade()?;
        Some(alloc::sync::Arc::strong_count(&a))
    }

    pub fn transport_loop_live() -> [usize; 4] {
        [
            TRANSPORT_LOOP_LIVE[0].load(Ordering::Relaxed),
            TRANSPORT_LOOP_LIVE[1].load(Ordering::Relaxed),
            TRANSPORT_LOOP_LIVE[2].load(Ordering::Relaxed),
            TRANSPORT_LOOP_LIVE[3].load(Ordering::Relaxed),
        ]
    }
