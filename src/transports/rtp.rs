use crate::errors::{RtcError, RtcResult};
use crate::media::gcc::GccBandwidthEstimator;
use crate::media::twcc_feedback::TwccFeedbackGenerator;
use crate::sdp::MediaKind;
use crate::peer_connection::{RtpObserver, RtpReceiver, RtpRelaySendOutcome};
use crate::platform::atomic64::AtomicU64;
use crate::platform::sync::{Mutex, RwLock, mpsc, oneshot, watch};
use crate::platform::time::Instant;
use crate::prelude::*;
use crate::rtp::{RtcpPacket, RtpPacket, is_rtcp, marshal_rtcp_packets, parse_rtcp_packets};
use crate::rtp_timeline::OutboundTimeline;
use crate::srtp::{SrtpPacket, SrtpSession};
use crate::transports::PacketReceiver;
use crate::transports::ice::conn::{DeferredSendResult, IceConn, TrySendOutcome};
use alloc::collections::{BTreeSet, VecDeque};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use core::net::SocketAddr;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use core::time::Duration;
use tracing::{debug, trace};

/// Successful transport submissions for one sender SSRC, shared by paced,
/// raw and relayed sends. Independent of sequence/timestamp allocation.
#[derive(Default)]
pub(crate) struct RtpSendStats {
    packets: AtomicU32,
    octets: AtomicU32,
}

impl RtpSendStats {
    pub(crate) fn snapshot(&self) -> (u32, u32) {
        (
            self.packets.load(Ordering::Relaxed),
            self.octets.load(Ordering::Relaxed),
        )
    }

    fn record(&self, payload_len: usize) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        self.octets.fetch_add(payload_len as u32, Ordering::Relaxed);
    }
}

const EXT_ID_NONE: u8 = 0;

#[inline]
fn encode_ext_id(id: Option<u8>) -> u8 {
    id.unwrap_or(EXT_ID_NONE)
}

#[inline]
fn decode_ext_id(raw: u8) -> Option<u8> {
    if raw == EXT_ID_NONE { None } else { Some(raw) }
}

async fn try_send_with_fallback<T>(
    tx: &mpsc::Sender<T>,
    value: T,
) -> Result<(), mpsc::SendError<T>> {
    match tx.try_send(value) {
        Ok(()) => Ok(()),
        Err(mpsc::TrySendError::Full(value)) => tx.send(value).await,
        Err(mpsc::TrySendError::Closed(value)) => Err(mpsc::SendError(value)),
    }
}

fn try_send_dropping<T>(tx: &mpsc::Sender<T>, value: T) -> Result<(), mpsc::TrySendError<T>> {
    tx.try_send(value)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RtpRewriteBridgeParams {
    /// Outbound SSRC written on forwarded packets so the destination peer sees
    /// a stable SSRC (e.g. the one negotiated in SDP).
    pub out_ssrc: u32,
    pub payload_type: Option<u8>,
    /// RFC 4733 telephone-event (DTMF) payload-type remap: `(src_pt, dst_pt)`.
    /// When `Some`, packets whose payload type equals `src_pt` are rewritten
    /// to `dst_pt` (in addition to the regular audio `payload_type` rewrite).
    /// Needed when the two legs negotiated different DTMF payload types.
    pub dtmf_payload_type: Option<(u8, u8)>,
    /// When `true`, extension headers are stripped before forwarding.
    /// WebRTC → RTP: the RTP peer doesn't understand WebRTC extensions
    /// (abs-send-time, audio-level, …) and may misparse the payload.
    pub strip_extensions: bool,
}

/// A single payload-type-scoped rewrite rule for the RTP rewrite bridge.
///
/// An exact payload-type match takes precedence over the catch-all
/// (`match_payload_type: None`).
#[derive(Debug, Clone)]
pub struct RtpRewriteRule {
    /// When `Some(pt)`, only packets carrying this payload type are rewritten.
    /// When `None`, this is the catch-all rule applied to any other packet.
    pub match_payload_type: Option<u8>,
    /// Stable outbound SSRC written on rewritten packets.
    pub out_ssrc: u32,
    /// Replacement payload type, or `None` to keep the original.
    pub out_payload_type: Option<u8>,
    /// SDES-MID RTP header extension id (the extmap id negotiated for
    /// `urn:ietf:params:rtp-hdrext:sdes:mid`). When set together with
    /// [`Self::sdes_mid`], packets rewritten by this rule get the MID
    /// extension stamped so a bundled SIP or WebRTC receiver can attribute them
    /// to the negotiated track regardless of SSRC. Payload-type-scoped:
    /// audio/DTMF rules carry the audio m-line's mid, video rules the
    /// video m-line's mid. Written after stripping source extensions, including
    /// when [`RtpRewriteBridgeOptions::strip_extensions`] is true.
    pub sdes_mid_extension_id: Option<u8>,
    /// The destination leg's MID value for this m-line (e.g. "0" for the
    /// audio m-line, "1" for video).
    pub sdes_mid: Option<String>,
    /// Optional RFC 4588 repair stream associated with this primary PT.
    pub rtx: Option<RtpRtxRewrite>,
}

/// Rewrite an accepted RFC 4588 repair stream using its primary rule's
/// timeline and the destination sender's independent RTX sequence space.
#[derive(Debug, Clone)]
pub struct RtpRtxRewrite {
    pub source_payload_type: u8,
    /// Negotiated incoming (primary SSRC, RTX SSRC), when signaled via FID.
    pub source_ssrcs: Option<(u32, u32)>,
    pub destination: crate::rtx::RtxSenderConfig,
    pub sequence: Arc<AtomicU16>,
}

/// Direction-level rewrite bridge options (not payload-type-scoped).
#[derive(Debug, Clone, Copy, Default)]
pub struct RtpRewriteBridgeOptions {
    /// Strip RTP extension headers before forwarding (WebRTC → RTP).
    pub strip_extensions: bool,
}

impl RtpRewriteRule {
    /// The catch-all rule mirroring the legacy single-params behavior.
    pub fn catch_all(params: RtpRewriteBridgeParams) -> Self {
        Self {
            match_payload_type: None,
            out_ssrc: params.out_ssrc,
            out_payload_type: params.payload_type,
            sdes_mid_extension_id: None,
            sdes_mid: None,
            rtx: None,
        }
    }

    /// DTMF remap: rewrite a specific source PT to a destination PT while
    /// inheriting the same SSRC rewrite as the catch-all rule.
    pub fn dtmf(src_pt: u8, dst_pt: u8, params: RtpRewriteBridgeParams) -> Self {
        Self {
            match_payload_type: Some(src_pt),
            out_ssrc: params.out_ssrc,
            out_payload_type: Some(dst_pt),
            sdes_mid_extension_id: None,
            sdes_mid: None,
            rtx: None,
        }
    }

    /// Convert the legacy params into the rule list they map to: a catch-all
    /// rule plus, when DTMF remapping is configured, a DTMF rule. This is the
    /// single place that interprets the legacy struct, keeping the rewrite
    /// path itself rule-table-only.
    pub fn from_params(params: RtpRewriteBridgeParams) -> Vec<Self> {
        let mut rules = vec![Self::catch_all(params)];
        if let Some((src_pt, dst_pt)) = params.dtmf_payload_type {
            rules.push(Self::dtmf(src_pt, dst_pt, params));
        }
        rules
    }
}

/// Clock rate assumed for a rewritten SSRC that no sender shares a timeline
/// for. It only matters when that timeline anchors (jump detection and the
/// wall-clock step); pass the SSRC's sender timeline for other clocks.
const UNSHARED_CLOCK_RATE: u32 = 8000;

struct PreparedRewriteRule {
    rule: RtpRewriteRule,
    // A complete MID extension block for packets without retained source extensions.
    mid_block: Option<crate::rtp::RtpHeaderExtension>,
}

impl From<RtpRewriteRule> for PreparedRewriteRule {
    fn from(rule: RtpRewriteRule) -> Self {
        let mut header = crate::rtp::RtpHeader::new(0, 0, 0, 0);
        if let (Some(id), Some(mid)) = (rule.sdes_mid_extension_id, &rule.sdes_mid) {
            let _ = header.set_extension(id, mid.as_bytes());
        }
        Self {
            rule,
            mid_block: header.extension,
        }
    }
}

const REWRITE_NACK_SLOTS: usize = 256;
const REWRITE_NACK_AGE: Duration = Duration::from_secs(3);
static NEXT_REWRITE_NACK_ROUTE: AtomicU64 = AtomicU64::new(1);

struct RewriteNackSlot {
    source_ssrc: u32,
    source_sequence: u16,
    source_header: Option<(u32, u8)>,
    reference_timestamp: u32,
    output_ssrc: u32,
    output_sequence: u16,
    output_position: u64,
    timestamp_offset: u32,
    created: Instant,
    requested: bool,
}

struct RewriteNackHistory {
    // Different ingress routes can carry the same peer SSRC. Their sequence
    // anchors must remain distinct even when they share this outbound sender.
    route: u64,
    slots: VecDeque<RewriteNackSlot>,
    requests: usize,
    /// Historical repairs dropped by a send-side gate after their request was
    /// restored, for rate-limited logging.
    discarded_repairs: usize,
}

impl RewriteNackHistory {
    fn new() -> Self {
        Self {
            route: NEXT_REWRITE_NACK_ROUTE.fetch_add(1, Ordering::Relaxed),
            slots: VecDeque::new(),
            requests: 0,
            discarded_repairs: 0,
        }
    }

    fn expire(&mut self, now: Instant) {
        while self
            .slots
            .front()
            .is_some_and(|slot| now.duration_since(slot.created) >= REWRITE_NACK_AGE)
        {
            if self.slots.pop_front().is_some_and(|slot| slot.requested) {
                self.requests -= 1;
            }
        }
    }

    fn remember(
        &mut self,
        source: (u32, u16, u32, u8),
        packet: &RtpPacket,
        position: u64,
        advance: u16,
        now: Instant,
    ) {
        let (source_ssrc, source_sequence, source_timestamp, source_pt) = source;
        let original = (source_timestamp, source_pt);
        if advance == 0 {
            if let Some(slot) = self.slots.iter_mut().rev().find(|slot| {
                slot.output_ssrc == packet.header.ssrc
                    && slot.output_position == position
                    && slot.source_ssrc == source_ssrc
                    && slot.source_sequence == source_sequence
            }) {
                slot.source_header.get_or_insert(original);
            }
            return;
        }

        let count = usize::from(advance).min(REWRITE_NACK_SLOTS);
        let excess = (self.slots.len() + count).saturating_sub(REWRITE_NACK_SLOTS);
        self.requests -= self.slots.drain(..excess).filter(|slot| slot.requested).count();
        for offset in (0..count as u16).rev() {
            self.slots.push_back(RewriteNackSlot {
                source_ssrc,
                source_sequence: source_sequence.wrapping_sub(offset),
                source_header: (offset == 0).then_some(original),
                reference_timestamp: source_timestamp,
                output_ssrc: packet.header.ssrc,
                output_sequence: packet.header.sequence_number.wrapping_sub(offset),
                output_position: position - u64::from(offset),
                timestamp_offset: packet.header.timestamp.wrapping_sub(source_timestamp),
                created: now,
                requested: false,
            });
        }
    }

    /// Rewrite a requested slot's upstream retransmission in place onto its
    /// original output sequence and timestamp. Returns the matched slot's
    /// index so the caller can call [`Self::restore_request`] when the
    /// rewritten packet is dropped by a send-side gate; `None` when no slot
    /// (or more than one equally plausible slot) matches.
    fn repair(
        &mut self,
        packet: &mut RtpPacket,
        output_ssrc: u32,
        output_position: u64,
        clock_rate: u32,
    ) -> Option<usize> {
        let original = (packet.header.timestamp, packet.header.payload_type);
        let mut matching = self.slots.iter_mut().enumerate().filter(|(_, slot)| {
            slot.requested
                && slot.output_ssrc == output_ssrc
                && slot.source_ssrc == packet.header.ssrc
                && slot.source_sequence == packet.header.sequence_number
                && output_position.saturating_sub(slot.output_position) < REWRITE_NACK_SLOTS as u64
                && slot.source_header.map_or_else(
                    || {
                        (original.0.wrapping_sub(slot.reference_timestamp) as i32).unsigned_abs()
                            <= clock_rate.saturating_mul(2)
                    },
                    |header| header == original,
                )
        });
        let Some((slot_index, slot)) = matching.next() else {
            return None;
        };
        if matching.next().is_some() {
            return None;
        }
        slot.requested = false;
        self.requests -= 1;
        slot.source_header = Some(original);
        packet.header.ssrc = slot.output_ssrc;
        packet.header.sequence_number = slot.output_sequence;
        packet.header.timestamp = packet.header.timestamp.wrapping_add(slot.timestamp_offset);
        Some(slot_index)
    }

    /// Re-mark a repaired slot as requested after its rewritten packet could
    /// not be sent, so a later retransmission can repair it again.
    fn restore_request(&mut self, slot: usize) {
        if let Some(slot) = self.slots.get_mut(slot)
            && !slot.requested
        {
            slot.requested = true;
            self.requests += 1;
        }
    }

    fn requesting(
        &mut self,
        output_ssrc: u32,
        output_position: u64,
        lost: &[u16],
    ) -> Vec<(u32, Vec<u16>)> {
        self.expire(Instant::now());
        let mut unique_sources = BTreeSet::new();
        let mut ambiguous_sources = BTreeSet::new();
        for slot in &self.slots {
            let source = (slot.source_ssrc, slot.source_sequence);
            if !unique_sources.insert(source) {
                ambiguous_sources.insert(source);
            }
        }
        let mut groups = BTreeMap::<u32, Vec<u16>>::new();
        for slot in &mut self.slots {
            if slot.output_ssrc == output_ssrc
                && output_position.saturating_sub(slot.output_position) < REWRITE_NACK_SLOTS as u64
                && lost.contains(&slot.output_sequence)
                && !ambiguous_sources.contains(&(slot.source_ssrc, slot.source_sequence))
            {
                groups.entry(slot.source_ssrc).or_default().push(slot.source_sequence);
                if !slot.requested {
                    slot.requested = true;
                    self.requests += 1;
                }
            }
        }
        groups.into_iter().collect()
    }
}

/// Outcome of rewriting one packet through a bridge.
enum RewriteOutcome {
    /// Mapped through the route as a fresh (non-historical) packet.
    Relayed,
    /// A NACK-driven upstream retransmission mapped onto an old output slot;
    /// `slot` is its history index, needed for request accounting if a
    /// send-side gate drops the rewritten packet.
    HistoricalRepair { slot: usize },
}

struct RewriteBridge {
    /// Destination, held **weakly**: a bridge must not keep a closed
    /// destination transport (and the TWCC flush loop it keeps alive) alive
    /// after its PeerConnection closed — including the self-bridge case,
    /// which would otherwise be an unbreakable Arc cycle. Upgraded per
    /// packet; a dead destination uninstalls the bridge.
    target: Weak<RtpTransport>,
    options: RtpRewriteBridgeOptions,
    rules: Vec<PreparedRewriteRule>,
    forwarding_enabled: Option<Arc<AtomicBool>>,
    /// Outgoing timeline per destination SSRC: the ones handed in by the
    /// caller (shared with that SSRC's sender), plus ones created on first
    /// use for any other rewritten SSRC. Every rewritten packet is mapped
    /// through one as a peer packet (see [`crate::rtp_timeline`]).
    timelines: BTreeMap<u32, Arc<OutboundTimeline>>,
    nack_history: Option<RewriteNackHistory>,
}

impl RewriteBridge {
    fn new(
        target: Arc<RtpTransport>,
        options: RtpRewriteBridgeOptions,
        rules: Vec<RtpRewriteRule>,
        timelines: Vec<Arc<OutboundTimeline>>,
    ) -> Self {
        Self {
            target: Arc::downgrade(&target),
            options,
            rules: rules.into_iter().map(PreparedRewriteRule::from).collect(),
            forwarding_enabled: None,
            timelines: timelines.into_iter().map(|t| (t.ssrc(), t)).collect(),
            nack_history: None,
        }
    }

    /// Exact primary and RTX PTs take precedence over the catch-all.
    fn rule_for(
        rules: &[PreparedRewriteRule],
        raw_pt: u8,
    ) -> Option<(&PreparedRewriteRule, Option<&RtpRtxRewrite>)> {
        if let Some(prepared) = rules
            .iter()
            .find(|prepared| prepared.rule.match_payload_type == Some(raw_pt))
        {
            return Some((prepared, None));
        }
        rules
            .iter()
            .find_map(|prepared| {
                let repair = prepared
                    .rule
                    .rtx
                    .as_ref()
                    .filter(|rtx| rtx.source_payload_type == raw_pt)?;
                Some((prepared, Some(repair)))
            })
            .or_else(|| {
                rules
                    .iter()
                    .find(|prepared| prepared.rule.match_payload_type.is_none())
                    .map(|prepared| (prepared, None))
            })
    }

    #[cfg(test)]
    fn rewrite_packet(&mut self, packet: &mut RtpPacket) -> bool {
        matches!(
            self.rewrite_packet_with_history(packet),
            Some(RewriteOutcome::Relayed | RewriteOutcome::HistoricalRepair { .. })
        )
    }

    /// Rewrite a primary packet or its negotiated repair. A historical NACK
    /// repair reuses an old RTP sequence number and may only be sent as plaintext.
    fn rewrite_packet_with_history(&mut self, packet: &mut RtpPacket) -> Option<RewriteOutcome> {
        let Some((prepared, repair)) = Self::rule_for(&self.rules, packet.header.payload_type)
        else {
            return None;
        };
        let rule = &prepared.rule;
        let mut outcome = RewriteOutcome::Relayed;
        // An RTX header belongs to the incoming repair SSRC. Rebuild the
        // destination MID and TWCC rather than forwarding source extension IDs.
        if self.options.strip_extensions || repair.is_some() {
            packet.header.extension = None;
        }

        if let Some(rtx) = repair {
            let source_ssrc = match rtx.source_ssrcs {
                Some((primary, repair_ssrc)) if repair_ssrc == packet.header.ssrc => Some(primary),
                Some(_) => return None,
                None => None,
            };
            let Some(original_sequence) = crate::rtx::decode_osn(&packet.payload) else {
                return None;
            };
            let Some((sequence, timestamp)) = self.timelines.get(&rule.out_ssrc).and_then(|timeline| {
                timeline.translate_rtx(
                    source_ssrc,
                    packet.header.ssrc,
                    original_sequence,
                    packet.header.timestamp,
                )
            }) else {
                return None;
            };
            let mut payload = BytesMut::with_capacity(packet.payload.len());
            payload.extend_from_slice(&crate::rtx::encode_osn(sequence));
            payload.extend_from_slice(&packet.payload[2..]);
            packet.payload = payload.freeze();
            packet.header.ssrc = rtx.destination.rtx_ssrc;
            packet.header.payload_type = rtx.destination.rtx_payload_type;
            packet.header.sequence_number = rtx.sequence.fetch_add(1, Ordering::Relaxed);
            packet.header.timestamp = timestamp;
        } else {
            let timeline = self.timelines.entry(rule.out_ssrc).or_insert_with(|| {
                // No sender shares this SSRC: start where the source is.
                OutboundTimeline::new(
                    rule.out_ssrc,
                    UNSHARED_CLOCK_RATE,
                    packet.header.sequence_number.wrapping_sub(1),
                    packet.header.timestamp.wrapping_sub(160),
                )
            });
            outcome = if let Some(history) = self.nack_history.as_mut() {
                let now = Instant::now();
                let clock_rate = timeline.clock_rate();
                history.expire(now);
                let mut repaired_slot = None;
                if history.requests != 0 {
                    repaired_slot = history.repair(
                        packet,
                        rule.out_ssrc,
                        timeline.relay_position(),
                        clock_rate,
                    );
                }
                if let Some(slot) = repaired_slot {
                    RewriteOutcome::HistoricalRepair { slot }
                } else {
                    let source = (
                        packet.header.ssrc,
                        packet.header.sequence_number,
                        packet.header.timestamp,
                        packet.header.payload_type,
                    );
                    let (position, advance) =
                        timeline.write_relay(packet, clock_rate, Some(history.route))?;
                    history.remember(source, packet, position, advance, now);
                    RewriteOutcome::Relayed
                }
            } else if !timeline.write_peer(packet, timeline.clock_rate()) {
                return None;
            } else {
                RewriteOutcome::Relayed
            };
            if let Some(payload_type) = rule.out_payload_type {
                packet.header.payload_type = payload_type;
            }
        }

        // Source extensions may have been stripped above. The destination's
        // negotiated MID is independent of those source extensions: bundled
        // SIP peers (e.g. Linphone), as well as WebRTC peers, need it to demux.
        if packet.header.extension.is_none() {
            packet.header.extension = prepared.mid_block.clone();
        } else if let (Some(ext_id), Some(mid)) = (rule.sdes_mid_extension_id, &rule.sdes_mid) {
            let _ = packet.header.set_extension(ext_id, mid.as_bytes());
        }
        Some(outcome)
    }

    /// A send-side gate will drop a historical repair whose request
    /// [`RewriteNackHistory::repair`] already consumed (e.g. the destination
    /// gained SRTP after this plaintext route was installed). Restore the
    /// request so the next upstream retransmission can repair the slot again
    /// instead of forcing the destination to NACK into a dead route. Returns
    /// whether the drop should be logged now (rate-limited).
    fn discard_historical_repair(&mut self, slot: usize) -> bool {
        let Some(history) = self.nack_history.as_mut() else {
            return true;
        };
        history.restore_request(slot);
        history.discarded_repairs += 1;
        history.discarded_repairs <= 3 || history.discarded_repairs.is_multiple_of(100)
    }
}

#[derive(Default)]
struct ListenerRegistry {
    by_ssrc: BTreeMap<u32, mpsc::Sender<(RtpPacket, SocketAddr)>>,
    by_rid: BTreeMap<String, mpsc::Sender<(RtpPacket, SocketAddr)>>,
    by_mid: BTreeMap<String, mpsc::Sender<(RtpPacket, SocketAddr)>>,
    routes: Vec<ListenerRoute>,
}

#[derive(Clone)]
struct ListenerRoute {
    mid: Option<String>,
    payload_types: Vec<u8>,
    tx: mpsc::Sender<(RtpPacket, SocketAddr)>,
    provisional: bool,
    receiver: Option<Weak<RtpReceiver>>,
}

impl ListenerRegistry {
    fn route_for_sender_mut(
        &mut self,
        tx: &mpsc::Sender<(RtpPacket, SocketAddr)>,
    ) -> &mut ListenerRoute {
        if let Some(index) = self
            .routes
            .iter()
            .position(|route| route.tx.same_channel(tx))
        {
            return &mut self.routes[index];
        }

        // Prune stale routes: once the sender's channel is dropped (the old
        // run_loop exited) its tx is closed and will never deliver a packet.
        // Keeping them leaks one ListenerRoute per transport replacement
        // without cleaning until clear_listeners() on full close.  This also
        // keeps by_ssrc / by_mid / by_rid entries that are no longer routable.
        self.routes.retain(|route| !route.tx.is_closed());

        self.routes.push(ListenerRoute {
            mid: None,
            payload_types: Vec::new(),
            tx: tx.clone(),
            provisional: false,
            receiver: None,
        });
        self.routes.last_mut().unwrap()
    }

    fn register_mid(&mut self, mid: String, tx: mpsc::Sender<(RtpPacket, SocketAddr)>) {
        let previous = self.route_for_sender_mut(&tx).mid.replace(mid.clone());
        if let Some(previous) = previous
            && previous != mid
            && self.by_mid.get(&previous).is_some_and(|route| route.same_channel(&tx))
        {
            self.by_mid.remove(&previous);
        }
        self.by_mid.insert(mid, tx);
    }

    fn register_payload_types(
        &mut self,
        payload_types: Vec<u8>,
        tx: mpsc::Sender<(RtpPacket, SocketAddr)>,
    ) {
        let route = self.route_for_sender_mut(&tx);
        route.payload_types.clear();
        for pt in payload_types {
            if !route.payload_types.contains(&pt) {
                route.payload_types.push(pt);
            }
        }
    }

    fn register_payload_type(&mut self, pt: u8, tx: mpsc::Sender<(RtpPacket, SocketAddr)>) {
        let route = self.route_for_sender_mut(&tx);
        if !route.payload_types.contains(&pt) {
            route.payload_types.push(pt);
        }
    }

    fn register_provisional(&mut self, tx: mpsc::Sender<(RtpPacket, SocketAddr)>) {
        self.route_for_sender_mut(&tx).provisional = true;
    }

    fn by_mid(&self, mid: &str) -> Option<mpsc::Sender<(RtpPacket, SocketAddr)>> {
        self.by_mid.get(mid).cloned()
    }

    fn unique_by_pt(&self, pt: u8) -> Option<mpsc::Sender<(RtpPacket, SocketAddr)>> {
        let mut selected: Option<&mpsc::Sender<(RtpPacket, SocketAddr)>> = None;

        for route in self
            .routes
            .iter()
            .filter(|route| route.payload_types.contains(&pt))
        {
            if let Some(existing) = selected {
                if !existing.same_channel(&route.tx) {
                    return None;
                }
            } else {
                selected = Some(&route.tx);
            }
        }

        selected.cloned()
    }

    fn single_provisional(&self) -> Option<mpsc::Sender<(RtpPacket, SocketAddr)>> {
        let mut selected: Option<&mpsc::Sender<(RtpPacket, SocketAddr)>> = None;

        for route in self.routes.iter().filter(|route| route.provisional) {
            if let Some(existing) = selected {
                if !existing.same_channel(&route.tx) {
                    return None;
                }
            } else {
                selected = Some(&route.tx);
            }
        }

        selected.cloned()
    }

    fn bind_ssrc_route(&mut self, ssrc: u32, tx: mpsc::Sender<(RtpPacket, SocketAddr)>) {
        self.by_ssrc.retain(|_, existing| !existing.is_closed());
        self.by_ssrc.insert(ssrc, tx);
    }

    fn remove_sender(&mut self, tx: &mpsc::Sender<(RtpPacket, SocketAddr)>) {
        self.by_ssrc
            .retain(|_, existing| !existing.same_channel(tx));
        self.by_rid.retain(|_, existing| !existing.same_channel(tx));
        self.by_mid.retain(|_, existing| !existing.same_channel(tx));
        self.routes.retain(|route| !route.tx.same_channel(tx));
    }
}

#[derive(Default)]
struct TwccSend {
    extensions: BTreeMap<(u32, u8), u8>,
    estimator: Option<Arc<GccBandwidthEstimator>>,
}

// Start one writer on the first report. Coalesce only wakeups so each report
// includes the current counters for every source, even after a slow write.
enum ReceiverReports {
    Unregistered,
    Ready(Weak<RtpTransport>),
    Running {
        due: watch::Sender<()>,
        _stop: oneshot::Sender<()>,
    },
}

pub struct RtpTransport {
    transport: Arc<IceConn>,
    runtime_handle: Option<crate::config::RuntimeHandle>,
    srtp_session: Mutex<Option<Arc<Mutex<SrtpSession>>>>,
    listeners: Mutex<ListenerRegistry>,
    rtcp_listener: Mutex<Option<mpsc::Sender<Vec<RtcpPacket>>>>,
    receiver_reports: Mutex<ReceiverReports>,
    rid_extension_id: AtomicU8,
    sdes_mid_extension_id: AtomicU8,
    abs_send_time_extension_id: AtomicU8,
    twcc_feedback: RwLock<Option<Arc<TwccFeedbackGenerator>>>,
    has_twcc_feedback: AtomicBool,
    twcc_send: RwLock<TwccSend>,
    has_twcc_send: AtomicBool,
    twcc_sequence: AtomicU16,
    rewrite_bridges: Mutex<Vec<(Option<MediaKind>, RewriteBridge)>>,
    has_bridge: AtomicBool,
    srtp_required: bool,
    has_sent_first_packet: AtomicBool,
    /// Cumulative count of inbound RTP packets accepted at the transport
    /// layer (after successful parse, before any forwarding/relay). This is
    /// the common chokepoint that all downstream paths (rewrite-bridge
    /// fast-path, listener/track chain) share, so it can be polled to detect
    /// RTP inactivity regardless of the active forwarding mode.
    received_rtp_packets: AtomicU64,
    /// Cumulative count of failed relay fast-path pushes (diagnostic for
    /// "call connected but no audio").
    relay_send_failures: AtomicU64,
    srtp_protect_failures: AtomicU64,
    srtp_dropped_no_session: AtomicU64,
    bridge_relayed_packets: AtomicU64,
    srtp_unprotect_failures: AtomicU64,
    /// Plaintext transport observers — fire on clear RTP for BOTH directions
    /// and ALL forwarding modes (including the relay fast-path). Inbound fires
    /// post-SRTP-unprotect / pre-relay; outbound fires pre-SRTP-protect
    /// (normal send) or pre-push (relay). Empty by default; `has_observers`
    /// makes the hot-path check a single atomic load (zero cost when unused).
    observers: RwLock<Vec<Arc<dyn RtpObserver>>>,
    send_stats: RwLock<BTreeMap<u32, Weak<RtpSendStats>>>,
    has_observers: AtomicBool,
    /// Gates every RTP egress path on the negotiated direction; RTCP unaffected.
    rtp_send_allowed: AtomicBool,
    /// SSRCs that may not send (a held m= section inside a BUNDLE).
    blocked_ssrcs: RwLock<Vec<u32>>,
    /// Keeps the `blocked_ssrcs` check a single atomic load when empty.
    has_blocked_ssrcs: AtomicBool,
    /// Inbound RTP packets that arrived *before* the SRTP session was ready
    /// (the peer's early media can start during our DTLS handshake) and were
    /// buffered instead of dropped. Bounded by count and bytes so a malicious
    /// or very fast peer cannot exhaust memory; drained on the next inbound
    /// packet or when the session becomes ready. See [`Self::flush_pending_srtp`].
    srtp_pending: Mutex<VecDeque<(Bytes, SocketAddr)>>,
    srtp_pending_count: AtomicUsize,
    srtp_pending_bytes: AtomicUsize,
}

/// Hard caps for the pre-DTLS SRTP replay buffer. It only needs to bridge the
/// gap between the peer starting to send SRTP and our DTLS session becoming
/// ready — measured at ~10–18 packets on-device (well under a second of audio).
/// 32 packets (~0.64 s of G.711) leaves headroom; the byte cap bounds
/// worst-case memory to 32 KiB regardless of packet size, and overflow drops
/// the oldest packets.
const SRTP_PENDING_MAX_PACKETS: usize = 32;
const SRTP_PENDING_MAX_BYTES: usize = 32 * 1024;

impl RtpTransport {
    pub fn new(transport: Arc<IceConn>, srtp_required: bool) -> Self {
        Self::new_with_ssrc_change(transport, srtp_required, false)
    }

    pub fn new_with_ssrc_change(
        transport: Arc<IceConn>,
        srtp_required: bool,
        _allow_ssrc_change: bool,
    ) -> Self {
        Self {
            transport,
            runtime_handle: None,
            srtp_session: Mutex::new(None),
            listeners: Mutex::new(ListenerRegistry::default()),
            rtcp_listener: Mutex::new(None),
            receiver_reports: Mutex::new(ReceiverReports::Unregistered),
            rid_extension_id: AtomicU8::new(EXT_ID_NONE),
            sdes_mid_extension_id: AtomicU8::new(EXT_ID_NONE),
            abs_send_time_extension_id: AtomicU8::new(EXT_ID_NONE),
            twcc_feedback: RwLock::new(None),
            has_twcc_feedback: AtomicBool::new(false),
            twcc_send: RwLock::new(TwccSend::default()),
            has_twcc_send: AtomicBool::new(false),
            twcc_sequence: AtomicU16::new(crate::transports::ice::stun::random_u32() as u16),
            rewrite_bridges: Mutex::new(Vec::new()),
            has_bridge: AtomicBool::new(false),
            srtp_required,
            has_sent_first_packet: AtomicBool::new(false),
            received_rtp_packets: AtomicU64::new(0),
            relay_send_failures: AtomicU64::new(0),
            srtp_protect_failures: AtomicU64::new(0),
            srtp_dropped_no_session: AtomicU64::new(0),
            bridge_relayed_packets: AtomicU64::new(0),
            srtp_unprotect_failures: AtomicU64::new(0),
            observers: RwLock::new(Vec::new()),
            send_stats: RwLock::new(BTreeMap::new()),
            has_observers: AtomicBool::new(false),
            rtp_send_allowed: AtomicBool::new(true),
            blocked_ssrcs: RwLock::new(Vec::new()),
            has_blocked_ssrcs: AtomicBool::new(false),
            srtp_pending: Mutex::new(VecDeque::new()),
            srtp_pending_count: AtomicUsize::new(0),
            srtp_pending_bytes: AtomicUsize::new(0),
        }
    }

    pub(crate) fn with_runtime_handle(
        mut self,
        handle: Option<crate::config::RuntimeHandle>,
    ) -> Self {
        self.runtime_handle = handle;
        self
    }

    /// Allow or stop RTP egress on this transport. RTCP keeps flowing.
    pub(crate) fn register_send_stats(&self, ssrc: u32, stats: &Arc<RtpSendStats>) {
        self.send_stats.write().insert(ssrc, Arc::downgrade(stats));
    }

    fn record_rtp_sent(&self, ssrc: u32, payload_len: usize) {
        if let Some(stats) = self.send_stats.read().get(&ssrc).and_then(Weak::upgrade) {
            stats.record(payload_len);
        }
    }

    pub(crate) fn set_rtp_send_allowed(&self, allowed: bool) {
        self.rtp_send_allowed.store(allowed, Ordering::Relaxed);
    }

    /// Stop RTP egress for these SSRCs only (replaces the previous set).
    pub(crate) fn set_blocked_ssrcs(&self, ssrcs: Vec<u32>) {
        let mut blocked = self.blocked_ssrcs.write();
        self.has_blocked_ssrcs
            .store(!ssrcs.is_empty(), Ordering::Release);
        *blocked = ssrcs;
    }

    /// Whether RTP with this SSRC may leave on this transport.
    fn rtp_send_allowed_for(&self, ssrc: u32) -> bool {
        if !self.rtp_send_allowed.load(Ordering::Relaxed) {
            return false;
        }
        !self.has_blocked_ssrcs.load(Ordering::Acquire)
            || !self.blocked_ssrcs.read().contains(&ssrc)
    }

    /// Feed an already-received plaintext RTP datagram into the transport's
    /// inbound pipeline (rewrite bridge → observers → demux) without going
    /// through the ICE socket read loop. Public entry point for external
    /// pumps and test harnesses that own the socket themselves.
    pub async fn feed_packet(&self, packet: Bytes, addr: SocketAddr) {
        let mut buf = Vec::new();
        self.receive(packet, addr, &mut buf).await;
    }

    /// Cumulative accepted inbound RTP packets, before relay or depacketization.
    pub fn received_rtp_packets(&self) -> u64 {
        self.received_rtp_packets.load(Ordering::Relaxed)
    }

    pub fn ice_conn(&self) -> Arc<IceConn> {
        self.transport.clone()
    }

    /// Whether SRTP keys are set (`start_srtp`).
    pub(crate) fn has_srtp(&self) -> bool {
        self.srtp_session.lock().is_some()
    }

    /// Whether transport security setup / handshaking is complete (either SRTP
    /// is not required, or SRTP keys have already been installed via `start_srtp`).
    pub(crate) fn is_handshake_complete(&self) -> bool {
        !self.srtp_required || self.has_srtp()
    }

    pub fn start_srtp(&self, srtp_session: SrtpSession) {
        let mut session = self.srtp_session.lock();
        *session = Some(Arc::new(Mutex::new(srtp_session)));
    }

    /// Buffers an inbound RTP packet that arrived before the SRTP session was
    /// ready. Bounded by [`SRTP_PENDING_MAX_PACKETS`] and
    /// [`SRTP_PENDING_MAX_BYTES`], dropping the oldest first — early media must
    /// never become an OOM vector.
    fn buffer_pending_srtp(&self, packet: Bytes, addr: SocketAddr) {
        let len = packet.len();
        let mut queue = self.srtp_pending.lock();
        while queue.len() >= SRTP_PENDING_MAX_PACKETS
            || self.srtp_pending_bytes.load(Ordering::Relaxed) + len > SRTP_PENDING_MAX_BYTES
        {
            let Some(old) = queue.pop_front() else {
                break;
            };
            self.srtp_pending_bytes
                .fetch_sub(old.0.len(), Ordering::Relaxed);
            self.srtp_pending_count.fetch_sub(1, Ordering::Relaxed);
            self.srtp_dropped_no_session.fetch_add(1, Ordering::Relaxed);
        }
        queue.push_back((packet, addr));
        self.srtp_pending_bytes.fetch_add(len, Ordering::Relaxed);
        self.srtp_pending_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Removes and returns the buffered pre-SRTP packets, but only once the
    /// session is ready (so they can be decrypted). Otherwise returns empty and
    /// leaves them queued.
    fn drain_pending_srtp(&self) -> VecDeque<(Bytes, SocketAddr)> {
        if !self.srtp_required || self.srtp_session.lock().is_none() {
            return VecDeque::new();
        }
        self.srtp_pending_count.store(0, Ordering::Relaxed);
        self.srtp_pending_bytes.store(0, Ordering::Relaxed);
        core::mem::take(&mut *self.srtp_pending.lock())
    }

    /// Decrypts and delivers packets buffered before DTLS/SRTP completed.
    /// Public so the PeerConnection can kick it right after `start_srtp` (the
    /// peer's early media would otherwise be dropped and, with no further
    /// inbound packet, never replayed). Also drained lazily from `receive`.
    pub async fn flush_pending_srtp(&self) {
        let mut marshal_buf = Vec::new();
        loop {
            let pending = self.drain_pending_srtp();
            if pending.is_empty() {
                break;
            }
            debug!("flush_pending_srtp: replaying {} packet(s)", pending.len());
            for (packet, addr) in pending {
                self.process_rtp_packet(packet, addr, &mut marshal_buf)
                    .await;
            }
        }
    }

    pub fn register_listener_sync(&self, ssrc: u32, tx: mpsc::Sender<(RtpPacket, SocketAddr)>) {
        let mut listeners = self.listeners.lock();
        listeners.bind_ssrc_route(ssrc, tx);
    }

    pub fn has_listener(&self, ssrc: u32) -> bool {
        let listeners = self.listeners.lock();
        listeners.by_ssrc.contains_key(&ssrc)
    }

    pub fn register_rid_listener(&self, rid: String, tx: mpsc::Sender<(RtpPacket, SocketAddr)>) {
        let mut listeners = self.listeners.lock();
        listeners.by_rid.retain(|_, existing| !existing.is_closed());
        listeners.by_rid.insert(rid, tx);
    }

    pub fn register_mid_listener(&self, mid: String, tx: mpsc::Sender<(RtpPacket, SocketAddr)>) {
        let mut listeners = self.listeners.lock();
        listeners.register_mid(mid, tx);
    }

    pub fn register_pt_listener(&self, pt: u8, tx: mpsc::Sender<(RtpPacket, SocketAddr)>) {
        let mut listeners = self.listeners.lock();
        listeners.register_payload_type(pt, tx);
    }

    pub fn register_payload_list_listener(
        &self,
        payload_types: Vec<u8>,
        tx: mpsc::Sender<(RtpPacket, SocketAddr)>,
    ) {
        let mut listeners = self.listeners.lock();
        listeners.register_payload_types(payload_types, tx);
    }

    pub fn register_provisional_listener(&self, tx: mpsc::Sender<(RtpPacket, SocketAddr)>) {
        let mut listeners = self.listeners.lock();
        listeners.register_provisional(tx);
    }

    pub(crate) fn register_reception_stats(
        self: &Arc<Self>,
        tx: mpsc::Sender<(RtpPacket, SocketAddr)>,
        receiver: Weak<RtpReceiver>,
    ) {
        let mut listeners = self.listeners.lock();
        listeners.route_for_sender_mut(&tx).receiver = Some(receiver);
        let mut reports = self.receiver_reports.lock();
        if matches!(*reports, ReceiverReports::Unregistered) {
            *reports = ReceiverReports::Ready(Arc::downgrade(self));
        }
    }

    pub fn set_rid_extension_id(&self, id: Option<u8>) {
        self.rid_extension_id
            .store(encode_ext_id(id), Ordering::Relaxed);
    }

    pub fn set_sdes_mid_extension_id(&self, id: Option<u8>) {
        self.sdes_mid_extension_id
            .store(encode_ext_id(id), Ordering::Relaxed);
    }

    pub fn set_abs_send_time_extension_id(&self, id: Option<u8>) {
        self.abs_send_time_extension_id
            .store(encode_ext_id(id), Ordering::Relaxed);
    }

    pub(crate) fn configure_twcc_feedback(
        self: &Arc<Self>,
        ext_id: Option<u8>,
        sender_ssrc: u32,
        runtime_handle: Option<&crate::config::RuntimeHandle>,
        span: tracing::Span,
    ) {
        let mut feedback = self.twcc_feedback.write();
        let Some(id) = ext_id else {
            self.has_twcc_feedback.store(false, Ordering::Release);
            *feedback = None;
            return;
        };
        if let Some(existing) = feedback.as_ref()
            && existing.ext_id() == id
        {
            existing.set_feedback_ssrc(sender_ssrc);
            return;
        }
        let generator = Arc::new(TwccFeedbackGenerator::new());
        generator.set_ext_id(id);
        generator.set_feedback_ssrc(sender_ssrc);
        let weak_transport = Arc::downgrade(self);
        let weak_generator = Arc::downgrade(&generator);
        *feedback = Some(generator);
        self.has_twcc_feedback.store(true, Ordering::Release);
        drop(feedback);

        crate::spawn_rtc(runtime_handle, span, async move {
            TwccFeedbackGenerator::run_transport_flush_loop(weak_generator, weak_transport).await;
        });
    }

    pub(crate) fn configure_twcc_send(&self, extensions: BTreeMap<(u32, u8), u8>) {
        let mut send = self.twcc_send.write();
        if !extensions.is_empty() && send.estimator.is_none() {
            send.estimator = Some(Arc::new(GccBandwidthEstimator::new()));
        }
        send.extensions = extensions;
        self.has_twcc_send
            .store(!send.extensions.is_empty(), Ordering::Release);
    }

    pub(crate) fn twcc_estimator(&self) -> Option<Arc<GccBandwidthEstimator>> {
        if !self.has_twcc_send.load(Ordering::Acquire) {
            return None;
        }
        let send = self.twcc_send.read();
        if send.extensions.is_empty() {
            return None;
        }
        send.estimator.clone()
    }

    fn twcc_send_extension(&self, ssrc: u32, payload_type: u8) -> Option<u8> {
        if !self.has_twcc_send.load(Ordering::Acquire) {
            return None;
        }
        self.twcc_send.read().extensions.get(&(ssrc, payload_type)).copied()
    }

    fn stamp_twcc(&self, packet: &mut RtpPacket) {
        if let Some(id) = self.twcc_send_extension(packet.header.ssrc, packet.header.payload_type) {
            let sequence = self.twcc_sequence.fetch_add(1, Ordering::Relaxed);
            if let Err(error) = packet.header.set_extension(id, &sequence.to_be_bytes()) {
                trace!(%error, "Could not write transport-cc RTP extension");
            }
        }
    }

    /// Returns the remote peer's socket address (the nominated ICE candidate
    /// or the configured RTP destination).
    pub fn remote_addr(&self) -> SocketAddr {
        *self.transport.remote_addr.read()
    }

    /// Returns the local socket address (the ICE socket's bind address).
    /// Returns `0.0.0.0:0` when the socket is not yet available.
    pub fn local_addr(&self) -> SocketAddr {
        self.transport.local_addr()
    }

    pub fn register_rtcp_listener(&self, tx: mpsc::Sender<Vec<RtcpPacket>>) {
        let mut listener = self.rtcp_listener.lock();
        *listener = Some(tx);
    }

    fn install_rewrite_bridge(
        &self,
        media_kind: Option<MediaKind>,
        mut bridge: RewriteBridge,
    ) {
        if media_kind == Some(MediaKind::Audio)
            && bridge
                .target
                .upgrade()
                .is_some_and(|target| !target.srtp_required && !target.has_srtp())
        {
            bridge.nack_history = Some(RewriteNackHistory::new());
        }
        let mut bridges = self.rewrite_bridges.lock();
        if let Some((_, existing)) = bridges.iter_mut().find(|(kind, _)| *kind == media_kind) {
            *existing = bridge;
        } else {
            bridges.push((media_kind, bridge));
        }
        self.has_bridge.store(true, Ordering::Release);
    }

    pub fn bridge_rewrite_to(&self, dst: Arc<RtpTransport>, params: RtpRewriteBridgeParams) {
        let options = RtpRewriteBridgeOptions {
            strip_extensions: params.strip_extensions,
        };
        self.bridge_rewrite_rules_to(dst, options, RtpRewriteRule::from_params(params));
    }

    /// Install a payload-type-aware rewrite bridge with one destination.
    pub fn bridge_rewrite_rules_to(
        &self,
        dst: Arc<RtpTransport>,
        options: RtpRewriteBridgeOptions,
        rules: Vec<RtpRewriteRule>,
    ) {
        self.bridge_rewrite_rules_with_timelines(dst, options, rules, Vec::new());
    }

    /// Like [`Self::bridge_rewrite_rules_to`], but packets rewritten onto the
    /// SSRC of one of `timelines` continue that shared outbound timeline
    /// (typically the destination sender's, so relayed and sent packets share
    /// one sequence/timestamp space). Other rewritten SSRCs get a timeline of
    /// their own.
    pub fn bridge_rewrite_rules_with_timelines(
        &self,
        dst: Arc<RtpTransport>,
        options: RtpRewriteBridgeOptions,
        rules: Vec<RtpRewriteRule>,
        timelines: Vec<Arc<OutboundTimeline>>,
    ) {
        self.install_rewrite_bridge(None, RewriteBridge::new(dst, options, rules, timelines));
    }

    /// Install a per-media-kind rewrite bridge route on this transport.
    ///
    /// Ingress packets demuxed to a receiver of `media_kind` are rewritten by
    /// `rules` (matched purely by PT) and forwarded to `dst`. Packets of
    /// `media_kind` that match no rule in `rules` are dropped.
    pub fn bridge_media_rewrite_rules(
        &self,
        media_kind: MediaKind,
        dst: Arc<RtpTransport>,
        options: RtpRewriteBridgeOptions,
        rules: Vec<RtpRewriteRule>,
        timelines: Vec<Arc<OutboundTimeline>>,
    ) {
        self.install_rewrite_bridge(
            Some(media_kind),
            RewriteBridge::new(dst, options, rules, timelines),
        );
    }

    /// Install a media rewrite route that can be suspended while the
    /// destination plays locally generated media. While disabled, incoming
    /// packets of that kind are delivered to local listeners without
    /// rewriting, and other media routes keep forwarding.
    pub fn bridge_media_rewrite_rules_with_gate(
        &self,
        kind: MediaKind,
        dst: Arc<RtpTransport>,
        options: RtpRewriteBridgeOptions,
        rules: Vec<RtpRewriteRule>,
        timelines: Vec<Arc<OutboundTimeline>>,
        forwarding_enabled: Arc<AtomicBool>,
    ) {
        let mut bridge = RewriteBridge::new(dst, options, rules, timelines);
        bridge.forwarding_enabled = Some(forwarding_enabled);
        self.install_rewrite_bridge(Some(kind), bridge);
    }

    /// Translate a destination NACK back onto the upstream sources of a
    /// plaintext per-media audio rewrite route
    /// ([`Self::bridge_media_rewrite_rules`]). The destination only sees the
    /// rewritten output SSRC and sequence space; this maps its `lost` output
    /// sequences back to the `(source SSRC, source sequence)` pairs the route
    /// recently relayed (a bounded window: the last 256 slots or 3 s,
    /// whichever expires first). Returns `(source SSRC, sequences)` groups in
    /// upstream run order, ready for building RFC 4585 GenericNack packets —
    /// a group spanning more than one PID+BLP window (17 sequences) must be
    /// split across several NACKs.
    ///
    /// Call this on the transport the rewrite route is installed on (`self`)
    /// as soon as a GenericNack arrives **on the destination transport** for
    /// the rewritten SSRC (via the destination's RTCP listener or the peer
    /// connection's RTCP stream), then send the returned groups upstream on
    /// `self`. The upstream senders retransmit into this transport, and the
    /// relay repairs them back onto the destination's original output
    /// sequence and timestamp.
    ///
    /// Returns empty when the destination requires or has SRTP (the history
    /// is only kept for plaintext destinations), when no audio rewrite route
    /// targets `destination`, when `output_ssrc` has no relay history, or
    /// when nothing in `lost` is still in the recent window. The window
    /// includes gaps in prior peer runs but omits slots used by generated
    /// (`write_frame`) packets, which have no source mapping. If the
    /// destination gains SRTP after install, pending requests are dropped
    /// with a warning; re-install the bridge once negotiation settles.
    ///
    /// # Example
    ///
    /// ```rust
    /// use rustrtc::rtp::{GenericNack, RtcpPacket};
    /// use rustrtc::transports::rtp::RtpTransport;
    ///
    /// /// Handle one GenericNack received on the destination leg.
    /// fn re_nack_upstream(
    ///     source: &RtpTransport,
    ///     destination: &RtpTransport,
    ///     local_ssrc: u32,
    ///     nack: &GenericNack,
    /// ) {
    ///     for (source_ssrc, sequences) in
    ///         source.rewrite_nack_sources(destination, nack.media_ssrc, &nack.lost_packets)
    ///     {
    ///         source.send_rtcp_sync(&[RtcpPacket::GenericNack(GenericNack {
    ///             sender_ssrc: local_ssrc,
    ///             media_ssrc: source_ssrc,
    ///             lost_packets: sequences,
    ///         })]);
    ///     }
    /// }
    /// ```
    pub fn rewrite_nack_sources(
        &self,
        destination: &RtpTransport,
        output_ssrc: u32,
        lost: &[u16],
    ) -> Vec<(u32, Vec<u16>)> {
        if destination.srtp_required || destination.has_srtp() {
            return Vec::new();
        }
        let mut bridges = self.rewrite_bridges.lock();
        let Some((_, bridge)) = bridges.iter_mut().find(|(kind, bridge)| {
            *kind == Some(MediaKind::Audio)
                && core::ptr::eq(bridge.target.as_ptr(), destination)
        }) else {
            return Vec::new();
        };
        let Some(timeline) = bridge.timelines.get(&output_ssrc) else {
            return Vec::new();
        };
        bridge.nack_history.as_mut().map_or_else(Vec::new, |history| {
            history.requesting(output_ssrc, timeline.relay_position(), lost)
        })
    }

    pub fn clear_bridge_rewrite(&self) {
        self.rewrite_bridges.lock().clear();
        self.has_bridge.store(false, Ordering::Release);
    }

    /// Clear only the rewrite bridge routes that relay into one of `targets`.
    /// Returns whether any route was cleared.
    pub fn clear_bridge_rewrite_into(&self, targets: &[Arc<RtpTransport>]) -> bool {
        let mut bridges = self.rewrite_bridges.lock();
        let before = bridges.len();
        bridges.retain(|(_, b)| {
            !targets
                .iter()
                .any(|t| Weak::ptr_eq(&b.target, &Arc::downgrade(t)))
        });
        let cleared = bridges.len() < before;
        if bridges.is_empty() {
            self.has_bridge.store(false, Ordering::Release);
        }
        cleared
    }

    /// Register a plaintext [`RtpObserver`] that fires on clear RTP for BOTH
    /// directions: inbound (post-SRTP-unprotect, pre-relay/demux) and outbound
    /// (pre-SRTP-protect on normal send, pre-push on relay). Covers ALL
    /// forwarding modes including the relay fast-path.
    ///
    /// For NACK / retransmission / RTCP feedback use the existing
    /// [`crate::peer_connection::RtpReceiverInterceptor`] /
    /// [`crate::peer_connection::RtpSenderInterceptor`] instead — `RtpObserver`
    /// is read-only observation (stats / DTMF / recording / sipflow).
    ///
    /// When no observer is registered the hot path is a single atomic load
    /// (zero cost).
    pub fn add_observer(&self, observer: Arc<dyn RtpObserver>) {
        let mut observers = self.observers.write();
        if observers
            .iter()
            .any(|existing| Arc::ptr_eq(existing, &observer))
        {
            return;
        }
        observers.push(observer);
        self.has_observers.store(true, Ordering::Release);
    }

    /// Remove all observers and disable the hot-path checks.
    pub fn clear_observers(&self) {
        self.observers.write().clear();
        self.has_observers.store(false, Ordering::Release);
    }

    /// Fire ingress observers on a plaintext inbound packet. Uses a read guard
    /// (no Vec clone/allocation) and is NOT held across any blocking work.
    /// Zero cost (single atomic load) when no observer is registered.
    #[inline]
    fn fire_ingress(&self, packet: &RtpPacket, src_addr: SocketAddr) {
        if !self.has_observers.load(Ordering::Acquire) {
            return;
        }
        let observers = self.observers.read();
        for o in observers.iter() {
            o.on_ingress(packet, src_addr);
        }
    }

    /// Fire egress observers on a plaintext outbound packet. `dst_addr` is the
    /// configured remote peer address (from the underlying ICE connection).
    /// Same read-guard pattern as [`Self::fire_ingress`].
    #[inline]
    fn fire_egress(&self, packet: &RtpPacket) -> bool {
        if !self.has_observers.load(Ordering::Acquire) {
            return false;
        }
        let dst_addr = *self.transport.remote_addr.read();
        let observers = self.observers.read();
        for o in observers.iter() {
            o.on_egress(packet, dst_addr);
        }
        true
    }

    fn fire_relay_send_result(&self, ssrc: u32, payload_type: u8, outcome: RtpRelaySendOutcome) {
        for observer in self.observers.read().iter() {
            observer.on_relay_send_result(ssrc, payload_type, outcome);
        }
    }

    fn fire_ingress_parse_error(&self, src_addr: SocketAddr, protected: bool) {
        if self.has_observers.load(Ordering::Acquire) {
            for observer in self.observers.read().iter() {
                observer.on_ingress_parse_error(src_addr, protected);
            }
        }
    }

    fn fire_send_complete(&self, packet: &RtpPacket, bytes: usize) {
        if self.has_observers.load(Ordering::Acquire) {
            for observer in self.observers.read().iter() {
                observer.on_send_complete(packet.header.ssrc, packet.header.payload_type, bytes);
            }
        }
    }

    /// Legacy raw-bytes RTP send path (prefer [`Self::send_rtp`]).
    /// Returns `Ok(0)` without sending while the direction stops this SSRC.
    #[deprecated(note = "legacy raw-bytes API; use send_rtp instead")]
    pub async fn send(&self, buf: &[u8]) -> RtcResult<usize> {
        let ssrc = buf
            .get(8..12)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or_default();
        if !self.rtp_send_allowed_for(ssrc) {
            return Ok(0);
        }
        let session = self.srtp_session.lock().as_ref().cloned();
        let Some(session) = session else {
            if self.srtp_required {
                self.srtp_dropped_no_session.fetch_add(1, Ordering::Relaxed);
                return Err(RtcError::InvalidState(
                    "SRTP required but session not ready".into(),
                ));
            }
            return self.transport.send(buf).await;
        };

        let protected = {
            #[allow(unused_mut)]
            let mut packet = RtpPacket::parse(buf)?;

            // Inject abs-send-time if enabled.
            // abs-send-time carries NTP wall-clock timestamps: inject only
            // where a wall clock exists. no_std targets without one simply
            // omit the extension (receivers treat it as absent).
            #[cfg(feature = "std")]
            if let Some(id) = decode_ext_id(self.abs_send_time_extension_id.load(Ordering::Relaxed))
            {
                let abs_send_time =
                    crate::rtp::calculate_abs_send_time(std::time::SystemTime::now());
                let data = abs_send_time.to_be_bytes();
                packet.header.set_extension(id, &data[1..4])?;
            }

            let mut srtp = session.lock();
            let mut protected = vec![0; srtp.protected_rtp_len(&packet)];
            srtp.protect_rtp(&packet, &mut protected).inspect_err(|_| {
                self.srtp_protect_failures.fetch_add(1, Ordering::Relaxed);
            })?;
            protected
        };
        self.transport.send(&protected).await
    }

    /// Returns `Ok(0)` without sending while the direction stops this SSRC.
    pub async fn send_rtp(&self, packet: RtpPacket) -> RtcResult<usize> {
        self.send_prepared_rtp(packet, None).await
    }

    /// SRTP-protects the packet into a caller-owned buffer and sends it.
    /// Allow room for any transport-added RTP header extensions.
    ///
    /// Returns `Ok(0)` without sending while the direction stops this SSRC.
    pub async fn send_rtp_into(&self, packet: RtpPacket, output: &mut [u8]) -> RtcResult<usize> {
        self.send_prepared_rtp(packet, Some(output)).await
    }

    /// Run `f` with the SRTP session locked exactly once — the batch
    /// primitive behind frame-scoped sends. Use with
    /// [`SrtpSession::protect_rtp`](crate::srtp::SrtpSession::protect_rtp)
    /// writing into caller-owned buffers; per-packet cost is then just the
    /// context lookup plus crypto.
    ///
    /// Returns `None` when no SRTP session is established yet; callers check
    /// [`RtpTransport::has_srtp`](Self::has_srtp) / `srtp_required` policy for
    /// whether that means buffer-and-retry or drop.
    pub fn with_srtp_session<R>(&self, f: impl FnOnce(&mut SrtpSession) -> R) -> Option<R> {
        let session = self.srtp_session.lock().as_ref().cloned()?;
        let mut srtp = session.lock();
        Some(f(&mut srtp))
    }

    /// Shared tail of [`send_rtp`] / [`send_rtp_into`]: direction policy,
    /// egress hooks, first-packet marker, abs-send-time injection, SRTP
    /// protect (into the caller buffer when given) and the transport send.
    async fn send_prepared_rtp(
        &self,
        mut packet: RtpPacket,
        output: Option<&mut [u8]>,
    ) -> RtcResult<usize> {
        if !self.rtp_send_allowed_for(packet.header.ssrc) {
            return Ok(0);
        }
        self.stamp_twcc(&mut packet);
        // Egress observation: fire on the plaintext packet BEFORE SRTP protect
        // so observers (stats/recording/sipflow) see clear RTP. Zero cost
        // (single Acquire load) when no observer is registered.
        self.fire_egress(&packet);

        let is_first = !self.has_sent_first_packet.load(Ordering::Relaxed);
        if is_first {
            self.has_sent_first_packet.store(true, Ordering::Relaxed);
            packet.header.marker = true;
        }

        // Inject abs-send-time if enabled (non-fatal: header may lack room on small payloads).
        // Wall-clock NTP timestamps: std only (see send() above).
        #[cfg(feature = "std")]
        if let Some(id) = decode_ext_id(self.abs_send_time_extension_id.load(Ordering::Relaxed)) {
            let abs_send_time = crate::rtp::calculate_abs_send_time(std::time::SystemTime::now());
            let data = abs_send_time.to_be_bytes();
            if let Err(e) = packet.header.set_extension(id, &data[1..4]) {
                trace!("RtpTransport: abs-send-time extension skipped: {}", e);
            }
        }

        enum SendBuf<'a> {
            Caller(&'a mut [u8]),
            Owned(Vec<u8>),
        }

        // Protect with the SRTP guard held; the guard is dropped before the
        // awaited transport send below.
        // The session Arc lives only inside this block so it is released
        // before the awaited transport send below (key material must not
        // outlive protection by a network RTT when the peer is closing).
        let (send_buf, protected_len): (SendBuf<'_>, usize) = {
            let session = self.srtp_session.lock().as_ref().cloned();
            if let Some(session) = session.as_ref() {
            let mut srtp = session.lock();
            let len = srtp.protected_rtp_len(&packet);
            match output {
                Some(out) => {
                    let available = out.len();
                    let Some(out) = out.get_mut(..len) else {
                        return Err(RtcError::InvalidState(format!(
                            "send_rtp_into: buffer size mismatch, need {len} bytes, got {}",
                            available
                        )));
                    };
                    srtp.protect_rtp(&packet, out).inspect_err(|_| {
                        self.srtp_protect_failures.fetch_add(1, Ordering::Relaxed);
                    })?;
                    (SendBuf::Caller(out), len)
                }
                None => {
                    let mut owned = vec![0; len];
                    srtp.protect_rtp(&packet, &mut owned).inspect_err(|_| {
                        self.srtp_protect_failures.fetch_add(1, Ordering::Relaxed);
                    })?;
                    (SendBuf::Owned(owned), len)
                }
            }
        } else {
            if self.srtp_required {
                self.srtp_dropped_no_session.fetch_add(1, Ordering::Relaxed);
                debug!(
                    "RtpTransport: SRTP required but session not ready, dropping RTP send"
                );
                return Err(RtcError::InvalidState(
                    "SRTP required but session not ready".into(),
                ));
            }
            let owned = packet.marshal()?;
            let len = owned.len();
            (SendBuf::Owned(owned), len)
        }
        };

        let protected: &[u8] = match &send_buf {
            SendBuf::Caller(out) => out,
            SendBuf::Owned(owned) => owned,
        };
        match self.transport.send(protected).await {
            Ok(n) => {
                if n > 0 {
                    self.record_rtp_sent(packet.header.ssrc, packet.payload.len());
                    self.fire_send_complete(&packet, n);
                }
                if is_first {
                    self.transport.mark_first_outbound();
                    trace!(
                        "RtpTransport: first SRTP packet sent ({} bytes)",
                        protected_len
                    );
                }
                Ok(n)
            }
            Err(e) => {
                debug!(
                    "RtpTransport: failed to send SRTP packet ({} bytes): {}",
                    protected_len, e
                );
                Err(e)
            }
        }
    }

    fn prepare_rtcp(&self, packets: &[RtcpPacket]) -> RtcResult<Vec<u8>> {
        let mut raw = marshal_rtcp_packets(packets)?;
        let protected = {
            let session_guard = self.srtp_session.lock();
            if let Some(session) = &*session_guard {
                let mut srtp = session.lock();
                let _len = raw.len();
                srtp.protect_rtcp(&mut raw).inspect_err(|_| {
                    self.srtp_protect_failures.fetch_add(1, Ordering::Relaxed);
                })?;
                raw
            } else {
                if self.srtp_required {
                    self.srtp_dropped_no_session.fetch_add(1, Ordering::Relaxed);
                    debug!("Failed to send PLI: SRTP required but session not ready");
                    return Err(RtcError::InvalidState(
                        "SRTP required but session not ready".into(),
                    ));
                }
                raw
            }
        };
        Ok(protected)
    }

    pub async fn send_rtcp(&self, packets: &[RtcpPacket]) -> RtcResult<usize> {
        self.transport.send_rtcp(&self.prepare_rtcp(packets)?).await
    }

    fn schedule_receiver_report(&self, stats: &Arc<crate::stats_collector::StatsCollector>) {
        let mut state = self.receiver_reports.lock();
        let owner = match &*state {
            ReceiverReports::Unregistered => return,
            ReceiverReports::Running { due, .. } => {
                let _ = due.send(());
                return;
            }
            ReceiverReports::Ready(owner) => owner.clone(),
        };
        #[allow(unused_mut)] // The embedded watch receiver uses interior mutability.
        let (due, mut reports) = watch::channel(());
        let (stop, cancelled) = oneshot::channel();
        *state = ReceiverReports::Running { due, _stop: stop };
        drop(state);

        let stats = Arc::clone(stats);
        crate::spawn_rtc(
            self.runtime_handle.as_ref(),
            tracing::Span::current(),
            async move {
            let writes = core::pin::pin!(async move {
                loop {
                    reports.borrow_and_update();
                    let Some(transport) = owner.upgrade() else {
                        break;
                    };
                    let report = stats
                        .receiver_report()
                        .map(|report| transport.prepare_rtcp(&stats.compound(report)));
                    let conn = Arc::clone(&transport.transport);
                    // A blocked write must not keep the RTP transport alive.
                    drop(transport);
                    let result = match report {
                        Some(Ok(bytes)) => conn.send_rtcp(&bytes).await,
                        Some(Err(error)) => Err(error),
                        None => Ok(0),
                    };
                    if let Err(error) = result {
                        trace!(%error, "Failed to send reception report");
                    }
                    if reports.changed().await.is_err() {
                        break;
                    }
                }
            });
            crate::platform::select::select2(cancelled, writes).await;
        });
    }

    /// Synchronous best-effort RTCP send for the close path, where we must NOT
    /// spawn or await (tokio runtime may be tearing down). Marshals,
    /// SRTP-protects if a session exists, then `try_send`s on the RTCP
    /// socket and address (the RTP ones with rtcp-mux), like
    /// [`Self::send_rtcp`] — drops the packet if the socket buffer is full.
    /// Never panics.
    pub fn send_rtcp_sync(&self, packets: &[RtcpPacket]) {
        let Ok(mut raw) = marshal_rtcp_packets(packets) else {
            return;
        };
        {
            let session_guard = self.srtp_session.lock();
            if let Some(session) = &*session_guard {
                let _len = raw.len();
                if session.lock().protect_rtcp(&mut raw).is_err() {
                    self.srtp_protect_failures.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            } else if self.srtp_required {
                self.srtp_dropped_no_session.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        let _ = self.ice_conn().try_send_rtcp(&raw);
    }

    fn try_bridge_rewrite_rtp(
        &self,
        mut packet: RtpPacket,
        marshal_buf: &mut Vec<u8>,
        media_kind: Option<MediaKind>,
    ) -> Option<RtpPacket> {
        if !self.has_bridge.load(Ordering::Acquire) {
            return Some(packet);
        }
        let _packet_len = packet.encoded_len();
        let (target, historical_repair) = {
            let mut bridges = self.rewrite_bridges.lock();
            if bridges.is_empty() {
                return Some(packet);
            }
            let Some(index) = media_kind
                .and_then(|kind| bridges.iter().position(|(k, _)| *k == Some(kind)))
                .or_else(|| bridges.iter().position(|(k, _)| k.is_none()))
                .or_else(|| (media_kind.is_none() && bridges.len() == 1).then_some(0))
            else {
                // Per-media routes are installed, but this packet could not be
                // uniquely demuxed to a bridged stream (e.g. overlapping PT
                // without MID/SSRC): drop it instead of guessing.
                return None;
            };
            let (_, bridge) = &mut bridges[index];
            let Some(target) = bridge.target.upgrade() else {
                // The destination has closed. Uninstall its route and drop.
                bridges.remove(index);
                if bridges.is_empty() {
                    self.has_bridge.store(false, Ordering::Release);
                }
                return None;
            };
            if bridge
                .forwarding_enabled
                .as_ref()
                .is_some_and(|gate| !gate.load(Ordering::Acquire))
            {
                return Some(packet);
            }
            if !bridge.options.strip_extensions
                && self.has_twcc_feedback.load(Ordering::Acquire)
                && let Some(feedback) = self.twcc_feedback.read().as_ref()
            {
                packet.header.remove_extension(feedback.ext_id());
            }
            let rewritten = bridge.rewrite_packet_with_history(&mut packet)?;
            // A historical repair reuses an old output sequence number: it may
            // only leave as plaintext while the destination may send. If a gate
            // would drop it, restore the request `repair()` consumed — burning
            // it would leave the destination NACKing again with no repair in
            // flight. The destination's SRTP state is re-checked inside the
            // protect block below, where a session that appeared in between
            // still drops the repair (plaintext-only by construction).
            let mut historical_repair = false;
            if let RewriteOutcome::HistoricalRepair { slot } = rewritten {
                let reason = if !target.rtp_send_allowed_for(packet.header.ssrc) {
                    Some("destination egress paused")
                } else if target.srtp_required || target.has_srtp() {
                    Some("destination requires SRTP")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    if bridge.discard_historical_repair(slot) {
                        tracing::warn!(
                            reason,
                            ssrc = packet.header.ssrc,
                            sequence = packet.header.sequence_number,
                            "rewrite bridge: dropping historical NACK repair, request restored"
                        );
                    }
                    return None;
                }
                historical_repair = true;
            }
            (target, historical_repair)
        };
        if !target.rtp_send_allowed_for(packet.header.ssrc) {
            // Relayed, but the destination stream may not send: drop.
            return None;
        }

        target.stamp_twcc(&mut packet);

        // Fire the destination's egress observer on the plaintext packet
        // (symmetric with the pre-protect hook in send_rtp).
        let observe_result = target.fire_egress(&packet);

        // SRTP-protect inline (sync) when the destination requires it —
        // WebRTC / SDES-SRTP targets must receive encrypted RTP.
        {
            let session_guard = target.srtp_session.lock();
            if let Some(session) = &*session_guard {
                if historical_repair {
                    debug!(
                        ssrc = packet.header.ssrc,
                        "rewrite bridge: destination SRTP session appeared mid-relay, dropping plaintext historical NACK repair"
                    );
                    return None;
                }
                let mut srtp = session.lock();
                let protected_len = srtp.protected_rtp_len(&packet);
                marshal_buf.resize(protected_len, 0);
                if srtp.protect_rtp(&packet, &mut marshal_buf[..]).is_err() {
                    let failures = target.srtp_protect_failures.fetch_add(1, Ordering::Relaxed) + 1;
                    if failures <= 3 || failures.is_multiple_of(100) {
                        tracing::warn!(
                            failures,
                            ssrc = packet.header.ssrc,
                            "relay: SRTP protect_rtp failed, dropping"
                        );
                    }
                    return None; // drop on protect error
                }
            } else if target.srtp_required {
                let failures = target
                    .srtp_dropped_no_session
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                if failures <= 3 || failures.is_multiple_of(100) {
                    tracing::debug!(
                        failures,
                        ssrc = packet.header.ssrc,
                        "relay: target SRTP required but session not ready, dropping"
                    );
                }
                return None; // session not ready → drop
            } else {
                packet.marshal_into(marshal_buf);
            }
        }
        let ssrc = packet.header.ssrc;
        let payload_type = packet.header.payload_type;
        let result = target.ice_conn().try_send_with_outcome(
            marshal_buf,
            || -> Option<DeferredSendResult> {
                if !observe_result {
                    return None;
                }
                let target = Arc::downgrade(&target);
                Some(Box::new(move |result| {
                    if let Some(target) = target.upgrade() {
                        let outcome = match result {
                            Ok(bytes) => RtpRelaySendOutcome::Sent { bytes: *bytes, deferred: true },
                            Err(_) => RtpRelaySendOutcome::NotDelivered { deferred: true },
                        };
                        target.fire_relay_send_result(ssrc, payload_type, outcome);
                    }
                }))
            },
        );
        if observe_result {
            let outcome = match &result {
                Ok(TrySendOutcome::Written(bytes)) => Some(RtpRelaySendOutcome::Sent { bytes: *bytes, deferred: false }),
                Ok(TrySendOutcome::Deferred) => None,
                Err(_) => Some(RtpRelaySendOutcome::NotDelivered { deferred: false }),
            };
            if let Some(outcome) = outcome {
                target.fire_relay_send_result(ssrc, payload_type, outcome);
            }
        }
        if let Err(e) = result {
            // A failed relay push is the #1 cause of "call connected but no
            // audio" — surface it instead of dropping silently.
            let relay_failures = self.relay_send_failures.fetch_add(1, Ordering::Relaxed) + 1;
            if relay_failures <= 5 || relay_failures.is_multiple_of(100) {
                tracing::warn!(
                    relay_failures,
                    error = %e,
                    ssrc = packet.header.ssrc,
                    pt = packet.header.payload_type,
                    "RTP rewrite bridge: relay push to destination failed"
                );
            }
        } else {
            target.record_rtp_sent(packet.header.ssrc, packet.payload.len());
            let relayed = self.bridge_relayed_packets.fetch_add(1, Ordering::Relaxed) + 1;
            if relayed <= 5 {
                tracing::debug!(
                    relayed,
                    ssrc = packet.header.ssrc,
                    pt = packet.header.payload_type,
                    "RTP rewrite bridge: relayed packet"
                );
            }
        }
        None
    }

    /// Clear all listeners to stop receiving packets.
    /// This is called when PeerConnection is closed to prevent audio bleeding into new connections.
    pub fn clear_listeners(&self) -> usize {
        let mut count = 0;

        // Clear SSRC listeners
        {
            let mut listeners = self.listeners.lock();
            *self.receiver_reports.lock() = ReceiverReports::Unregistered;
            count += listeners.by_ssrc.len();
            listeners.by_ssrc.clear();
            count += listeners.by_rid.len();
            listeners.by_rid.clear();
            count += listeners.routes.len();
            listeners.routes.clear();
        }

        // Clear RTCP listener
        {
            let mut rtcp_listener = self.rtcp_listener.lock();
            if rtcp_listener.is_some() {
                *rtcp_listener = None;
                count += 1;
            }
        }

        count
    }
}

#[async_trait]
impl PacketReceiver for RtpTransport {
    async fn receive(&self, packet: Bytes, addr: SocketAddr, marshal_buf: &mut Vec<u8>) {
        let _packet_len = packet.len();
        let is_rtcp_packet = is_rtcp(&packet);

        if is_rtcp_packet {
            let unprotected: Bytes = {
                // Release the outer guard at once; hold the inner SRTP lock only
                // around the unprotect. The plain (no-SRTP) branch keeps the
                // received `Bytes` directly (no copy) since parsing takes &[u8].
                let session = self.srtp_session.lock().as_ref().map(|s| s.clone());
                match session {
                    Some(session) => {
                        let mut buf = packet.to_vec();
                        let mut srtp = session.lock();
                        match srtp.unprotect_rtcp(&mut buf) {
                            Ok(()) => {
                                #[cfg(feature = "std")]
                                let rtcp_trace = std::env::var("RUSTRTC_RTCP_TRACE").is_ok();
                                #[cfg(not(feature = "std"))]
                                let rtcp_trace = false;
                                if rtcp_trace {
                                    debug!(
                                        "RTCP unprotected: {} bytes head={:02x?}",
                                        buf.len(),
                                        &buf[..buf.len().min(8)]
                                    );
                                }
                                Bytes::from(buf)
                            }
                            Err(e) => {
                                debug!("SRTP unprotect RTCP failed: {}", e);
                                return;
                            }
                        }
                    }
                    None => {
                        if self.srtp_required {
                            trace!(
                                "Dropping packet because SRTP is required but session is not ready"
                            );
                            return;
                        }
                        packet
                    }
                }
            };

            let listener = {
                let guard = self.rtcp_listener.lock();
                guard.clone()
            };
            if let Some(tx) = listener {
                match parse_rtcp_packets(&unprotected, Some(addr)) {
                    Ok(packets) => {
                        if try_send_with_fallback(&tx, packets).await.is_err() {
                            let mut guard = self.rtcp_listener.lock();
                            *guard = None;
                        } else {
                        }
                    }
                    Err(e) => {
                        trace!("RTCP parse failed: {}", e);
                    }
                }
            } else {
                trace!(
                    "No RTCP listener, dropping {} bytes from {}",
                    unprotected.len(),
                    addr
                );
            }
        } else {
            // Replay any early-media packets that arrived before the SRTP
            // session was ready, then handle this one.
            if self.srtp_pending_count.load(Ordering::Relaxed) != 0 {
                self.flush_pending_srtp().await;
            }
            self.process_rtp_packet(packet, addr, marshal_buf).await;
        }
    }
}

impl RtpTransport {
    /// Decrypts (if SRTP) and delivers one inbound RTP packet. When SRTP is
    /// required but the session is not ready yet, the packet is buffered for
    /// replay instead of dropped (see [`Self::buffer_pending_srtp`]).
    async fn process_rtp_packet(&self, packet: Bytes, addr: SocketAddr, marshal_buf: &mut Vec<u8>) {
        let _packet_len = packet.len();
        let rtp_packet = {
            // Parse outside both session guards. The inner SRTP lock is
            // held only while authenticating and decrypting the packet.
            let session = self.srtp_session.lock().as_ref().cloned();
            match session {
                Some(session) => {
                    let packet = match packet.try_into_mut() {
                        Ok(packet) => packet,
                        Err(packet) => BytesMut::from(packet.as_ref()),
                    };
                    match SrtpPacket::parse(packet) {
                        Ok(srtp_packet) => {
                            let ssrc = srtp_packet.header().ssrc;
                            let payload_type = srtp_packet.header().payload_type;
                            let sequence = srtp_packet.header().sequence_number;
                            let mut srtp = session.lock();
                            match srtp.unprotect_rtp(srtp_packet) {
                                Ok(rtp_packet) => rtp_packet,
                                Err(error) => {
                                    let failures = self
                                        .srtp_unprotect_failures
                                        .fetch_add(1, Ordering::Relaxed)
                                        + 1;
                                    if failures <= 5 || failures.is_multiple_of(100) {
                                        tracing::warn!(
                                            failures,
                                            from = %addr,
                                            ssrc,
                                            payload_type,
                                            sequence,
                                            %error,
                                            "SRTP unprotect RTP failed, dropping"
                                        );
                                    }
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            trace!("SRTP parse failed: {}", e);
                            self.fire_ingress_parse_error(addr, true);
                            return;
                        }
                    }
                }
                None => {
                    if self.srtp_required {
                        // Early media can arrive before our DTLS/SRTP is
                        // ready (peer greeting during our handshake):
                        // buffer it (bounded) for replay instead of
                        // dropping it.
                        self.buffer_pending_srtp(packet, addr);
                        return;
                    }
                    match RtpPacket::parse_bytes(packet) {
                        Ok(rtp_packet) => rtp_packet,
                        Err(e) => {
                            trace!("RTP parse failed: {}", e);
                            self.fire_ingress_parse_error(addr, false);
                            return;
                        }
                    }
                }
            }
        };

        // Count every accepted inbound RTP packet at the transport layer.
        // This runs before the rewrite-bridge fast-path early-return, so
        // the counter advances for both relayed and depacketized packets.
        self.received_rtp_packets.fetch_add(1, Ordering::Relaxed);

        // Browser audio, video and RTX share one transport sequence space.
        // Observe it before relay, demux or RTX unwrapping.
        if self.has_twcc_feedback.load(Ordering::Acquire)
            && let Some(feedback) = self.twcc_feedback.read().as_ref()
        {
            feedback.observe(&rtp_packet);
        }

        // Ingress observation: fire on the plaintext packet BEFORE the
        // relay fast-path early-return, so observers (stats/DTMF/recording)
        // see every inbound packet regardless of forwarding mode. Zero cost
        // (single Acquire load) when no observer is registered.
        self.fire_ingress(&rtp_packet, addr);

        let ssrc = rtp_packet.header.ssrc;
        let pt = rtp_packet.header.payload_type;

        // Extract the RID/MID extension slices BEFORE taking the listeners
        // lock — the byte-scan depends only on the packet, not the registry,
        // so it should not run inside the demux critical section.
        let rid_id = decode_ext_id(self.rid_extension_id.load(Ordering::Relaxed));
        let mid_id = decode_ext_id(self.sdes_mid_extension_id.load(Ordering::Relaxed));
        let rid_bytes = rid_id.and_then(|id| rtp_packet.header.get_extension(id));
        let mid_bytes = mid_id.and_then(|id| rtp_packet.header.get_extension(id));

        let (listener, receiver, media_kind) = {
            let mut listeners = self.listeners.lock();
            let mut selected = None;
            let mut bind_ssrc = false;

            if let Some(rid) = &rid_bytes
                && let Ok(rid_str) = core::str::from_utf8(rid)
            {
                selected = listeners.by_rid.get(rid_str).cloned();
                bind_ssrc = selected.is_some();
            }

            if selected.is_none()
                && let Some(mid) = &mid_bytes
                && let Ok(mid_str) = core::str::from_utf8(mid)
            {
                selected = listeners.by_mid(mid_str);
                bind_ssrc = selected.is_some();
            }

            if selected.is_none() {
                selected = listeners.by_ssrc.get(&ssrc).cloned();
                bind_ssrc = false;
            }

            if selected.is_none() {
                selected = listeners.unique_by_pt(pt);
                bind_ssrc = selected.is_some();
            }

            if selected.is_none() {
                selected = listeners.single_provisional();
                bind_ssrc = false;
            }

            if let Some(tx) = selected.as_ref()
                && bind_ssrc
            {
                listeners.bind_ssrc_route(ssrc, tx.clone());
            }

            let receiver = selected.as_ref().and_then(|tx| {
                listeners
                    .routes
                    .iter()
                    .find(|route| route.tx.same_channel(tx))
                    .and_then(|route| route.receiver.as_ref())
                    .and_then(Weak::upgrade)
            });
            let media_kind = receiver.as_ref().map(|receiver| match receiver.media_kind() {
                crate::media::MediaKind::Audio => MediaKind::Audio,
                crate::media::MediaKind::Video => MediaKind::Video,
            });
            (selected, receiver, media_kind)
        };

        // Account on the original SSRC before either forwarding or depacketization.
        if let Some(receiver) = receiver
            && let Some(stats) = receiver.observe_reception(&rtp_packet)
        {
            self.schedule_receiver_report(stats);
        }
        let Some(rtp_packet) = self.try_bridge_rewrite_rtp(rtp_packet, marshal_buf, media_kind) else {
            return;
        };

        if let Some(tx) = listener {
            match try_send_dropping(&tx, (rtp_packet, addr)) {
                Ok(()) => {
                }
                Err(mpsc::TrySendError::Full(_)) => {
                }
                Err(mpsc::TrySendError::Closed(_)) => {
                    let mut listeners = self.listeners.lock();
                    listeners.by_ssrc.remove(&ssrc);
                    listeners.remove_sender(&tx);
                }
            }
        } else {
            trace!(
                "No listener found for packet SSRC: {} PT: {} from {}",
                ssrc, pt, addr
            );
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {

    #[tokio::test]
    async fn rewrite_reuses_negotiated_mid_block_after_source_extensions_are_removed() {
        let (_socket_tx, socket_rx) = tokio::sync::watch::channel(None);
        let target = Arc::new(RtpTransport::new(
            IceConn::new(socket_rx, "127.0.0.1:9000".parse().unwrap(), None),
            false,
        ));
        let rule = RtpRewriteRule {
            match_payload_type: Some(9),
            out_ssrc: 100,
            out_payload_type: None,
            sdes_mid_extension_id: Some(4),
            sdes_mid: Some("0".into()),
            rtx: None,
        };
        for strip_extensions in [false, true] {
            let mut bridge = RewriteBridge::new(
                target.clone(),
                RtpRewriteBridgeOptions { strip_extensions },
                vec![rule.clone()],
                Vec::new(),
            );
            let mut rewrite = |sequence: u16| {
                let mut packet = RtpPacket::new(
                    crate::rtp::RtpHeader::new(9, sequence, u32::from(sequence) * 160, 42),
                    vec![1],
                );
                if strip_extensions {
                    packet.header.set_extension(1, b"source").unwrap();
                }
                assert!(bridge.rewrite_packet(&mut packet));
                packet.header.extension.unwrap()
            };
            let first = rewrite(1);
            let second = rewrite(2);
            assert_eq!(first.profile, 0xBEDE);
            assert_eq!(first.data.as_ref(), &[0x40, b'0', 0, 0]);
            assert_eq!(second, first);
            assert_eq!(second.data.as_ptr(), first.data.as_ptr());
        }
    }

    #[test]
    fn rewrite_strips_source_extensions_but_stamps_negotiated_mid() {
        for strip_extensions in [false, true] {
            let mut bridge = RewriteBridge {
                target: Weak::new(),
                options: RtpRewriteBridgeOptions { strip_extensions, ..Default::default() },
                rules: [
                    (9, Some("0")),
                    (102, Some("1")),
                    (8, None),
                ]
                .into_iter()
                .map(|(pt, mid)| RtpRewriteRule {
                    match_payload_type: Some(pt),
                    out_ssrc: pt as u32,
                    out_payload_type: None,
                    sdes_mid_extension_id: mid.map(|_| 4),
                    sdes_mid: mid.map(str::to_string),
                    rtx: None,
                })
                .map(PreparedRewriteRule::from)
                .collect(),
                forwarding_enabled: None,
                timelines: BTreeMap::new(),
                nack_history: None,
            };
            for (pt, mid) in [(9, "0"), (102, "1")] {
                let mut packet = RtpPacket::new(
                    crate::rtp::RtpHeader::new(pt, 1, 160, pt as u32), vec![1u8; 10],
                );
                packet.header.set_extension(1, b"source").unwrap();
                packet.header.set_extension(4, b"wrong").unwrap();
                assert!(bridge.rewrite_packet(&mut packet));
                assert_eq!(packet.header.get_extension(4).unwrap().as_ref(), mid.as_bytes());
                assert_eq!(packet.header.get_extension(1).is_none(), strip_extensions);
            }
            // A peer without a negotiated MID still receives no extensions.
            let mut packet = RtpPacket::new(crate::rtp::RtpHeader::new(8, 1, 160, 8), vec![1u8]);
            packet.header.set_extension(1, b"source").unwrap();
            assert!(bridge.rewrite_packet(&mut packet));
            assert_eq!(packet.header.extension.is_none(), strip_extensions);
        }
    }

    #[test]
    fn rewrite_rtx_uses_the_primary_mapping_and_its_own_sequence_space() {
        use crate::rtp::RtpHeader;

        let timeline = OutboundTimeline::new(100, 90_000, 4_999, 10_000);
        let sequence = Arc::new(AtomicU16::new(u16::MAX));
        let mut bridge = RewriteBridge {
            target: Weak::new(),
            options: RtpRewriteBridgeOptions::default(),
            rules: vec![RtpRewriteRule {
                match_payload_type: Some(96),
                out_ssrc: 100,
                out_payload_type: Some(110),
                sdes_mid_extension_id: Some(4),
                sdes_mid: Some("video".into()),
                rtx: Some(RtpRtxRewrite {
                    source_payload_type: 97,
                    source_ssrcs: Some((9, 10)),
                    destination: crate::rtx::RtxSenderConfig {
                        rtx_ssrc: 101,
                        rtx_payload_type: 111,
                    },
                    sequence: sequence.clone(),
                }),
            }
            .into()],
            forwarding_enabled: None,
            timelines: [(100, timeline.clone())].into(),
            nack_history: None,
        };
        let mut first = RtpPacket::new(RtpHeader::new(96, u16::MAX - 1, 30_000, 9), vec![1]);
        let mut later = RtpPacket::new(RtpHeader::new(96, 0, 36_000, 9), vec![2]);
        assert!(bridge.rewrite_packet(&mut first));
        assert!(bridge.rewrite_packet(&mut later));
        assert_eq!(first.header.sequence_number, 5_000);
        assert_eq!(later.header.sequence_number, 5_002);

        let mut repair = RtpPacket::new(
            RtpHeader::new(97, 300, 33_000, 10),
            vec![0xff, 0xff, 0x1a, 0x2b],
        );
        repair.header.marker = true;
        repair.header.set_extension(1, b"source").unwrap();

        let mut wrong_source = repair.clone();
        wrong_source.header.ssrc = 11;
        assert!(!bridge.rewrite_packet(&mut wrong_source));
        let mut outside_run = repair.clone();
        outside_run.payload = Bytes::from_static(&[0, 1, 0x1a, 0x2b]);
        assert!(!bridge.rewrite_packet(&mut outside_run));
        let mut malformed = repair.clone();
        malformed.payload = Bytes::from_static(&[0xff]);
        assert!(!bridge.rewrite_packet(&mut malformed));
        assert_eq!(sequence.load(Ordering::Relaxed), u16::MAX);

        let mut repeated = repair.clone();
        assert!(bridge.rewrite_packet(&mut repair));
        assert!(bridge.rewrite_packet(&mut repeated));
        assert_eq!(repair.header.ssrc, 101);
        assert_eq!(repair.header.payload_type, 111);
        assert_eq!(repair.header.sequence_number, u16::MAX);
        assert_eq!(repeated.header.sequence_number, 0);
        assert_eq!(repair.header.timestamp, later.header.timestamp.wrapping_sub(3_000));
        assert!(repair.header.marker);
        assert_eq!(repair.header.get_extension(4).unwrap().as_ref(), b"video");
        assert!(repair.header.get_extension(1).is_none());
        assert_eq!(&repair.payload[..2], &5_001u16.to_be_bytes());
        assert_eq!(&repair.payload[2..], &[0x1a, 0x2b]);
        assert_eq!(timeline.next_sequence_number(), 5_003);

        let mut replacement = RtpPacket::new(RtpHeader::new(96, 1, 39_000, 13), vec![3]);
        assert!(bridge.rewrite_packet(&mut replacement));
        let mut old_repair = RtpPacket::new(RtpHeader::new(97, 301, 33_000, 10), vec![0xff, 0xff, 4]);
        assert!(!bridge.rewrite_packet(&mut old_repair));
        assert_eq!(sequence.load(Ordering::Relaxed), 1);
    }

    use super::*;
    use crate::transports::ice::conn::IceConn;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn observer_distinguishes_parse_failure_and_completed_send() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        #[derive(Default)]
        struct Events {
            parse_errors: Mutex<Vec<(SocketAddr, bool)>>,
            sends: Mutex<Vec<(u32, u8, usize)>>,
        }
        impl RtpObserver for Events {
            fn on_ingress_parse_error(&self, src_addr: SocketAddr, protected: bool) {
                self.parse_errors.lock().push((src_addr, protected));
            }

            fn on_send_complete(&self, ssrc: u32, pt: u8, bytes: usize) {
                self.sends.lock().push((ssrc, pt, bytes));
            }
        }

        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = remote.local_addr().unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(socket)));
        let transport = RtpTransport::new(IceConn::new(socket_rx, remote_addr, None), false);
        let events = Arc::new(Events::default());
        transport.add_observer(events.clone());
        let packet = RtpPacket::new(crate::rtp::RtpHeader::new(0, 1, 160, 42), vec![0; 160]);
        transport.feed_packet(Bytes::from_static(&[0x80, 0]), remote_addr).await;
        transport.feed_packet(Bytes::from(packet.marshal().unwrap()), remote_addr).await;
        transport.set_rtp_send_allowed(false);
        assert_eq!(transport.send_rtp(packet.clone()).await.unwrap(), 0);
        transport.set_rtp_send_allowed(true);
        let sent = transport.send_rtp(packet.clone()).await.unwrap();
        socket_tx.send(None).unwrap();
        assert!(transport.send_rtp(packet).await.is_err());

        assert_eq!(&*events.parse_errors.lock(), &[(remote_addr, false)]);
        assert_eq!(&*events.sends.lock(), &[(42, 0, sent)]);
    }

    #[tokio::test]
    async fn observer_distinguishes_immediate_and_deferred_relay_results() {
        use crate::peer_connection::RtpRelaySendOutcome;
        use crate::platform::net::{NetError, UdpSocket as PlatformUdpSocket};
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::{Notify, oneshot, watch};

        struct DeferredSocket(mpsc::UnboundedSender<oneshot::Sender<Result<(), NetError>>>);

        #[async_trait]
        impl PlatformUdpSocket for DeferredSocket {
            async fn recv_from(&self, _: &mut [u8]) -> Result<(usize, SocketAddr), NetError> {
                core::future::pending().await
            }

            async fn send_to(&self, buf: &[u8], _: SocketAddr) -> Result<usize, NetError> {
                let (complete, wait) = oneshot::channel();
                self.0.send(complete).unwrap();
                wait.await.unwrap()?;
                Ok(buf.len())
            }

            fn local_addr(&self) -> Result<SocketAddr, NetError> {
                Ok("127.0.0.1:9000".parse().unwrap())
            }
        }

        #[derive(Default)]
        struct Events {
            relay: Mutex<Vec<(u32, u8, RtpRelaySendOutcome)>>,
            awaited: Mutex<Vec<usize>>,
            ready: Notify,
        }

        impl RtpObserver for Events {
            fn on_relay_send_result(&self, ssrc: u32, pt: u8, outcome: RtpRelaySendOutcome) {
                self.relay.lock().push((ssrc, pt, outcome));
                if matches!(
                    outcome,
                    RtpRelaySendOutcome::Sent { deferred: true, .. } | RtpRelaySendOutcome::NotDelivered { deferred: true }
                ) {
                    self.ready.notify_one();
                }
            }

            fn on_send_complete(&self, _: u32, _: u8, bytes: usize) {
                self.awaited.lock().push(bytes);
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        socket.writable().await.unwrap();
        let (socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(socket)));
        let target = Arc::new(RtpTransport::new(
            IceConn::new(socket_rx, peer_addr, None),
            false,
        ));
        let target_events = Arc::new(Events::default());
        target.add_observer(target_events.clone());

        let (_source_tx, source_rx) = watch::channel(None);
        let source = RtpTransport::new(IceConn::new(source_rx, peer_addr, None), false);
        let source_events = Arc::new(Events::default());
        source.add_observer(source_events.clone());
        source.bridge_rewrite_rules_with_timelines(
            target.clone(),
            Default::default(),
            vec![RtpRewriteRule {
                out_ssrc: 777,
                match_payload_type: Some(0),
                out_payload_type: Some(8),
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            }],
            Vec::new(),
        );

        let packet = |seq| {
            let header = crate::rtp::RtpHeader::new(0, seq, u32::from(seq) * 160, 42);
            Bytes::from(RtpPacket::new(header, vec![1; 20]).marshal().unwrap())
        };
        source.feed_packet(packet(1), peer_addr).await;
        assert_eq!(
            &*target_events.relay.lock(),
            &[(777, 8, RtpRelaySendOutcome::Sent { bytes: 32, deferred: false })]
        );
        let mut raw = [0; 64];
        let (size, _) = tokio::time::timeout(
            core::time::Duration::from_secs(1),
            peer.recv_from(&mut raw),
        )
        .await
        .unwrap()
        .unwrap();
        let written = RtpPacket::parse(&raw[..size]).unwrap();
        assert_eq!((written.header.ssrc, written.header.payload_type), (777, 8));

        socket_tx.send(None).unwrap();
        source.feed_packet(packet(2), peer_addr).await;
        let (deferred, mut writes) = mpsc::unbounded_channel();
        socket_tx
            .send(Some(IceSocketWrapper::Platform(Arc::new(DeferredSocket(deferred)))))
            .unwrap();
        source.feed_packet(packet(3), peer_addr).await;
        let timeout = core::time::Duration::from_secs(1);
        let complete = tokio::time::timeout(timeout, writes.recv()).await.unwrap().unwrap();
        assert_eq!(
            &*target_events.relay.lock(),
            &[
                (777, 8, RtpRelaySendOutcome::Sent { bytes: 32, deferred: false }),
                (777, 8, RtpRelaySendOutcome::NotDelivered { deferred: false }),
            ]
        );
        complete.send(Ok(())).unwrap();
        tokio::time::timeout(timeout, target_events.ready.notified())
            .await
            .unwrap();

        source.feed_packet(packet(4), peer_addr).await;
        let fail = tokio::time::timeout(timeout, writes.recv()).await.unwrap().unwrap();
        fail.send(Err(NetError::Other)).unwrap();
        tokio::time::timeout(timeout, target_events.ready.notified())
            .await
            .unwrap();
        assert_eq!(
            &*target_events.relay.lock(),
            &[
                (777, 8, RtpRelaySendOutcome::Sent { bytes: 32, deferred: false }),
                (777, 8, RtpRelaySendOutcome::NotDelivered { deferred: false }),
                (777, 8, RtpRelaySendOutcome::Sent { bytes: 32, deferred: true }),
                (777, 8, RtpRelaySendOutcome::NotDelivered { deferred: true }),
            ]
        );
        assert!(target_events.awaited.lock().is_empty());
        assert!(source_events.relay.lock().is_empty());

        source.feed_packet(packet(5), peer_addr).await;
        let pending = tokio::time::timeout(timeout, writes.recv()).await.unwrap().unwrap();
        let weak = Arc::downgrade(&target);
        drop(target);
        assert!(weak.upgrade().is_none(), "pending write retained the destination");
        pending.send(Ok(())).unwrap();
    }

    #[tokio::test]
    async fn send_accounting_is_shared_and_excludes_rejected_packets() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(socket.clone())));
        let target = Arc::new(RtpTransport::new(IceConn::new(socket_rx, remote.local_addr().unwrap(), None), false));
        let stats = Arc::new(RtpSendStats::default());
        let other_stats = Arc::new(RtpSendStats::default());
        target.register_send_stats(777, &stats);
        target.register_send_stats(888, &other_stats);
        let timeline = OutboundTimeline::new(777, 8000, 100, 1000);
        let mut packet = RtpPacket::new(crate::rtp::RtpHeader::new(0, 0, 0, 0), vec![0xff; 160]);
        timeline.write_frame(&mut packet);
        assert_eq!(stats.snapshot(), (0, 0), "allocation is not a send");
        assert!(target.send_rtp(packet).await.unwrap() > 0);
        assert_eq!(stats.snapshot(), (1, 160));

        // Raw DTMF uses the same transport accounting, without copying its
        // sequence/timestamp back into the timeline.
        let mut event = RtpPacket::new(crate::rtp::RtpHeader::new(101, 1, 2000, 9), vec![5, 0x80, 0, 160]);
        timeline.write_peer(&mut event, 8000);
        target.send_rtp(event.clone()).await.unwrap();
        assert_eq!(stats.snapshot(), (2, 164));
        target.set_rtp_send_allowed(false);
        assert_eq!(target.send_rtp(event.clone()).await.unwrap(), 0);
        assert_eq!(stats.snapshot(), (2, 164), "direction rejection is not sent");
        target.set_rtp_send_allowed(true);

        let (_source_tx, source_rx) = watch::channel(None);
        let source = RtpTransport::new(IceConn::new(source_rx, remote.local_addr().unwrap(), None), false);
        source.bridge_rewrite_rules_with_timelines(target.clone(), Default::default(),
            vec![RtpRewriteRule { out_ssrc: 777, match_payload_type: None, out_payload_type: None, sdes_mid_extension_id: None, sdes_mid: None, rtx: None }], vec![timeline.clone()]);
        let incoming = RtpPacket::new(crate::rtp::RtpHeader::new(0, 30, 9000, 42), vec![1; 80]);
        let mut buf = Vec::new();
        // A failed relay submission must not count even though mapping ran.
        socket_tx.send(None).unwrap();
        source.try_bridge_rewrite_rtp(incoming.clone(), &mut buf, None);
        assert_eq!(stats.snapshot(), (2, 164));
        assert!(target.send_rtp(event.clone()).await.is_err());
        assert_eq!(stats.snapshot(), (2, 164));
        socket_tx.send(Some(IceSocketWrapper::Udp(socket))).unwrap();
        source.try_bridge_rewrite_rtp(incoming, &mut buf, None);
        assert_eq!(stats.snapshot(), (3, 244), "relay counted exactly once");
        assert_eq!(other_stats.snapshot(), (0, 0), "BUNDLE SSRCs stay independent");

        let (_secure_tx, secure_rx) = watch::channel(None);
        let secure = RtpTransport::new(IceConn::new(secure_rx, remote.local_addr().unwrap(), None), true);
        secure.register_send_stats(777, &stats);
        assert!(secure.send_rtp(event).await.is_err());
        assert_eq!(stats.snapshot(), (3, 244), "missing SRTP session is not sent");
    }

    #[tokio::test]
    async fn test_specific_listener_isolation() {
        use crate::transports::ice::IceSocketWrapper;
        use bytes::Bytes;
        use tokio::sync::watch;

        let (_ice_tx, ice_rx) = watch::channel(None::<IceSocketWrapper>);
        let ice_conn = IceConn::new(ice_rx, "127.0.0.1:1234".parse().unwrap(), None);
        let transport = RtpTransport::new(ice_conn, false);

        let (tx, mut rx) = mpsc::channel(10);
        // Register listener for specific SSRC
        transport.register_listener_sync(100, tx);

        // First packet with SSRC 100
        let header1 = crate::rtp::RtpHeader::new(0, 1, 0, 100);
        let packet1 = crate::rtp::RtpPacket::new(header1, vec![1u8; 160]);
        let mut marshal_buf = Vec::new();
        transport
            .receive(
                Bytes::from(packet1.marshal().unwrap()),
                "127.0.0.1:5000".parse().unwrap(),
                &mut marshal_buf,
            )
            .await;

        let received1 = rx.recv().await.expect("First packet should be received");
        assert_eq!(received1.0.header.ssrc, 100);

        // Second packet with different SSRC 200 but same PT
        let header2 = crate::rtp::RtpHeader::new(0, 2, 160, 200);
        let packet2 = crate::rtp::RtpPacket::new(header2, vec![2u8; 160]);
        transport
            .receive(
                Bytes::from(packet2.marshal().unwrap()),
                "127.0.0.1:5000".parse().unwrap(),
                &mut marshal_buf,
            )
            .await;

        // With default settings (allow_ssrc_change=false), new SSRC should be dropped
        tokio::time::timeout(tokio::time::Duration::from_millis(50), rx.recv())
            .await
            .expect_err(
                "Second packet with new SSRC should be dropped when allow_ssrc_change=false",
            );

        // Verify new SSRC is not automatically bound
        assert!(!transport.has_listener(200));
    }

    #[tokio::test]
    async fn early_srtp_packets_are_buffered_and_replayed() {
        use crate::srtp::{SrtpKeyingMaterial, SrtpProfile, SrtpSession};
        use crate::transports::ice::IceSocketWrapper;
        use bytes::Bytes;
        use tokio::sync::watch;

        let (_ice_tx, ice_rx) = watch::channel(None::<IceSocketWrapper>);
        let ice_conn = IceConn::new(ice_rx, "127.0.0.1:1234".parse().unwrap(), None);

        // Identical keying both ways (mirrors the two endpoints of a call).
        let key = || SrtpKeyingMaterial::new(vec![7u8; 16], vec![9u8; 14]);
        let mut tx_session = SrtpSession::new(SrtpProfile::Aes128Sha1_80, key(), key()).unwrap();

        let header = crate::rtp::RtpHeader::new(0, 1, 160, 4242);
        let plain = crate::rtp::RtpPacket::new(header, vec![0xAB; 160]);
        let mut protected = vec![0u8; tx_session.protected_rtp_len(&plain)];
        tx_session.protect_rtp(&plain, &mut protected).unwrap();

        // SRTP required, session not ready yet → buffer, never deliver.
        let transport = RtpTransport::new(ice_conn, true);
        let (tx, mut rx) = mpsc::channel(10);
        transport.register_listener_sync(4242, tx);
        let mut marshal_buf = Vec::new();
        transport
            .receive(
                Bytes::from(protected),
                "127.0.0.1:5000".parse().unwrap(),
                &mut marshal_buf,
            )
            .await;
        assert!(
            tokio::time::timeout(tokio::time::Duration::from_millis(30), rx.recv())
                .await
                .is_err(),
            "packet must not be delivered before the SRTP session is ready"
        );

        // Session ready → the buffered early media replays and decrypts.
        let rx_session = SrtpSession::new(SrtpProfile::Aes128Sha1_80, key(), key()).unwrap();
        transport.start_srtp(rx_session);
        transport.flush_pending_srtp().await;

        let got = tokio::time::timeout(tokio::time::Duration::from_millis(100), rx.recv())
            .await
            .expect("buffered packet must be replayed after start_srtp")
            .expect("listener alive");
        assert_eq!(got.0.header.ssrc, 4242);
        assert_eq!(&got.0.payload[..], &[0xAB; 160][..]);
    }

    #[tokio::test]
    async fn srtp_pending_buffer_is_bounded() {
        use crate::transports::ice::IceSocketWrapper;
        use bytes::Bytes;
        use tokio::sync::watch;

        let (_ice_tx, ice_rx) = watch::channel(None::<IceSocketWrapper>);
        let ice_conn = IceConn::new(ice_rx, "127.0.0.1:1234".parse().unwrap(), None);
        let transport = RtpTransport::new(ice_conn, true);
        let addr = "127.0.0.1:5000".parse().unwrap();
        let mut marshal_buf = Vec::new();

        // Push three times the packet cap with no session: the buffer must stay
        // within both caps (drop-oldest) — the OOM guard.
        for seq in 0..(SRTP_PENDING_MAX_PACKETS as u16 * 3) {
            let header = crate::rtp::RtpHeader::new(0, seq, seq as u32 * 160, 7);
            let packet = crate::rtp::RtpPacket::new(header, vec![0u8; 160]);
            transport
                .receive(
                    Bytes::from(packet.marshal().unwrap()),
                    addr,
                    &mut marshal_buf,
                )
                .await;
        }

        assert!(
            transport.srtp_pending_count.load(Ordering::Relaxed) <= SRTP_PENDING_MAX_PACKETS,
            "packet count exceeded the cap"
        );
        assert!(
            transport.srtp_pending_bytes.load(Ordering::Relaxed) <= SRTP_PENDING_MAX_BYTES,
            "byte count exceeded the cap"
        );
    }

    #[tokio::test]
    async fn test_provisional_listener_promiscuous_mode() {
        use crate::transports::ice::IceSocketWrapper;
        use bytes::Bytes;
        use tokio::sync::watch;

        // Setup RtpTransport with a mock/dummy IceConn
        let (_ice_tx, ice_rx) = watch::channel(None::<IceSocketWrapper>);
        let ice_conn = IceConn::new(ice_rx, "127.0.0.1:1234".parse().unwrap(), None);
        let transport = RtpTransport::new(ice_conn, false);

        // Register a provisional listener
        let (tx, mut rx) = mpsc::channel(100);
        transport.register_provisional_listener(tx);

        let addr = "127.0.0.1:5000".parse().unwrap();

        // 1. Send Packet 1 with SSRC 1111
        let ssrc1 = 1111u32;
        let header1 = crate::rtp::RtpHeader::new(0, 1, 0, ssrc1);
        let packet1 = crate::rtp::RtpPacket::new(header1, vec![0u8; 160]);
        let bytes1 = packet1.marshal().unwrap();
        let mut marshal_buf = Vec::new();
        transport
            .receive(Bytes::from(bytes1), addr, &mut marshal_buf)
            .await;

        let received1 = rx.recv().await.expect("Should receive packet 1");
        assert_eq!(received1.0.header.ssrc, ssrc1);

        // Verify SSRC is NOT bound (promiscuous mode)
        assert!(
            !transport.has_listener(ssrc1),
            "SSRC should NOT be bound in promiscuous mode"
        );

        // 2. Send Packet 2 with SSRC 2222 (Simulate Stream Switch)
        // In previous 'strict' provisional mode, this would be dropped because provisional was consumed.
        // In 'promiscuous' mode, it should be received.
        let ssrc2 = 2222u32;
        let header2 = crate::rtp::RtpHeader::new(0, 2, 160, ssrc2);
        let packet2 = crate::rtp::RtpPacket::new(header2, vec![1u8; 160]);
        let bytes2 = packet2.marshal().unwrap();

        transport
            .receive(Bytes::from(bytes2), addr, &mut marshal_buf)
            .await;

        let received2 = rx.recv().await.expect("Should receive packet 2 (new SSRC)");
        assert_eq!(received2.0.header.ssrc, ssrc2);

        // 3. Send Packet 3 with SSRC 3333 with different PT
        let ssrc3 = 3333u32;
        let header3 = crate::rtp::RtpHeader::new(8, 3, 320, ssrc3); // PT 8
        let packet3 = crate::rtp::RtpPacket::new(header3, vec![2u8; 160]);
        let bytes3 = packet3.marshal().unwrap();

        transport
            .receive(Bytes::from(bytes3), addr, &mut marshal_buf)
            .await;

        let received3 = rx
            .recv()
            .await
            .expect("Should receive packet 3 (New PT/SSRC)");
        assert_eq!(received3.0.header.ssrc, ssrc3);
        assert_eq!(received3.0.header.payload_type, 8);
    }

    #[tokio::test]
    async fn test_ambiguous_payload_type_without_mid_or_ssrc_is_dropped() {
        use crate::transports::ice::IceSocketWrapper;
        use bytes::Bytes;
        use tokio::sync::watch;

        let (_ice_tx, ice_rx) = watch::channel(None::<IceSocketWrapper>);
        let ice_conn = IceConn::new(ice_rx, "127.0.0.1:1234".parse().unwrap(), None);
        let transport = RtpTransport::new(ice_conn, false);

        let (audio_tx, mut audio_rx) = mpsc::channel(10);
        transport.register_provisional_listener(audio_tx.clone());
        transport.register_payload_list_listener(vec![96], audio_tx);

        let (video_tx, mut video_rx) = mpsc::channel(10);
        transport.register_provisional_listener(video_tx.clone());
        transport.register_payload_list_listener(vec![96], video_tx);

        let header = crate::rtp::RtpHeader::new(96, 1, 0, 4444);
        let packet = crate::rtp::RtpPacket::new(header, vec![0u8; 160]);
        let mut marshal_buf = Vec::new();
        transport
            .receive(
                Bytes::from(packet.marshal().unwrap()),
                "127.0.0.1:5000".parse().unwrap(),
                &mut marshal_buf,
            )
            .await;

        tokio::time::timeout(tokio::time::Duration::from_millis(50), audio_rx.recv())
            .await
            .expect_err("ambiguous packet should not be routed to audio");
        tokio::time::timeout(tokio::time::Duration::from_millis(50), video_rx.recv())
            .await
            .expect_err("ambiguous packet should not be routed to video");
        assert!(!transport.has_listener(4444));
    }

    #[tokio::test]
    async fn test_mid_routes_and_binds_ssrc_when_payload_type_is_ambiguous() {
        use crate::transports::ice::IceSocketWrapper;
        use bytes::Bytes;
        use tokio::sync::watch;

        let (_ice_tx, ice_rx) = watch::channel(None::<IceSocketWrapper>);
        let ice_conn = IceConn::new(ice_rx, "127.0.0.1:1234".parse().unwrap(), None);
        let transport = RtpTransport::new(ice_conn, false);
        transport.set_sdes_mid_extension_id(Some(1));

        let (audio_tx, mut audio_rx) = mpsc::channel(10);
        transport.register_mid_listener("as".to_string(), audio_tx.clone());
        transport.register_payload_list_listener(vec![96], audio_tx);

        let (video_tx, mut video_rx) = mpsc::channel(10);
        transport.register_mid_listener("vs".to_string(), video_tx.clone());
        transport.register_payload_list_listener(vec![96], video_tx);

        let mut header = crate::rtp::RtpHeader::new(96, 1, 0, 5555);
        header.set_extension(1, b"vs").unwrap();
        let packet = crate::rtp::RtpPacket::new(header, vec![0u8; 160]);
        let mut marshal_buf = Vec::new();
        transport
            .receive(
                Bytes::from(packet.marshal().unwrap()),
                "127.0.0.1:5000".parse().unwrap(),
                &mut marshal_buf,
            )
            .await;

        let received = video_rx
            .recv()
            .await
            .expect("packet with video MID should route to video");
        assert_eq!(received.0.header.ssrc, 5555);
        tokio::time::timeout(tokio::time::Duration::from_millis(50), audio_rx.recv())
            .await
            .expect_err("packet with video MID should not route to audio");
        assert!(transport.has_listener(5555));

        let header = crate::rtp::RtpHeader::new(96, 2, 160, 5555);
        let packet = crate::rtp::RtpPacket::new(header, vec![1u8; 160]);
        transport
            .receive(
                Bytes::from(packet.marshal().unwrap()),
                "127.0.0.1:5000".parse().unwrap(),
                &mut marshal_buf,
            )
            .await;

        let received = video_rx
            .recv()
            .await
            .expect("bound SSRC should route without MID");
        assert_eq!(received.0.header.sequence_number, 2);
    }

    #[tokio::test]
    async fn test_mid_route_overrides_existing_ssrc_mapping() {
        use crate::transports::ice::IceSocketWrapper;
        use bytes::Bytes;
        use tokio::sync::watch;

        let (_ice_tx, ice_rx) = watch::channel(None::<IceSocketWrapper>);
        let ice_conn = IceConn::new(ice_rx, "127.0.0.1:1234".parse().unwrap(), None);
        let transport = RtpTransport::new(ice_conn, false);
        transport.set_sdes_mid_extension_id(Some(1));

        let (audio_tx, mut audio_rx) = mpsc::channel(10);
        transport.register_listener_sync(6666, audio_tx.clone());
        transport.register_mid_listener("as".to_string(), audio_tx);

        let (video_tx, mut video_rx) = mpsc::channel(10);
        transport.register_mid_listener("vs".to_string(), video_tx);

        let mut header = crate::rtp::RtpHeader::new(96, 1, 0, 6666);
        header.set_extension(1, b"vs").unwrap();
        let packet = crate::rtp::RtpPacket::new(header, vec![0u8; 160]);
        let mut marshal_buf = Vec::new();
        transport
            .receive(
                Bytes::from(packet.marshal().unwrap()),
                "127.0.0.1:5000".parse().unwrap(),
                &mut marshal_buf,
            )
            .await;

        let received = video_rx
            .recv()
            .await
            .expect("MID should override stale SSRC mapping");
        assert_eq!(received.0.header.ssrc, 6666);
        tokio::time::timeout(tokio::time::Duration::from_millis(50), audio_rx.recv())
            .await
            .expect_err("stale SSRC mapping should not receive the MID packet");

        let header = crate::rtp::RtpHeader::new(96, 2, 160, 6666);
        let packet = crate::rtp::RtpPacket::new(header, vec![1u8; 160]);
        transport
            .receive(
                Bytes::from(packet.marshal().unwrap()),
                "127.0.0.1:5000".parse().unwrap(),
                &mut marshal_buf,
            )
            .await;

        let received = video_rx
            .recv()
            .await
            .expect("corrected SSRC mapping should receive packets without MID");
        assert_eq!(received.0.header.sequence_number, 2);
    }

    #[tokio::test]
    async fn test_rewrite_bridge_rewrites_packet_fields() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let src_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_src_tx, src_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(src_socket))));
        let src_conn = IceConn::new(src_rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = RtpTransport::new(src_conn, false);

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        src_transport.bridge_rewrite_to(
            dst_transport.clone(),
            RtpRewriteBridgeParams {
                out_ssrc: 1000,
                payload_type: Some(96),
                dtmf_payload_type: None,
                strip_extensions: false,
            },
        );

        let mut guard = src_transport.rewrite_bridges.lock();
        let bridge = &mut guard[0].1;

        let mut packet = RtpPacket::new(crate::rtp::RtpHeader::new(0, 7, 1111, 100), vec![1u8; 32]);
        bridge.rewrite_packet(&mut packet);
        drop(guard);

        assert_eq!(packet.header.ssrc, 1000);
        assert_eq!(packet.header.payload_type, 96);
        // No sender shares SSRC 1000: its timeline starts where the source is.
        assert_eq!(packet.header.sequence_number, 7);
        assert_eq!(packet.header.timestamp, 1111);
    }

    /// Reproduction of the incident behind the ring→answer mute: a plain-RTP
    /// trunk sent early media on one SSRC, switched to a second SSRC (ringback
    /// generator) for the ringing phase, then switched BACK to the original
    /// SSRC on answer. Because the rewrite bridge kept one outgoing sequence
    /// counter per source SSRC, the outgoing stream restarted at the seed and
    /// the resumed stream resumed BELOW the numbers the interim stream had
    /// already consumed — the receiver discarded the overlapping post-answer
    /// packets (~2.3 s of audio).
    ///
    /// Contract: the bridge OWNS the outgoing timeline. Sequence numbers must
    /// be strictly monotonic in emission order and output timestamps must
    /// never go backwards, regardless of source SSRC churn.
    #[tokio::test]
    async fn test_rewrite_bridge_source_ssrc_switch_keeps_output_timeline_monotonic() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let src_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_src_tx, src_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(src_socket))));
        let src_conn = IceConn::new(src_rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = RtpTransport::new(src_conn, false);

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        src_transport.bridge_rewrite_rules_to(
            dst_transport.clone(),
            RtpRewriteBridgeOptions {
                strip_extensions: false,
            },
            vec![RtpRewriteRule {
                match_payload_type: None,
                out_ssrc: 0xABCD,
                out_payload_type: None,
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            }],
        );

        let mut guard = src_transport.rewrite_bridges.lock();
        let bridge = &mut guard[0].1;

        let mut emitted: Vec<(u16, u32, bool)> = Vec::new();
        let mut feed = |src_ssrc: u32, src_seq: u16, src_ts: u32, marker: bool| {
            let mut header = crate::rtp::RtpHeader::new(8, src_seq, src_ts, src_ssrc);
            header.marker = marker;
            let mut packet = RtpPacket::new(header, vec![0xd5u8; 160]);
            bridge.rewrite_packet(&mut packet);
            assert_eq!(
                packet.header.ssrc, 0xABCD,
                "destination SSRC must stay fixed"
            );
            emitted.push((
                packet.header.sequence_number,
                packet.header.timestamp,
                packet.header.marker,
            ));
        };

        // Phase 1: main stream, 13 packets (as captured: seq 40781.., 20 ms cadence).
        for i in 0..13u16 {
            feed(0x1000_0001, 17672 + i, 100_000 + 160 * i as u32, i == 0);
        }
        // Phase 2: ringback generator takes over on a second SSRC with an
        // unrelated timestamp domain, 130 packets of ringing.
        for i in 0..130u16 {
            feed(0x2000_0002, 58089 + i, 900_000 + 160 * i as u32, i == 0);
        }
        // Phase 3: answer — the trunk returns to the ORIGINAL SSRC, continuing
        // its original timestamp timeline (phase-1 ts + 23520 = 2.94 s).
        for i in 0..5u16 {
            feed(0x1000_0001, 17819 + i, 123_520 + 160 * i as u32, i == 0);
        }

        let (seqs, tss, markers): (Vec<u16>, Vec<u32>, Vec<bool>) = {
            let mut s = Vec::with_capacity(emitted.len());
            let mut t = Vec::with_capacity(emitted.len());
            let mut m = Vec::with_capacity(emitted.len());
            for (seq, ts, marker) in emitted.drain(..) {
                s.push(seq);
                t.push(ts);
                m.push(marker);
            }
            (s, t, m)
        };
        assert_eq!(seqs.len(), 148);

        // 1) Sequence numbers: strictly consecutive in emission order — no
        //    resets, no re-use, so the receiver never sees a "stale" packet.
        for w in seqs.windows(2) {
            assert_eq!(
                w[1].wrapping_sub(w[0]),
                1,
                "outgoing sequence numbers must advance by exactly 1 ({} -> {})",
                w[0],
                w[1]
            );
        }

        // 2) Timestamps: never backwards in emission order. A receiver's
        //    jitter buffer treats a decreasing timestamp on the same SSRC as a
        //    stream restart and stops rendering.
        for w in tss.windows(2) {
            assert!(
                w[1].wrapping_sub(w[0]) < 0x8000_0000,
                "outgoing timestamps must not go backwards ({} -> {})",
                w[0],
                w[1]
            );
        }

        // 3) The stream switch into phase 2 continues the timeline right
        //    after the last packet of phase 1 (one 20 ms frame step).
        assert_eq!(
            tss[13],
            tss[12] + 160,
            "phase-2 must continue phase-1 timeline"
        );
        assert!(
            markers[13],
            "first packet after a source switch must carry the marker bit"
        );

        // 4) The switch BACK to the resumed main stream continues AFTER the
        //    ringback tail — this is exactly where the incident discarded
        //    117 packets.
        assert_eq!(
            tss[143],
            tss[142] + 160,
            "resumed stream must continue the ringback tail"
        );
        assert!(markers[143], "resume packet must carry the marker bit");
    }

    /// Defect class: a SHORT interim stream (≤ a handful of packets) must not
    /// trick the resumed stream into re-using numbers the interim stream just
    /// consumed. The resumed stream re-anchors past the high-water mark even
    /// when it returns "quickly".
    #[tokio::test]
    async fn test_rewrite_bridge_short_interim_stream_never_reuses_sequences() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let src_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_src_tx, src_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(src_socket))));
        let src_conn = IceConn::new(src_rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = RtpTransport::new(src_conn, false);

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        src_transport.bridge_rewrite_rules_to(
            dst_transport.clone(),
            RtpRewriteBridgeOptions {
                strip_extensions: false,
            },
            vec![RtpRewriteRule {
                match_payload_type: None,
                out_ssrc: 0xABCD,
                out_payload_type: None,
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            }],
        );

        let mut guard = src_transport.rewrite_bridges.lock();
        let bridge = &mut guard[0].1;

        let mut emitted: Vec<(u16, u32)> = Vec::new();
        let mut feed = |src_ssrc: u32, src_seq: u16, src_ts: u32| {
            let header = crate::rtp::RtpHeader::new(8, src_seq, src_ts, src_ssrc);
            let mut packet = RtpPacket::new(header, vec![0xd5u8; 160]);
            bridge.rewrite_packet(&mut packet);
            emitted.push((packet.header.sequence_number, packet.header.timestamp));
        };

        // Main stream: 13 packets.
        for i in 0..13u16 {
            feed(0x1000_0001, 100 + i, 100_000 + 160 * i as u32);
        }
        // Brief interim stream: only 5 packets.
        for i in 0..5u16 {
            feed(0x2000_0002, 900 + i, 700_000 + 160 * i as u32);
        }
        // Main stream resumes for 5 packets.
        for i in 0..5u16 {
            feed(0x1000_0001, 113 + i, 120_800 + 160 * i as u32);
        }

        // Every outgoing sequence number must be unique AND strictly advance.
        let mut seqs: Vec<u16> = emitted.iter().map(|(s, _)| *s).collect();
        let n = seqs.len();
        seqs.sort();
        seqs.dedup();
        assert_eq!(seqs.len(), n, "no sequence number may ever be re-used");
        for w in emitted.windows(2) {
            assert_eq!(
                w[1].0.wrapping_sub(w[0].0),
                1,
                "outgoing sequence numbers must advance by exactly 1"
            );
        }
        // Timestamps never backwards.
        for w in emitted.windows(2) {
            assert!(
                w[1].1.wrapping_sub(w[0].1) < 0x8000_0000,
                "outgoing timestamps must not go backwards"
            );
        }
    }

    /// A bounded old queue interleaved with current packets must not repeatedly
    /// add the same source-clock gap to every following packet's timestamp.
    #[tokio::test]
    async fn test_rewrite_bridge_reordered_same_source_does_not_amplify_clock_span() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        for (name, source_packets) in [
            ("ordered", vec![(0, 0), (1, 160), (2, 320), (3, 480)]),
            (
                "wrap",
                vec![
                    (65534, u32::MAX - 319),
                    (65535, u32::MAX - 159),
                    (0, 0),
                    (1, 160),
                ],
            ),
            (
                "backlog-current",
                vec![
                    (0, 0),
                    (95, 15200),
                    (1, 160),
                    (96, 15360),
                    (2, 320),
                    (97, 15520),
                    (3, 480),
                ],
            ),
        ] {
            let output_seed = if name == "wrap" {
                u32::MAX - 319
            } else {
                50000
            };
            let src_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (_src_tx, src_rx) =
                watch::channel(Some(IceSocketWrapper::Udp(Arc::new(src_socket))));
            let src_conn = IceConn::new(src_rx, "127.0.0.1:9".parse().unwrap(), None);
            let src_transport = RtpTransport::new(src_conn, false);

            let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (_dst_tx, dst_rx) =
                watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
            let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
            let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

            src_transport.bridge_rewrite_rules_with_timelines(
                dst_transport,
                RtpRewriteBridgeOptions::default(),
                vec![RtpRewriteRule {
                    match_payload_type: None,
                    out_ssrc: 10000,
                    out_payload_type: Some(0),
                    sdes_mid_extension_id: None,
                    sdes_mid: None,
                    rtx: None,
                }],
                vec![OutboundTimeline::new(
                    10000,
                    8000,
                    47294,
                    output_seed.wrapping_sub(160),
                )],
            );
            let mut guard = src_transport.rewrite_bridges.lock();
            let bridge = &mut guard[0].1;
            let mut emitted = Vec::new();
            for &(seq, timestamp) in &source_packets {
                let header = crate::rtp::RtpHeader::new(8, seq, timestamp, 0x1234);
                let payload = vec![seq as u8; 160];
                let mut packet = RtpPacket::new(header, payload.clone());
                bridge.rewrite_packet(&mut packet);
                assert_eq!(packet.header.ssrc, 10000);
                assert_eq!(packet.header.payload_type, 0);
                assert_eq!(packet.payload.as_ref(), payload.as_slice());
                emitted.push((packet.header.sequence_number, packet.header.timestamp));
            }
            eprintln!("{name}: source={source_packets:?} output={emitted:?}");
            for (&(source_seq, _), &(output_seq, _)) in source_packets.iter().zip(&emitted) {
                assert_eq!(output_seq, 47295u16.wrapping_add(source_seq.wrapping_sub(source_packets[0].0)),
                    "loss and reordering must remain visible");
            }
            let expected_offset = output_seed.wrapping_sub(source_packets[0].1);
            for (&(_, source_ts), &(_, output_ts)) in source_packets.iter().zip(&emitted) {
                assert_eq!(
                    output_ts,
                    source_ts.wrapping_add(expected_offset),
                    "{name}: reordered packets must preserve the source clock mapping"
                );
            }
            if name == "backlog-current" {
                assert_eq!(emitted[3].1.wrapping_sub(emitted[1].1), 160);
                assert_eq!(emitted[5].1.wrapping_sub(emitted[3].1), 160);
                // The final input is late. A genuinely different source must
                // anchor after the current high-water timestamp, not its tail.
                let high_water = emitted[5].1;
                let mut packet = RtpPacket::new(
                    crate::rtp::RtpHeader::new(8, 800, 9000000, 0x5678),
                    vec![0x55; 160],
                );
                bridge.rewrite_packet(&mut packet);
                assert_eq!(packet.header.timestamp, high_water.wrapping_add(160));
                assert_eq!(
                    packet.header.sequence_number,
                    emitted[5].0.wrapping_add(1)
                );
                assert_eq!(packet.header.ssrc, 10000);
                assert_eq!(packet.header.payload_type, 0);
                assert_eq!(packet.payload.as_ref(), &[0x55; 160]);

                let mut resumed = RtpPacket::new(
                    crate::rtp::RtpHeader::new(8, 98, 15680, 0x1234),
                    vec![0x66; 160],
                );
                bridge.rewrite_packet(&mut resumed);
                assert_eq!(resumed.header.timestamp, high_water.wrapping_add(320));
                assert_eq!(
                    resumed.header.sequence_number,
                    packet.header.sequence_number.wrapping_add(1)
                );
                assert_eq!(resumed.payload.as_ref(), &[0x66; 160]);
            } else {
                assert!(
                    emitted
                        .windows(2)
                        .all(|pair| pair[1].1.wrapping_sub(pair[0].1) == 160)
                );
            }
        }
    }

    /// BUNDLE audio+video: the two sources are relayed to DIFFERENT outgoing
    /// SSRCs, so each keeps its own fully consecutive sequence numbers and its
    /// own timestamp domain — neither may be re-anchored onto the other's
    /// timeline (a +2 step on video would look like loss and trigger NACKs;
    /// an audio timeline re-anchored onto the video clock would corrupt
    /// pacing).
    #[tokio::test]
    async fn test_rewrite_bridge_bundle_av_streams_keep_independent_timelines() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tx, rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(socket))));
        let src_conn = IceConn::new(rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = Arc::new(RtpTransport::new(src_conn, false));

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        let audio_ssrc = 0x0A0A_0A0A;
        let video_ssrc = 0x0B0B_0B0B;
        src_transport.bridge_rewrite_rules_to(
            dst_transport.clone(),
            RtpRewriteBridgeOptions {
                strip_extensions: false,
            },
            vec![
                RtpRewriteRule {
                    match_payload_type: None,
                    out_ssrc: audio_ssrc,
                    out_payload_type: None,
                    sdes_mid_extension_id: None,
                    sdes_mid: None,
                    rtx: None,
                },
                RtpRewriteRule {
                    match_payload_type: Some(98),
                    out_ssrc: video_ssrc,
                    out_payload_type: None,
                    sdes_mid_extension_id: None,
                    sdes_mid: None,
                    rtx: None,
                },
            ],
        );

        let mut guard = src_transport.rewrite_bridges.lock();
        let bridge = &mut guard[0].1;

        let mut audio_out: Vec<(u16, u32)> = Vec::new();
        let mut video_out: Vec<(u16, u32)> = Vec::new();
        let mut audio_marker_seen_after_first = false;
        // 20 video frames, each interleaved with 2 audio packets
        // (audio 8 kHz: ts step 160; video 90 kHz: ts step 3000).
        for v in 0..20u32 {
            for a in 0..2u16 {
                let mut packet = RtpPacket::new(
                    crate::rtp::RtpHeader::new(
                        0,
                        4000 + (v * 2 + a as u32) as u16,
                        80_000 + 160 * (v * 2 + a as u32),
                        0x1111_1111,
                    ),
                    vec![1u8; 160],
                );
                bridge.rewrite_packet(&mut packet);
                audio_out.push((packet.header.sequence_number, packet.header.timestamp));
                if v > 0 || a > 0 {
                    audio_marker_seen_after_first |= packet.header.marker;
                }
            }
            let mut packet = RtpPacket::new(
                crate::rtp::RtpHeader::new(98, 9000 + v as u16, 90_000 + 3000 * v, 0x2222_2222),
                vec![2u8; 1200],
            );
            bridge.rewrite_packet(&mut packet);
            video_out.push((packet.header.sequence_number, packet.header.timestamp));
        }

        // Audio: consecutive sequence numbers, source-cadence timestamps
        // (consecutive audio packets are one 160-sample source frame apart).
        for w in audio_out.windows(2) {
            assert_eq!(w[1].0.wrapping_sub(w[0].0), 1, "audio seq must stay +1");
            assert_eq!(
                w[1].1.wrapping_sub(w[0].1),
                160,
                "audio ts must track src frames"
            );
        }
        // Video: consecutive sequence numbers, source-cadence timestamps.
        for w in video_out.windows(2) {
            assert_eq!(w[1].0.wrapping_sub(w[0].0), 1, "video seq must stay +1");
            assert_eq!(
                w[1].1.wrapping_sub(w[0].1),
                3000,
                "video ts must stay on the 90 kHz source cadence"
            );
        }
        assert!(
            !audio_marker_seen_after_first,
            "audio must not be re-anchored onto the video timeline"
        );
        drop(guard);
    }

    #[tokio::test]
    async fn test_rewrite_packet_remaps_dtmf_payload_type() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tx, rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(socket))));
        let src_conn = IceConn::new(rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = Arc::new(RtpTransport::new(src_conn, false));

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        src_transport.bridge_rewrite_to(
            dst_transport.clone(),
            RtpRewriteBridgeParams {
                out_ssrc: 2011,
                payload_type: Some(96),
                // DTMF src PT 101 → dst PT 110
                dtmf_payload_type: Some((101, 110)),
                strip_extensions: false,
            },
        );

        let mut guard = src_transport.rewrite_bridges.lock();
        let bridge = &mut guard[0].1;

        // Audio packet (PT 100) → rewritten to audio dst PT 96.
        let mut audio = RtpPacket::new(
            crate::rtp::RtpHeader::new(100, 7, 1111, 1111),
            vec![1u8; 32],
        );
        bridge.rewrite_packet(&mut audio);
        assert_eq!(audio.header.payload_type, 96);

        // DTMF packet (PT 101) → rewritten to DTMF dst PT 110.
        let mut dtmf = RtpPacket::new(
            crate::rtp::RtpHeader::new(101, 7, 1111, 1111),
            vec![1u8; 32],
        );
        bridge.rewrite_packet(&mut dtmf);
        assert_eq!(dtmf.header.payload_type, 110);
        drop(guard);
    }

    #[tokio::test]
    async fn test_rewrite_bridge_selects_optional_video_target_before_rewrite() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tx, rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(socket))));
        let src_conn = IceConn::new(rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = Arc::new(RtpTransport::new(src_conn, false));

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        let video_dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_video_dst_tx, video_dst_rx) =
            watch::channel(Some(IceSocketWrapper::Udp(Arc::new(video_dst_socket))));
        let video_dst_conn = IceConn::new(video_dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let video_dst_transport = Arc::new(RtpTransport::new(video_dst_conn, false));

        // Audio/DTMF share one target; H264/RTX use a different target.
        let audio_ssrc = 111u32;
        let video_ssrc = 222u32;
        let rules = vec![
            RtpRewriteRule {
                match_payload_type: None,
                out_ssrc: audio_ssrc,
                out_payload_type: Some(96),
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            },
            // DTMF PT 101 → 110, still on the audio SSRC.
            RtpRewriteRule {
                match_payload_type: Some(101),
                out_ssrc: audio_ssrc,
                out_payload_type: Some(110),
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            },
            // Video PT 98 → 102, video SSRC.
            RtpRewriteRule {
                match_payload_type: Some(98),
                out_ssrc: video_ssrc,
                out_payload_type: Some(102),
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            },
            // Video RTX PT 99 → 103, same video SSRC (distinct source stream).
            RtpRewriteRule {
                match_payload_type: Some(99),
                out_ssrc: video_ssrc,
                out_payload_type: Some(103),
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            },
        ];
        src_transport.bridge_media_rewrite_rules(
            MediaKind::Audio,
            dst_transport.clone(),
            Default::default(),
            rules[..2].to_vec(),
            Vec::new(),
        );
        src_transport.bridge_media_rewrite_rules(
            MediaKind::Video,
            video_dst_transport.clone(),
            Default::default(),
            rules[2..].to_vec(),
            Vec::new(),
        );

        let mut guard = src_transport.rewrite_bridges.lock();
        let audio_idx = guard.iter().position(|(k, _)| *k == Some(MediaKind::Audio)).unwrap();
        let video_idx = guard.iter().position(|(k, _)| *k == Some(MediaKind::Video)).unwrap();

        // Audio packet (PT 97) → audio SSRC + PT 96.
        let mut audio =
            RtpPacket::new(crate::rtp::RtpHeader::new(97, 7, 1111, 1111), vec![1u8; 32]);
        let audio_target = guard[audio_idx].1.target.upgrade().unwrap();
        assert!(guard[audio_idx].1.rewrite_packet(&mut audio));
        assert!(Arc::ptr_eq(&audio_target, &dst_transport));
        assert_eq!(audio.header.ssrc, audio_ssrc);
        assert_eq!(audio.header.payload_type, 96);

        // DTMF packet (PT 101) → audio SSRC + PT 110.
        let mut dtmf = RtpPacket::new(
            crate::rtp::RtpHeader::new(101, 7, 1111, 1111),
            vec![1u8; 32],
        );
        let dtmf_target = guard[audio_idx].1.target.upgrade().unwrap();
        assert!(guard[audio_idx].1.rewrite_packet(&mut dtmf));
        assert!(Arc::ptr_eq(&dtmf_target, &dst_transport));
        assert_eq!(dtmf.header.ssrc, audio_ssrc);
        assert_eq!(dtmf.header.payload_type, 110);

        // Video packet (PT 98) → video SSRC + PT 102.
        let mut video =
            RtpPacket::new(crate::rtp::RtpHeader::new(98, 7, 2222, 2222), vec![1u8; 32]);
        let video_target = guard[video_idx].1.target.upgrade().unwrap();
        assert!(guard[video_idx].1.rewrite_packet(&mut video));
        assert!(Arc::ptr_eq(&video_target, &video_dst_transport));
        assert_eq!(video.header.ssrc, video_ssrc);
        assert_eq!(video.header.payload_type, 102);

        // RTX packet (PT 99, distinct source SSRC) → video SSRC + PT 103.
        let mut rtx = RtpPacket::new(crate::rtp::RtpHeader::new(99, 7, 3333, 3333), vec![1u8; 32]);
        let rtx_target = guard[video_idx].1.target.upgrade().unwrap();
        assert!(guard[video_idx].1.rewrite_packet(&mut rtx));
        assert!(Arc::ptr_eq(&rtx_target, &video_dst_transport));
        assert_eq!(rtx.header.ssrc, video_ssrc);
        assert_eq!(rtx.header.payload_type, 103);

        // The resumed video stream re-anchors after the interim RTX packet on
        // the shared outgoing SSRC: next sequence number. Video keeps its own
        // marker (end of frame).
        let mut video2 =
            RtpPacket::new(crate::rtp::RtpHeader::new(98, 8, 2382, 2222), vec![1u8; 32]);
        let video2_target = guard[video_idx].1.target.upgrade().unwrap();
        assert!(guard[video_idx].1.rewrite_packet(&mut video2));
        assert!(Arc::ptr_eq(&video2_target, &video_dst_transport));
        assert_eq!(
            video2.header.sequence_number,
            rtx.header.sequence_number.wrapping_add(1)
        );
        assert!(!video2.header.marker);
        drop(guard);
    }

    #[tokio::test]
    async fn test_rewrite_rules_unmatched_packet_is_dropped() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tx, rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(socket))));
        let src_conn = IceConn::new(rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = Arc::new(RtpTransport::new(src_conn, false));

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        // Only a video rule: no catch-all. Unmatched PT 97 must be dropped.
        let rules = vec![RtpRewriteRule {
            match_payload_type: Some(98),
            out_ssrc: 222,
            out_payload_type: Some(102),
            sdes_mid_extension_id: None,
            sdes_mid: None,
            rtx: None,
        }];
        src_transport.bridge_rewrite_rules_to(dst_transport.clone(), Default::default(), rules);

        let mut guard = src_transport.rewrite_bridges.lock();
        let bridge = &mut guard[0].1;

        let mut video =
            RtpPacket::new(crate::rtp::RtpHeader::new(98, 7, 2222, 2222), vec![1u8; 32]);
        assert!(bridge.rewrite_packet(&mut video));
        assert_eq!(video.header.ssrc, 222);
        assert_eq!(video.header.payload_type, 102);

        let mut unmatched =
            RtpPacket::new(crate::rtp::RtpHeader::new(97, 7, 1111, 1111), vec![1u8; 32]);
        assert!(!bridge.rewrite_packet(&mut unmatched));
        drop(guard);
    }

    #[tokio::test]
    async fn test_rewrite_rules_legacy_params_equivalent_to_single_rule() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tx, rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(socket))));
        let src_conn = IceConn::new(rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = Arc::new(RtpTransport::new(src_conn, false));

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        // Legacy path: bridge_rewrite_to(dst, params) builds catch-all + dtmf
        // rules internally and must behave exactly as before.
        src_transport.bridge_rewrite_to(
            dst_transport.clone(),
            RtpRewriteBridgeParams {
                out_ssrc: 2011,
                payload_type: Some(96),
                dtmf_payload_type: Some((101, 110)),
                strip_extensions: false,
            },
        );

        let mut guard = src_transport.rewrite_bridges.lock();
        let bridge = &mut guard[0].1;

        let mut audio = RtpPacket::new(
            crate::rtp::RtpHeader::new(100, 7, 1111, 1111),
            vec![1u8; 32],
        );
        bridge.rewrite_packet(&mut audio);
        assert_eq!(audio.header.ssrc, 2011);
        assert_eq!(audio.header.payload_type, 96);
        assert_eq!(audio.header.sequence_number, 7);
        assert_eq!(audio.header.timestamp, 1111);

        let mut dtmf = RtpPacket::new(
            crate::rtp::RtpHeader::new(101, 7, 1111, 1111),
            vec![1u8; 32],
        );
        bridge.rewrite_packet(&mut dtmf);
        assert_eq!(dtmf.header.ssrc, 2011);
        assert_eq!(dtmf.header.payload_type, 110);
        drop(guard);
    }

    #[tokio::test]
    async fn test_received_rtp_packets_counter_advances_on_slow_path() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tx, rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(socket))));
        let conn = IceConn::new(rx, "127.0.0.1:9".parse().unwrap(), None);
        let transport = RtpTransport::new(conn, false);

        let mut marshal_buf = Vec::with_capacity(1500);
        let addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();

        assert_eq!(
            transport.received_rtp_packets(),
            0,
            "counter starts at zero"
        );

        for seq in 1..=3u16 {
            let header = crate::rtp::RtpHeader::new(0, seq, 160, 1234);
            let packet = crate::rtp::RtpPacket::new(header, vec![1u8; 160]);
            transport
                .receive(
                    Bytes::from(packet.marshal().unwrap()),
                    addr,
                    &mut marshal_buf,
                )
                .await;
        }

        assert_eq!(
            transport.received_rtp_packets(),
            3,
            "counter must advance by one per accepted inbound RTP packet"
        );
    }

    /// Critical regression: when the rewrite-bridge fast-path relay is active,
    /// inbound packets are forwarded directly and the receive() path
    /// early-returns BEFORE dispatching to listeners (and therefore before the
    /// PeerConnection track/depacketizer interceptor chain). The transport
    /// counter must still advance so the host can detect RTP inactivity.
    #[tokio::test]
    async fn test_received_rtp_packets_counter_advances_on_fast_path_relay() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        // Source transport (where packets arrive) with a registered listener.
        let src_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_src_tx, src_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(src_socket))));
        let src_conn = IceConn::new(src_rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = Arc::new(RtpTransport::new(src_conn, false));

        let ssrc = 4242u32;
        let (listener_tx, mut listener_rx) = mpsc::channel::<(RtpPacket, SocketAddr)>(8);
        src_transport.register_listener_sync(ssrc, listener_tx);

        // Destination transport (rewrite-bridge target).
        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        // Activate the fast-path rewrite bridge (this is the wholesale
        // zero-CPU relay path).
        src_transport.bridge_rewrite_to(
            dst_transport.clone(),
            RtpRewriteBridgeParams {
                out_ssrc: ssrc,
                payload_type: None,
                dtmf_payload_type: None,
                strip_extensions: false,
            },
        );
        assert!(src_transport.has_bridge.load(Ordering::SeqCst));

        assert_eq!(src_transport.received_rtp_packets(), 0);
        assert_eq!(dst_transport.received_rtp_packets(), 0);

        let mut marshal_buf = Vec::with_capacity(1500);
        let addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();

        // Feed two RTP packets into the source transport.
        for seq in 1..=2u16 {
            let header = crate::rtp::RtpHeader::new(0, seq, 160, ssrc);
            let packet = crate::rtp::RtpPacket::new(header, vec![1u8; 160]);
            src_transport
                .receive(
                    Bytes::from(packet.marshal().unwrap()),
                    addr,
                    &mut marshal_buf,
                )
                .await;
        }

        // (1) The counter on the source transport advanced even though the
        //     fast-path relay consumed the packet. This is the guarantee the
        //     host relies on for rtp-timeout detection.
        assert_eq!(
            src_transport.received_rtp_packets(),
            2,
            "source counter must advance on the fast-path relay"
        );

        // (2) The destination transport did NOT count the relayed packet,
        //     because it arrived via its own ICE socket (outbound), not via
        //     receive(). This confirms the counter only measures *inbound*
        //     packets accepted at the transport layer.
        assert_eq!(
            dst_transport.received_rtp_packets(),
            0,
            "relayed packet must not be counted as inbound on the destination"
        );

        // (3) The registered listener must NOT have received anything: the
        //     fast-path relay early-returns before listener dispatch. This is
        //     exactly why the PeerConnection interceptor chain (which lives on
        //     the listener/track path) cannot observe fast-path packets, and
        //     why the transport counter is required.
        let attempt =
            tokio::time::timeout(std::time::Duration::from_millis(150), listener_rx.recv()).await;
        assert!(
            attempt.is_err(),
            "listener must NOT receive on the fast-path relay (interceptor path is bypassed)"
        );
    }

    /// Fix3 verification: repeated register_mid / register_provisional with new
    /// mpsc channels must not grow `routes` unboundedly. Before the fix,
    /// route_for_sender_mut pushed a new route for every unique tx, but old
    /// closed-tx routes were never pruned except on the (rare) Closed send-error
    /// path. After the fix, closed txs are removed before inserting new ones.
    #[tokio::test]
    async fn test_routes_pruned_on_closed_tx() {
        let (tx1, rx1) = mpsc::channel::<(RtpPacket, SocketAddr)>(8);
        let (tx2, rx2) = mpsc::channel::<(RtpPacket, SocketAddr)>(8);
        let mut reg = super::ListenerRegistry::default();

        // Register two routes.
        reg.register_mid("stream1".into(), tx1.clone());
        reg.register_provisional(tx2.clone());
        assert_eq!(reg.routes.len(), 2, "two live routes");

        // Drop the receivers → sender channels become closed.
        drop(rx1);
        drop(rx2);
        // Pruning happens lazily on the next route_for_sender_mut call.
        let (tx3, _rx3) = mpsc::channel::<(RtpPacket, SocketAddr)>(8);
        reg.register_provisional(tx3);

        // After the fix, the two closed-tx routes were removed.
        assert!(
            reg.routes.len() <= 1,
            "Fix3: routes must be pruned when their tx is closed (len={})",
            reg.routes.len()
        );

        let (tx4, _rx4) = mpsc::channel::<(RtpPacket, SocketAddr)>(8);
        let (tx5, _rx5) = mpsc::channel::<(RtpPacket, SocketAddr)>(8);
        reg.bind_ssrc_route(111, tx4);
        reg.bind_ssrc_route(222, tx5);
        assert!(
            reg.by_ssrc.len() <= 2,
            "Fix3: by_ssrc must not hold stale entries"
        );
    }

    /// Fix3 integration-style: after transport replacement the new tx channel
    /// replaces the old one, and the old route is cleaned.
    #[tokio::test]
    async fn test_routes_do_not_grow_across_transport_replacement() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::sync::watch;

        let (_tx, rx) = watch::channel::<Option<IceSocketWrapper>>(None);
        let conn =
            crate::transports::ice::conn::IceConn::new(rx, "127.0.0.1:0".parse().unwrap(), None);
        let transport = Arc::new(super::RtpTransport::new(conn, false));

        let ssrc = 1001u32;
        for i in 0..5 {
            // Each time RegisterListenerSync is called it opens a new tx
            // channel. After the first call, earlier channels are closed
            // (only the latest one is actually connected to a receiver).
            transport
                .register_listener_sync(ssrc + i, mpsc::channel::<(RtpPacket, SocketAddr)>(8).0);
        }

        let listeners = transport.listeners.lock();
        assert!(
            listeners.routes.len() <= 2,
            "Fix3: routes must not grow across transport-replacement-like \
             register_listener_sync calls (len={})",
            listeners.routes.len()
        );
        // by_ssrc should also be pruned: only the last few live txs remain.
        assert!(
            listeners.by_ssrc.len() <= 3,
            "Fix3: by_ssrc must not accumulate stale entries (len={})",
            listeners.by_ssrc.len()
        );
    }

    /// A counting observer that records ingress and egress separately.
    struct CountingObserver {
        ingress: core::sync::atomic::AtomicU32,
        egress: core::sync::atomic::AtomicU32,
        last_pt: core::sync::atomic::AtomicU8,
    }

    impl crate::peer_connection::RtpObserver for CountingObserver {
        fn on_ingress(&self, packet: &RtpPacket, _src_addr: SocketAddr) {
            self.ingress
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            self.last_pt.store(
                packet.header.payload_type,
                core::sync::atomic::Ordering::Relaxed,
            );
        }

        fn on_egress(&self, packet: &RtpPacket, _dst_addr: SocketAddr) {
            self.egress
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            self.last_pt.store(
                packet.header.payload_type,
                core::sync::atomic::Ordering::Relaxed,
            );
        }
    }

    #[tokio::test]
    async fn adding_same_observer_twice_is_idempotent() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(socket))));
        let connection = IceConn::new(socket_rx, "127.0.0.1:9".parse().unwrap(), None);
        let transport = RtpTransport::new(connection, false);
        let observer: Arc<dyn crate::peer_connection::RtpObserver> = Arc::new(CountingObserver {
            ingress: core::sync::atomic::AtomicU32::new(0),
            egress: core::sync::atomic::AtomicU32::new(0),
            last_pt: core::sync::atomic::AtomicU8::new(0),
        });

        transport.add_observer(observer.clone());
        transport.add_observer(observer);

        assert_eq!(transport.observers.read().len(), 1);
    }

    /// The ingress observer must fire on EVERY inbound packet even when the
    /// relay fast-path is active — stats/DTMF/recording work without
    /// downgrading relay to the depacketize path.
    #[tokio::test]
    async fn test_observer_ingress_fires_on_relay_fast_path() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let src_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_src_tx, src_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(src_socket))));
        let src_conn = IceConn::new(src_rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = Arc::new(RtpTransport::new(src_conn, false));

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        // Activate the relay fast-path.
        src_transport.bridge_rewrite_to(
            dst_transport.clone(),
            RtpRewriteBridgeParams {
                out_ssrc: 4242,
                payload_type: None,
                dtmf_payload_type: None,
                strip_extensions: false,
            },
        );
        assert!(src_transport.has_bridge.load(Ordering::SeqCst));

        // Observe INGRESS on the source transport.
        let tap = Arc::new(CountingObserver {
            ingress: core::sync::atomic::AtomicU32::new(0),
            egress: core::sync::atomic::AtomicU32::new(0),
            last_pt: core::sync::atomic::AtomicU8::new(0),
        });
        src_transport.add_observer(tap.clone());

        let mut marshal_buf = Vec::with_capacity(1500);
        let addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();

        for seq in 1..=3u16 {
            let header = crate::rtp::RtpHeader::new(8, seq, 160, 4242);
            let packet = crate::rtp::RtpPacket::new(header, vec![1u8; 160]);
            src_transport
                .receive(
                    Bytes::from(packet.marshal().unwrap()),
                    addr,
                    &mut marshal_buf,
                )
                .await;
        }

        assert_eq!(
            tap.ingress.load(core::sync::atomic::Ordering::Relaxed),
            3,
            "ingress observer must fire on the relay fast-path"
        );
        assert_eq!(
            tap.last_pt.load(core::sync::atomic::Ordering::Relaxed),
            8,
            "ingress observer observed the packet's payload type"
        );
    }

    /// The egress observer must fire on the DESTINATION transport for packets
    /// pushed by the relay — symmetric plaintext observation of the outbound
    /// direction even in relay mode (record a single leg's bidirectional
    /// traffic in plaintext, including when the egress is relay-generated).
    #[tokio::test]
    async fn test_observer_egress_fires_on_relay() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let src_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_src_tx, src_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(src_socket))));
        let src_conn = IceConn::new(src_rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = Arc::new(RtpTransport::new(src_conn, false));

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        src_transport.bridge_rewrite_to(
            dst_transport.clone(),
            RtpRewriteBridgeParams {
                out_ssrc: 4242,
                payload_type: Some(96),
                dtmf_payload_type: None,
                strip_extensions: false,
            },
        );

        // Observe EGRESS on the DESTINATION (relay pushes to dst's IceConn,
        // firing dst's egress observer on the plaintext rewritten packet).
        let tap = Arc::new(CountingObserver {
            ingress: core::sync::atomic::AtomicU32::new(0),
            egress: core::sync::atomic::AtomicU32::new(0),
            last_pt: core::sync::atomic::AtomicU8::new(0),
        });
        dst_transport.add_observer(tap.clone());

        let mut marshal_buf = Vec::with_capacity(1500);
        let addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();

        for seq in 1..=3u16 {
            let header = crate::rtp::RtpHeader::new(0, seq, 160, 4242);
            let packet = crate::rtp::RtpPacket::new(header, vec![1u8; 160]);
            src_transport
                .receive(
                    Bytes::from(packet.marshal().unwrap()),
                    addr,
                    &mut marshal_buf,
                )
                .await;
        }

        assert_eq!(
            tap.egress.load(core::sync::atomic::Ordering::Relaxed),
            3,
            "egress observer on destination must fire for relayed packets"
        );
        assert_eq!(
            tap.last_pt.load(core::sync::atomic::Ordering::Relaxed),
            96,
            "egress observer saw the rewritten payload type"
        );
        assert_eq!(
            tap.ingress.load(core::sync::atomic::Ordering::Relaxed),
            0,
            "ingress on destination must NOT fire (relay bypasses dst receive)"
        );
    }

    /// The egress observer fires in the normal send path (send_rtp), pre
    /// SRTP-protect — covers non-relay egress (IVR / file playback / slow-path).
    #[tokio::test]
    async fn test_observer_egress_fires_on_normal_send() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tx, rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(socket))));
        let conn = IceConn::new(rx, "127.0.0.1:9".parse().unwrap(), None);
        let transport = Arc::new(RtpTransport::new(conn, false));

        let tap = Arc::new(CountingObserver {
            ingress: core::sync::atomic::AtomicU32::new(0),
            egress: core::sync::atomic::AtomicU32::new(0),
            last_pt: core::sync::atomic::AtomicU8::new(0),
        });
        transport.add_observer(tap.clone());

        for seq in 1..=2u16 {
            let header = crate::rtp::RtpHeader::new(0, seq, 160, 7777);
            let packet = crate::rtp::RtpPacket::new(header, vec![1u8; 160]);
            transport.send_rtp(packet).await.unwrap();
        }

        assert_eq!(
            tap.egress.load(core::sync::atomic::Ordering::Relaxed),
            2,
            "egress observer must fire on normal send_rtp"
        );
        assert_eq!(
            tap.last_pt.load(core::sync::atomic::Ordering::Relaxed),
            0,
            "egress observer saw the sent payload type"
        );
    }

    /// When no observer is registered, the hot path is a single atomic load —
    /// verified here by confirming the flag stays false and the relay fast-path
    /// still works untouched.
    #[tokio::test]
    async fn test_no_observer_zero_cost_on_relay() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::net::UdpSocket;
        use tokio::sync::watch;

        let src_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_src_tx, src_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(src_socket))));
        let src_conn = IceConn::new(src_rx, "127.0.0.1:9".parse().unwrap(), None);
        let src_transport = Arc::new(RtpTransport::new(src_conn, false));

        let dst_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_dst_tx, dst_rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(dst_socket))));
        let dst_conn = IceConn::new(dst_rx, "127.0.0.1:9".parse().unwrap(), None);
        let dst_transport = Arc::new(RtpTransport::new(dst_conn, false));

        src_transport.bridge_rewrite_to(
            dst_transport,
            RtpRewriteBridgeParams {
                out_ssrc: 99,
                payload_type: None,
                dtmf_payload_type: None,
                strip_extensions: false,
            },
        );

        assert!(
            !src_transport
                .has_observers
                .load(core::sync::atomic::Ordering::SeqCst),
            "flag must be false when no observer registered"
        );

        let mut marshal_buf = Vec::with_capacity(1500);
        let addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let header = crate::rtp::RtpHeader::new(0, 1, 160, 99);
        let packet = crate::rtp::RtpPacket::new(header, vec![1u8; 160]);
        // Must not panic / must complete (relay fast-path untouched).
        src_transport
            .receive(
                Bytes::from(packet.marshal().unwrap()),
                addr,
                &mut marshal_buf,
            )
            .await;
        assert_eq!(src_transport.received_rtp_packets(), 1);
    }

    fn loopback_transport() -> RtpTransport {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::sync::watch;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let socket = tokio::net::UdpSocket::from_std(socket).unwrap();
        let (tx, rx) = watch::channel(Some(IceSocketWrapper::Udp(Arc::new(socket))));
        core::mem::forget(tx);
        RtpTransport::new(
            IceConn::new(rx, "127.0.0.1:9".parse().unwrap(), None),
            false,
        )
    }

    #[tokio::test]
    async fn bundled_fast_relay_reports_twcc_across_audio_video_and_rtx() {
        use crate::rtp::decode_twcc_feedback;
        use crate::transports::ice::IceSocketWrapper;
        use tokio::{net::UdpSocket, sync::watch, time::timeout};

        let browser = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let browser_addr = browser.local_addr().unwrap();
        let local = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(local)));
        let source = Arc::new(RtpTransport::new(IceConn::new(socket_rx, browser_addr, None), false));
        source.configure_twcc_feedback(Some(5), 1234, None, tracing::Span::none());

        let destination = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_destination_tx, destination_rx) = watch::channel(Some(IceSocketWrapper::Udp(local)));
        let target = Arc::new(RtpTransport::new(
            IceConn::new(destination_rx, destination.local_addr().unwrap(), None),
            false,
        ));
        target.configure_twcc_send(BTreeMap::from([((1234, 0), 17), ((5678, 111), 17)]));
        source.bridge_rewrite_rules_with_timelines(
            target.clone(),
            RtpRewriteBridgeOptions { strip_extensions: false },
            audio_rules(1234),
            Vec::new(),
        );
        let local_packet = RtpPacket::new(crate::rtp::RtpHeader::new(111, 77, 0, 5678), vec![1]);
        target.send_rtp(local_packet).await.unwrap();

        for (transport_seq, pt, ssrc) in [
            (u16::MAX, 96, 10),
            (1, 111, 20),
            (0, 97, 30),
            (2, 96, 10),
        ] {
            let mut packet = RtpPacket::new(
                crate::rtp::RtpHeader::new(pt, 42, 10_000, ssrc),
                vec![0xaa],
            );
            packet.header.set_extension(5, &transport_seq.to_be_bytes()).unwrap();
            packet.header.set_extension(3, b"other").unwrap();
            source.feed_packet(Bytes::from(packet.marshal().unwrap()), browser_addr).await;
        }

        let mut previous: Option<u16> = None;
        for index in 0..5 {
            let mut buf = [0; 1500];
            let n = timeout(core::time::Duration::from_secs(1), destination.recv(&mut buf))
                .await.unwrap().unwrap();
            let packet = RtpPacket::parse(&buf[..n]).unwrap();
            assert_eq!(packet.header.ssrc, if index == 0 { 5678 } else { 1234 });
            assert!(packet.header.get_extension(5).is_none());
            if index != 0 {
                assert_eq!(packet.header.get_extension(3).unwrap().as_ref(), b"other");
            }
            let extension = packet.header.get_extension(17).unwrap();
            let sequence = u16::from_be_bytes(extension.as_ref().try_into().unwrap());
            if let Some(previous) = previous {
                assert_eq!(sequence, previous.wrapping_add(1));
            }
            previous = Some(sequence);
        }

        let mut report = [0; 1500];
        let n = timeout(core::time::Duration::from_secs(1), browser.recv(&mut report))
            .await
            .expect("the relay sends periodic TWCC feedback")
            .unwrap();
        let packets = parse_rtcp_packets(&report[..n], None).unwrap();
        let [RtcpPacket::TransportWideCc(feedback)] = &packets[..] else {
            panic!("expected one transport-wide report, got {packets:?}");
        };
        assert_eq!(feedback.sender_ssrc, 1234);
        let entries = decode_twcc_feedback(feedback);
        assert_eq!(
            entries.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
            [u16::MAX, 0, 1, 2]
        );
        assert!(entries.iter().all(|(_, delta)| delta.is_some()));
    }

    #[tokio::test]
    async fn bundled_reinvite_drops_unaccepted_payload_type_from_audio_route() {
        use crate::config::{AudioCapability, MediaCapabilities, VideoCapability};
        use crate::sdp::MediaKind;
        use crate::transports::ice::IceSocketWrapper;
        use crate::{PeerConnection, RtcConfiguration, SdpType, SessionDescription, TransceiverDirection};
        use tokio::{net::UdpSocket, sync::watch, time::timeout};

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_port = peer.local_addr().unwrap().port();
        let mut config = RtcConfiguration::sip();
        config.bind_ips = vec!["127.0.0.1".parse().unwrap()];
        config.media_capabilities = Some(MediaCapabilities {
            audio: vec![AudioCapability::opus()],
            video: vec![VideoCapability::h264()],
            application: None,
            image: vec![],
        });
        let pc = PeerConnection::new(config);
        pc.add_transceiver(MediaKind::Audio, TransceiverDirection::SendRecv);
        pc.add_transceiver(MediaKind::Video, TransceiverDirection::SendRecv);

        let initial_offer = format!("v=0\r\n\
            o=- 1 1 IN IP4 127.0.0.1\r\n\
            s=-\r\n\
            t=0 0\r\n\
            c=IN IP4 127.0.0.1\r\n\
            a=group:BUNDLE as\r\n\
            m=audio {peer_port} RTP/AVP 111\r\n\
            a=mid:as\r\n\
            a=rtcp-mux\r\n\
            a=rtpmap:111 opus/48000/2\r\n\
            m=video 0 RTP/AVP 0\r\n\
            a=mid:vs\r\n\
            a=inactive\r\n");
        pc.set_remote_description(SessionDescription::parse(SdpType::Offer, &initial_offer).unwrap())
            .await
            .unwrap();
        pc.set_local_description(pc.create_answer().await.unwrap()).unwrap();
        pc.wait_for_rtp_transport_ready(core::time::Duration::from_secs(2))
            .await
            .unwrap();

        let reinvite = initial_offer
            .replace("o=- 1 1", "o=- 1 2")
            .replace("a=group:BUNDLE as\r\n", "a=group:BUNDLE as vs\r\n")
            .replace("RTP/AVP 111\r\n", "RTP/AVP 111 96\r\na=rtpmap:96 iLBC/8000\r\n")
            .replace("m=video 0 RTP/AVP 0\r\n", "m=video 0 RTP/AVP 96\r\n")
            .replace("a=inactive\r\n", "a=rtcp-mux\r\na=bundle-only\r\n\
                a=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1;profile-level-id=42e01f\r\n");
        pc.set_remote_description(SessionDescription::parse(SdpType::Offer, &reinvite).unwrap())
            .await
            .unwrap();
        let answer = pc.create_answer().await.unwrap();
        assert_eq!(answer.media_sections[0].formats, ["111"]);
        assert_eq!(answer.media_sections[1].formats, ["96"]);
        let source_port = answer.media_sections[0].port;
        pc.set_local_description(answer).unwrap();

        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (_socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(relay_socket)));
        let target = Arc::new(RtpTransport::new(
            IceConn::new(socket_rx, sink.local_addr().unwrap(), None),
            false,
        ));
        let source = pc.rtp_transport_for_test().unwrap();
        assert_eq!(source.local_addr().port(), source_port);
        source.bridge_media_rewrite_rules(
            MediaKind::Audio,
            target.clone(),
            RtpRewriteBridgeOptions { strip_extensions: true },
            vec![RtpRewriteRule {
                match_payload_type: None,
                out_ssrc: 1111,
                out_payload_type: Some(111),
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            }],
            Vec::new(),
        );
        source.bridge_media_rewrite_rules(
            MediaKind::Video,
            target.clone(),
            RtpRewriteBridgeOptions { strip_extensions: true },
            vec![RtpRewriteRule {
                match_payload_type: Some(96),
                out_ssrc: 2222,
                out_payload_type: Some(97),
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            }],
            Vec::new(),
        );

        let nal = [0x65, 0x01, 0x02];
        let packet = RtpPacket::new(crate::rtp::RtpHeader::new(96, 1, 9000, 6789), nal.to_vec());
        peer.send_to(&packet.marshal().unwrap(), ("127.0.0.1", source_port))
            .await
            .unwrap();
        let mut forwarded = [0; 1500];
        let n = timeout(core::time::Duration::from_secs(1), sink.recv(&mut forwarded))
            .await
            .expect("the first video packet must be relayed without MID or learned SSRC")
            .unwrap();
        let packet = RtpPacket::parse(&forwarded[..n]).unwrap();
        assert_eq!(packet.header.payload_type, 97);
        assert_eq!(packet.header.ssrc, 2222);
        assert_eq!(packet.payload.as_ref(), &nal);
        pc.close();
    }

    #[tokio::test]
    async fn bundled_relay_distinguishes_reused_pt_by_mid_and_learned_ssrc() {
        #[derive(Default)]
        struct CapturedRtp(Mutex<Vec<RtpPacket>>);

        impl RtpObserver for CapturedRtp {
            fn on_ingress(&self, _: &RtpPacket, _: SocketAddr) {}

            fn on_egress(&self, packet: &RtpPacket, _: SocketAddr) {
                self.0.lock().push(packet.clone());
            }
        }

        let source = Arc::new(loopback_transport());
        let audio_target = Arc::new(loopback_transport());
        let video_target = Arc::new(loopback_transport());
        let audio_packets = Arc::new(CapturedRtp::default());
        let video_packets = Arc::new(CapturedRtp::default());
        audio_target.add_observer(audio_packets.clone());
        video_target.add_observer(video_packets.clone());

        let audio = Arc::new(RtpReceiver::new(crate::sdp::MediaKind::Audio, 0, Vec::new()));
        let video = Arc::new(RtpReceiver::new(crate::sdp::MediaKind::Video, 0, Vec::new()));
        source.set_sdes_mid_extension_id(Some(1));
        let (audio_tx, mut audio_rx) = mpsc::channel(8);
        let (video_tx, _video_rx) = mpsc::channel(8);
        for (mid, receiver, tx, pts) in [
            ("as", &audio, audio_tx, vec![96, 101]),
            ("vs", &video, video_tx, vec![96, 98]),
        ] {
            source.register_mid_listener(mid.into(), tx.clone());
            source.register_payload_list_listener(pts, tx.clone());
            source.register_reception_stats(tx, Arc::downgrade(receiver));
        }

        let audio_enabled = Arc::new(AtomicBool::new(true));
        let audio_timeline = OutboundTimeline::new(1111, 48_000, 0, 0);
        source.bridge_media_rewrite_rules_with_gate(
            MediaKind::Audio,
            audio_target.clone(),
            RtpRewriteBridgeOptions { strip_extensions: true },
            vec![RtpRewriteRule {
                match_payload_type: None,
                out_ssrc: 1111,
                out_payload_type: Some(111),
                sdes_mid_extension_id: Some(4),
                sdes_mid: Some("0".into()),
                rtx: None,
            }],
            vec![audio_timeline.clone()],
            audio_enabled.clone(),
        );
        source.bridge_media_rewrite_rules(
            MediaKind::Video,
            video_target.clone(),
            RtpRewriteBridgeOptions { strip_extensions: true },
            vec![RtpRewriteRule {
                match_payload_type: Some(96),
                out_ssrc: 2222,
                out_payload_type: Some(97),
                sdes_mid_extension_id: Some(4),
                sdes_mid: Some("1".into()),
                rtx: None,
            }],
            vec![OutboundTimeline::new(2222, 90_000, 0, 0)],
        );

        let addr = "127.0.0.1:5000".parse().unwrap();
        // The unlabeled first packet is ambiguous. MID then binds independent
        // audio and video SSRCs, and subsequent packets can omit the extension.
        // Video PT 98 has no compatible target rule and must not be relayed.
        for (pt, ssrc, seq, ts, mid, data) in [
            (96, 99, 1, 0, None, vec![0xff]),
            (96, 10, 1, 48_000, Some("as"), vec![1]),
            (96, 20, 1, 90_000, Some("vs"), vec![2]),
            (98, 20, 50, 91_000, None, vec![0xff]),
            (96, 10, 2, 48_960, None, vec![3]),
            (96, 20, 2, 93_000, None, vec![4]),
        ] {
            let mut packet = RtpPacket::new(crate::rtp::RtpHeader::new(pt, seq, ts, ssrc), data);
            if let Some(mid) = mid {
                packet.header.set_extension(1, mid.as_bytes()).unwrap();
            }
            source.feed_packet(Bytes::from(packet.marshal().unwrap()), addr).await;
        }

        for (captured, ssrc, payload_type, mid, values, timestamp_step) in [
            (&audio_packets, 1111, 111, b"0", [1, 3], 960),
            (&video_packets, 2222, 97, b"1", [2, 4], 3000),
        ] {
            let packets = captured.0.lock();
            assert_eq!(packets.len(), 2);
            for (packet, value) in packets.iter().zip(values) {
                assert_eq!(packet.header.ssrc, ssrc);
                assert_eq!(packet.header.payload_type, payload_type);
                assert_eq!(packet.header.get_extension(4).unwrap().as_ref(), mid);
                assert!(packet.header.get_extension(1).is_none());
                assert_eq!(packet.payload.as_ref(), &[value]);
            }
            assert_eq!(packets[1].header.sequence_number.wrapping_sub(packets[0].header.sequence_number), 1);
            assert_eq!(packets[1].header.timestamp.wrapping_sub(packets[0].header.timestamp), timestamp_step);
        }

        audio_enabled.store(false, Ordering::Release);
        for (pt, ssrc, seq, ts, mid, data) in [
            (96, 10, 3, 49_920, "as", vec![5]),
            (101, 10, 4, 49_920, "as", vec![3, 128, 0, 160]),
            (96, 20, 3, 96_000, "vs", vec![6]),
        ] {
            let mut packet = RtpPacket::new(crate::rtp::RtpHeader::new(pt, seq, ts, ssrc), data);
            packet.header.set_extension(1, mid.as_bytes()).unwrap();
            source.feed_packet(Bytes::from(packet.marshal().unwrap()), addr).await;
        }

        for (pt, seq, payload) in [(96, 3, vec![5]), (101, 4, vec![3, 128, 0, 160])] {
            let (packet, from) = audio_rx.try_recv().expect("closed audio route delivers locally");
            assert_eq!(from, addr);
            assert_eq!(packet.header.ssrc, 10);
            assert_eq!(packet.header.sequence_number, seq);
            assert_eq!(packet.header.timestamp, 49_920);
            assert_eq!(packet.header.payload_type, pt);
            assert_eq!(packet.header.get_extension(1).unwrap().as_ref(), b"as");
            assert_eq!(packet.payload.as_ref(), &payload);
        }
        assert!(audio_rx.try_recv().is_err());
        assert_eq!(audio_packets.0.lock().len(), 2);
        assert_eq!(audio_timeline.next_sequence_number(), 3);
        {
            let packets = video_packets.0.lock();
            assert_eq!(packets.len(), 3);
            assert_eq!(packets[2].header.sequence_number, 3);
            assert_eq!(packets[2].payload.as_ref(), &[6]);
        }

        let mut local = RtpPacket::new(crate::rtp::RtpHeader::new(111, 0, 0, 0), vec![7]);
        audio_timeline.write_frame(&mut local);
        assert_eq!(local.header.sequence_number, 3);
        audio_enabled.store(true, Ordering::Release);
        let packet = RtpPacket::new(crate::rtp::RtpHeader::new(96, 5, 50_880, 10), vec![8]);
        source.feed_packet(Bytes::from(packet.marshal().unwrap()), addr).await;
        let packets = audio_packets.0.lock();
        assert_eq!(packets.len(), 3);
        assert_eq!(packets[2].header.sequence_number, 4);
        assert_eq!(packets[2].payload.as_ref(), &[8]);
        assert!(audio_rx.try_recv().is_err());
    }

    fn relay(transport: &RtpTransport, pt: u8, seq: u16, ts: u32, ssrc: u32) -> RtpPacket {
        let mut guard = transport.rewrite_bridges.lock();
        let bridge = &mut guard[0].1;
        let mut packet = RtpPacket::new(
            crate::rtp::RtpHeader::new(pt, seq, ts, ssrc),
            vec![0x55; 160],
        );
        bridge.rewrite_packet(&mut packet);
        packet
    }

    fn audio_rules(out_ssrc: u32) -> Vec<RtpRewriteRule> {
        let params = RtpRewriteBridgeParams {
            out_ssrc,
            payload_type: Some(0),
            dtmf_payload_type: Some((101, 96)),
            ..Default::default()
        };
        RtpRewriteRule::from_params(params)
    }

    /// Caller leg A hears peer B, then a prompt, then peer C (transfer) on one
    /// SSRC: both header fields follow each peer after its anchor, and every
    /// switch continues right after the newest packet.
    #[tokio::test]
    async fn test_rewrite_bridge_timeline_peer_playback_peer_switch() {
        let timeline = OutboundTimeline::new(0xA1, 8000, 4999, 70_000 - 160);
        let dst = Arc::new(loopback_transport());
        let from_b = loopback_transport();
        let from_c = loopback_transport();

        from_b.bridge_rewrite_rules_with_timelines(
            dst.clone(),
            RtpRewriteBridgeOptions::default(),
            audio_rules(0xA1),
            vec![timeline.clone()],
        );
        let p = relay(&from_b, 8, 300, 1000, 0xB);
        assert_eq!(
            (
                p.header.ssrc,
                p.header.payload_type,
                p.header.sequence_number,
                p.header.timestamp
            ),
            (0xA1, 0, 5000, 70_000)
        );
        // B loses 301 and reorders 303 before 302: visible on the wire.
        assert_eq!(
            relay(&from_b, 8, 303, 1480, 0xB).header.sequence_number,
            5003
        );
        let late = relay(&from_b, 8, 302, 1320, 0xB);
        assert_eq!(
            (late.header.sequence_number, late.header.timestamp),
            (5002, 70_320)
        );
        // DTMF from B shares the audio SSRC and anchor, keeps its repeated ts.
        let dtmf1 = relay(&from_b, 101, 304, 1640, 0xB);
        let dtmf2 = relay(&from_b, 101, 305, 1640, 0xB);
        assert_eq!((dtmf1.header.payload_type, dtmf1.header.ssrc), (96, 0xA1));
        assert_eq!(
            (dtmf2.header.sequence_number, dtmf2.header.timestamp),
            (5005, dtmf1.header.timestamp)
        );

        // A prompt frame continues after B.
        let mut prompt = RtpPacket::new(crate::rtp::RtpHeader::new(0, 0, 0, 0), vec![0x55; 160]);
        timeline.write_frame(&mut prompt);
        assert_eq!(prompt.header.sequence_number, 5006);

        // Transfer: C is relayed into the same SSRC.
        from_c.bridge_rewrite_rules_with_timelines(
            dst.clone(),
            RtpRewriteBridgeOptions::default(),
            audio_rules(0xA1),
            vec![timeline.clone()],
        );
        let c = relay(&from_c, 8, 9, 123_456, 0xC);
        assert_eq!(c.header.sequence_number, 5007);
        assert!(
            (c.header.timestamp.wrapping_sub(prompt.header.timestamp) as i32) >= 160,
            "C continues after the prompt"
        );
        assert_eq!(
            relay(&from_c, 8, 10, 123_616, 0xC).header.sequence_number,
            5008
        );
    }

    #[tokio::test]
    async fn rewrite_nack_history_repairs_an_old_hole_without_moving_the_timeline() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::{net::UdpSocket, sync::watch, time::timeout};

        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        socket.writable().await.unwrap();
        let (_socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(socket)));
        let destination = Arc::new(RtpTransport::new(
            IceConn::new(socket_rx, sink.local_addr().unwrap(), None),
            false,
        ));
        let source = loopback_transport();
        let timeline = OutboundTimeline::new(100, 8000, 4999, 70_000 - 160);
        source.bridge_media_rewrite_rules(
            MediaKind::Audio,
            destination.clone(),
            Default::default(),
            RtpRewriteRule::from_params(RtpRewriteBridgeParams {
                out_ssrc: 100,
                payload_type: Some(18),
                ..Default::default()
            }),
            vec![timeline.clone()],
        );
        let addr = "127.0.0.1:5000".parse().unwrap();
        let relay = |ssrc, sequence, timestamp| {
            let packet = RtpPacket::new(
                crate::rtp::RtpHeader::new(18, sequence, timestamp, ssrc),
                vec![sequence as u8; 20],
            );
            let source = &source;
            let sink = &sink;
            async move {
                source.feed_packet(Bytes::from(packet.marshal().unwrap()), addr).await;
                let mut buffer = [0; 1500];
                let len = timeout(core::time::Duration::from_secs(1), sink.recv(&mut buffer))
                    .await
                    .expect("rewritten RTP arrives")
                    .unwrap();
                RtpPacket::parse(&buffer[..len]).unwrap()
            }
        };

        assert_eq!(relay(11, 300, 1000).await.header.sequence_number, 5000);
        assert_eq!(relay(11, 303, 1480).await.header.sequence_number, 5003);
        let mut prompt = RtpPacket::new(crate::rtp::RtpHeader::new(0, 0, 0, 0), vec![0; 160]);
        timeline.write_frame(&mut prompt);
        assert_eq!(prompt.header.sequence_number, 5004);
        assert_eq!(relay(22, 700, 2000).await.header.sequence_number, 5005);

        let unrelated_destination = loopback_transport();
        assert!(source.rewrite_nack_sources(&unrelated_destination, 100, &[5001]).is_empty());
        assert_eq!(
            source.rewrite_nack_sources(&destination, 100, &[5001, 5002, 5004, 5005]),
            [(11, vec![301, 302]), (22, vec![700])],
        );
        let repaired = relay(11, 301, 1160).await;
        assert_eq!(repaired.header.sequence_number, 5001);
        assert_eq!(repaired.header.timestamp, 70_160);
        assert_eq!(repaired.header.payload_type, 18);
        assert_eq!(repaired.payload.as_ref(), &[45; 20]);
        assert_eq!(timeline.next_sequence_number(), 5006);
        assert_eq!(relay(22, 701, 2160).await.header.sequence_number, 5006);
    }

    /// The shared-timeline contract end to end: the destination sender's own
    /// samples (`timeline.write_peer`, no route) and the bridge's relayed
    /// packets continue one run — the local sample takes prev+1 with the
    /// source's timestamp, and the bridge's next relay lands right after it
    /// with the source's loss hole preserved.
    #[tokio::test]
    async fn shared_timeline_alternates_local_samples_and_bridge_relay_on_the_wire() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::{net::UdpSocket, sync::watch, time::timeout};

        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        socket.writable().await.unwrap();
        let (_socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(socket)));
        let destination = Arc::new(RtpTransport::new(
            IceConn::new(socket_rx, sink.local_addr().unwrap(), None),
            false,
        ));
        let source = loopback_transport();
        let timeline = OutboundTimeline::new(100, 8000, 4999, 70_000 - 160);
        source.bridge_media_rewrite_rules(
            MediaKind::Audio,
            destination.clone(),
            Default::default(),
            RtpRewriteRule::from_params(RtpRewriteBridgeParams {
                out_ssrc: 100,
                payload_type: Some(18),
                ..Default::default()
            }),
            vec![timeline.clone()],
        );
        let addr = "127.0.0.1:5000".parse().unwrap();
        let relay = |ssrc, sequence, timestamp| {
            let packet = RtpPacket::new(
                crate::rtp::RtpHeader::new(18, sequence, timestamp, ssrc),
                vec![sequence as u8; 20],
            );
            let source = &source;
            let sink = &sink;
            async move {
                source
                    .feed_packet(Bytes::from(packet.marshal().unwrap()), addr)
                    .await;
                let mut buffer = [0; 1500];
                let len = timeout(core::time::Duration::from_secs(1), sink.recv(&mut buffer))
                    .await
                    .expect("rewritten RTP arrives")
                    .unwrap();
                RtpPacket::parse(&buffer[..len]).unwrap()
            }
        };

        assert_eq!(relay(11, 300, 1000).await.header.sequence_number, 5000);
        assert_eq!(relay(11, 301, 1160).await.header.sequence_number, 5001);
        // The sender passes its own sample of upstream packet 302 through the
        // shared timeline: it continues the bridge's run at prev+1.
        let mut local = RtpPacket::new(crate::rtp::RtpHeader::new(18, 302, 1320, 11), vec![2; 20]);
        timeline.write_peer(&mut local, 8000);
        assert_eq!(local.header.sequence_number, 5002);
        assert_eq!(local.header.timestamp, 70_320);
        // Upstream loses 303; the bridge's relay of 304 lands right after the
        // local sample, preserving the source's hole at output 5003.
        let last = relay(11, 304, 1640).await;
        assert_eq!(last.header.sequence_number, 5004);
        assert_eq!(last.header.timestamp, 70_640);
    }

    /// A historical repair dropped by a send-side gate must not burn its NACK
    /// request: the request is restored, so once the gate clears (even after
    /// the run switched to another source, where a plain re-map would produce
    /// a wrong sequence), the next upstream retransmission is repaired to its
    /// original output slot.
    #[tokio::test]
    async fn dropped_historical_repair_restores_its_nack_request() {
        use crate::transports::ice::IceSocketWrapper;
        use tokio::{net::UdpSocket, sync::watch, time::timeout};

        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        socket.writable().await.unwrap();
        let (_socket_tx, socket_rx) = watch::channel(Some(IceSocketWrapper::Udp(socket)));
        let destination = Arc::new(RtpTransport::new(
            IceConn::new(socket_rx, sink.local_addr().unwrap(), None),
            false,
        ));
        let source = loopback_transport();
        let timeline = OutboundTimeline::new(100, 8000, 4999, 70_000 - 160);
        source.bridge_media_rewrite_rules(
            MediaKind::Audio,
            destination.clone(),
            Default::default(),
            RtpRewriteRule::from_params(RtpRewriteBridgeParams {
                out_ssrc: 100,
                payload_type: Some(18),
                ..Default::default()
            }),
            vec![timeline.clone()],
        );
        let addr = "127.0.0.1:5000".parse().unwrap();
        let feed = |ssrc, sequence, timestamp| {
            let packet = RtpPacket::new(
                crate::rtp::RtpHeader::new(18, sequence, timestamp, ssrc),
                vec![sequence as u8; 20],
            );
            let source = &source;
            async move {
                source
                    .feed_packet(Bytes::from(packet.marshal().unwrap()), addr)
                    .await
            }
        };
        let recv = || {
            let sink = &sink;
            async move {
                let mut buffer = [0; 1500];
                let len = timeout(core::time::Duration::from_secs(1), sink.recv(&mut buffer))
                    .await
                    .expect("rewritten RTP arrives")
                    .unwrap();
                RtpPacket::parse(&buffer[..len]).unwrap()
            }
        };

        feed(11, 300, 1000).await;
        assert_eq!(recv().await.header.sequence_number, 5000);
        feed(11, 303, 1480).await;
        assert_eq!(recv().await.header.sequence_number, 5003);

        // The destination NACKs output 5001; the route records the request.
        assert_eq!(
            source.rewrite_nack_sources(&destination, 100, &[5001]),
            [(11, vec![301])],
        );

        // Egress is paused when the upstream retransmission arrives: the
        // repair cannot leave, but its request must be restored, not burned.
        destination.set_rtp_send_allowed(false);
        feed(11, 301, 1160).await;
        let mut buffer = [0; 1500];
        assert!(
            timeout(
                core::time::Duration::from_millis(250),
                sink.recv(&mut buffer)
            )
            .await
            .is_err(),
            "no repair leaves while destination egress is paused"
        );

        // The request survived: after egress resumes and the run switches to
        // another source, the same retransmission is repaired to its original
        // output sequence instead of being re-anchored onto the new run.
        destination.set_rtp_send_allowed(true);
        feed(22, 700, 2000).await;
        assert_eq!(recv().await.header.sequence_number, 5004);
        feed(11, 301, 1160).await;
        let repaired = recv().await;
        assert_eq!(repaired.header.sequence_number, 5001);
        assert_eq!(repaired.header.timestamp, 70_160);
    }

    /// Only SSRCs with a timeline are mapped; the other rules keep the
    /// bridge-local behaviour (e.g. video on a separate SSRC).
    #[tokio::test]
    async fn test_rewrite_bridge_timeline_applies_only_to_its_ssrc() {
        let timeline = OutboundTimeline::new(0xA1, 8000, 4999, 70_000 - 160);
        let src = loopback_transport();
        let mut rules = audio_rules(0xA1);
        rules.push(RtpRewriteRule {
            match_payload_type: Some(97),
            out_ssrc: 0xF1,
            out_payload_type: Some(97),
            sdes_mid_extension_id: None,
            sdes_mid: None,
            rtx: None,
        });
        src.bridge_rewrite_rules_with_timelines(
            Arc::new(loopback_transport()),
            RtpRewriteBridgeOptions::default(),
            rules,
            vec![timeline],
        );
        assert_eq!(relay(&src, 8, 1, 0, 0xB).header.sequence_number, 5000);
        // SSRC 0xF1 has no shared timeline: its own starts at the source.
        let video = relay(&src, 97, 7, 0, 0xB);
        assert_eq!((video.header.ssrc, video.header.sequence_number), (0xF1, 7));
    }

    #[tokio::test]
    async fn single_per_media_video_route_drops_unmatched_packets() {
        #[derive(Default)]
        struct CapturedPayloadTypes(Mutex<Vec<u8>>);

        impl RtpObserver for CapturedPayloadTypes {
            fn on_ingress(&self, _: &RtpPacket, _: SocketAddr) {}

            fn on_egress(&self, packet: &RtpPacket, _: SocketAddr) {
                self.0.lock().push(packet.header.payload_type);
            }
        }

        let source = loopback_transport();
        let target = Arc::new(loopback_transport());
        let captured = Arc::new(CapturedPayloadTypes::default());
        target.add_observer(captured.clone());
        source.bridge_media_rewrite_rules(
            MediaKind::Video,
            target.clone(),
            RtpRewriteBridgeOptions::default(),
            vec![RtpRewriteRule {
                match_payload_type: Some(96),
                out_ssrc: 0xF1,
                out_payload_type: Some(97),
                sdes_mid_extension_id: None,
                sdes_mid: None,
                rtx: None,
            }],
            Vec::new(),
        );

        let mut buffer = Vec::new();
        for (sequence, payload_type, kind) in [
            (1, 96, MediaKind::Video),
            (2, 98, MediaKind::Video),
            (3, 96, MediaKind::Audio),
        ] {
            let header = crate::rtp::RtpHeader::new(payload_type, sequence, 9000, 0x10);
            let packet = RtpPacket::new(header, vec![1]);
            assert!(source.try_bridge_rewrite_rtp(packet, &mut buffer, Some(kind)).is_none());
        }

        assert_eq!(&*captured.0.lock(), &[97]);
    }

}
