# Changelog

## 0.6.18 — 2026-12-18

### Fixed

- **Internal transport/SDES waits are now event-driven** (PR #106): the
  `25 ms` / `10 ms` sleep-polling loops in `wait_for_sdes_attributes` and
  `wait_for_rtp_transport_ready` were replaced by an internal
  `watch::Sender<()>` signal bumped on SDP updates, primary `rtp_transport`
  setup, and `peer_state` changes. Waits fail fast on
  `PeerConnectionState::Failed | Closed` instead of burning their whole
  timeout.
- **`RtpSender::transport()` is no longer exposed before SDES/DTLS keying
  completes** (PR #106): receiver attachment still happens pre-handshake so
  early inbound SRTP packets are buffered and replayed, but sender attachment
  is gated on `RtpTransport::is_handshake_complete()` (always true for plain
  RTP; after keying for SRTP), so a `Some(...)` transport strictly means
  "ready to protect & send". `RtpSender::set_transport` also stores the
  transport before publishing the generation bump, so a woken send loop can
  never observe `None`.
- **`start_dtls` no longer reports a false `Connected`** (PR #106): if the
  DTLS state channel closes mid-handshake the transport start now fails with
  an error (peer connection goes to `Failed` with a disconnect reason)
  instead of returning an empty loop set that left a zombie "Connected"
  connection with no RTCP loop, pair monitor, or SCTP.
- `wait_for_rtp_transport_ready` now also waits until the primary transport
  is keyed (not merely present), so unwrapping `RtpSender::transport()`
  after it resolves is always safe.
- Reinvite-driven `remote_description` updates now bump the internal wake
  signal, so a `state_signal` waiter can never miss one.

## 0.6.17 — 2026-12-10

### Fixed

- **`IceTransport::stop`, `RtpTransport` RTCP RR, and ICE timers now run on
  the configured `runtime_handle`** instead of ambient tokio context:
  stopping a peer connection from outside its runtime no longer panics or
  silently misses sends, receiver reports are scheduled on the same reactor
  as the transport, and ICE consent/transaction timers fire on the handle
  the peer connection was built with (regression covered by
  `tests/sdes_rekey_runtime.rs`).

## 0.6.16 — 2026-12-08

### Added

- **TURN over TLS (`turns:` URIs)** behind the new opt-in `turn-tls` cargo
  feature (implies `std`): a rustls/ring TLS client handshake feeding the
  same TCP framing path, certificates verified against webpki roots, and
  `RtcConfiguration::ice_turn_tls_skip_verify` (default `false`) for
  self-signed development servers. `stuns:` and `turns:?transport=udp`
  are rejected as unimplemented; without the feature `turns:` fails
  closed at parse time instead of silently downgrading to plaintext
  (TURN long-term credentials in the clear).

### Fixed

- **TURN-over-TCP never worked against a conforming server.** The homemade
  2-byte length prefix corrupted every message (coturn classified the
  stream by the first two bits, silently ignored the malformed Allocate
  request, and the client parked in `recv()` forever — no error, no
  candidates, rescued only by an outer gather timeout). The framing now
  follows RFC 5389 §7.2.2 / RFC 8656 §12.2 (4-byte discriminator: STUN vs
  padded ChannelData), `request()` runs inside `DEFAULT_STUN_TIMEOUT`,
  `send_channel_data()` no longer double-prefixes on TCP, and
  TURN-over-TCP relay candidates are advertised as `udp` (they were
  `tcp` — the client-server hop — while REQUESTED-TRANSPORT is 17).
- **A relayed peer datagram larger than the caller's buffer tore down the
  whole TURN connection**: oversized frames (up to 64 KB as a Data
  indication) are now drained and skipped, keeping the stream in sync.
- **`cargo check --all-targets --no-default-features` is green again**:
  five targets that predate this release (cert_cache_bench,
  dual_stack_probe, sip_av_distinct_ports, sdes_rekey_runtime,
  no_std_dtls_e2e) gained explicit `required-features` gates, matching
  the pattern the host-only examples already used.

## 0.6.15 — 2026-12-07

### Fixed

- **DTLS self-signed certificates are generated as ECDSA P-256 explicitly**
  (for rcgen >= 0.14.11): `generate_unique_certificate()` no longer relies on
  `generate_simple_self_signed`, whose default key algorithm changed with the
  rcgen 0.14.11 API split. The keypair is now generated directly with
  `KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)`, keeping the DTLS
  fingerprint/certificate behavior stable across rcgen upgrades.

## 0.6.14 — 2026-12-04

### Fixed

- **SDES-SRTP packet replay honors the configured runtime** (0.6.13
  follow-up): the one-shot task that replays SRTP packets buffered before
  keying is now spawned onto the PeerConnection's configured
  `runtime_handle` (inheriting the PC span for logs) instead of the
  caller's signaling runtime. Without a configured handle the previous
  ambient-runtime behavior is unchanged. A regression test pins this for
  initial negotiation and both rekey directions.

## 0.6.13 — 2026-12-02

### Fixed

- **SDES crypto lines are paired by tag, not by position** (#104): an offer
  may list several `a=crypto` lines, while the answer carries only the one it
  accepted, under the offer's tag (RFC 4568 §5.1). When a phone (e.g. a
  Yealink T31W with SRTP set to compulsory) lists an unsupported AES-256
  suite first, `setup_sdes` compared the offer's first line against the
  answer's selected tag and failed with "Crypto suite mismatch", so the SRTP
  transport never started and the call had no audio in either direction.
  `sdes_crypto` now pairs the local and remote lines by tag, falling back to
  the first line of each side when no tags match; re-key detection compares
  the negotiated pair as well.

## 0.6.12 — 2026-11-30

Same content as 0.6.11 minus the retracted audio-specific stats accessor:
0.6.11 was yanked on crates.io because `inbound_audio_stats()` did not fit
the stats API shape (media-kind-specific, last-observed-single-stream
selection). Reception quality is available through `get_stats()`, whose
`inbound-rtp-{ssrc}` rows are keyed by SSRC and cover audio and video alike.

### Changed

- **`RtpRelaySendOutcome` consolidated**: `Written`/`DeferredWritten` merge
  into `Sent { bytes, deferred }`, `Rejected`/`DeferredWriteFailed` merge
  into `NotDelivered { deferred }`, and the test-only `SimulatedDrop` variant
  is gone (fault injection never surfaces in the public outcome now). The
  `deferred` flag keeps the native-UDP vs TURN/TCP-fallback distinction.
- **Packet-loss injection is scoped per transport** (test/simulator only):
  `IceTransport::set_packet_loss_permille10k` targets one transport's
  incoming path instead of a process-global rate, so loss-injection tests
  can no longer drop packets of concurrent tests. The `RUSTRTC_PACKET_LOSS`
  env override still applies globally when no per-transport rate is set.

Everything else from the 0.6.11 cycle is unchanged — see the 0.6.11 notes
below for the full list.

## 0.6.11 — 2026-11-29 (yanked on crates.io)

Media-pipeline performance and observability wave: reception reports leave the
RTP receive path, the relay fast-path allocates less and reports per-packet
outcomes, audio playout absorbs coalesced bursts with optional bounded
reorder, and inbound audio quality is available as typed numbers. Plus a
developer-examples pack (voip loopback, browser echo/play/control,
ffmpeg→browser) and three pre-existing test/feature-matrix failures fixed.

### Added

- **Relay send outcomes**: `RtpObserver::on_relay_send_result` reports
  per-destination `RtpRelaySendOutcome` (written / deferred written or failed /
  rejected / simulated drop), exactly once per packet (#102).
- **Pause a bundled audio rewrite route**:
  `RtpTransport::bridge_audio_rewrite_rules_with_gate` lets a destination play
  locally generated audio while other routes keep forwarding (#100).
- **NACK history for plaintext audio routes**: retransmissions from the
  upstream source are repaired back onto the destination's original output
  sequence/timestamp, and `RtpTransport::rewrite_nack_sources` translates
  destination NACKs back to `(source SSRC, sequences)` groups (#103).
- **Bounded audio reorder** (opt-in): `JitterBuffer::new_bounded_reorder`
  tolerates deep out-of-order arrivals within a bounded delay; default
  construction keeps the legacy behavior byte-for-byte (#98).
- **Coalesced-burst absorption**: the audio playout queue absorbs a burst
  (capacity 64 → 128) and counts evicted/abandoned packets via
  `SampleStreamTrack::drop_count()` (#97).
- Five developer examples (`cargo run --example <name>`): `rtp_voip_loopback`
  (ffmpeg↔rustrtc, `--selftest` verified), `browser_echo`, `browser_play_audio`,
  `browser_remote_control` (DataChannel console), `ffmpeg_to_browser`; all
  default to 127.0.0.1.
- `cargo test --lib --no-default-features` is now part of `check-no_std.sh`.

### Fixed

- **RTCP reception reports off the receive path**: RR construction and socket
  writes run on a dedicated task with backpressure, so a blocked RTCP write no
  longer stalls RTP receive/relay (#95).
- **ICE on the configured runtime**: natively bound UDP sockets are created
  inside the configured media runtime instead of the signaling runtime (#96).
- **Answer direction follows intent**: answers are the reverse of the offered
  direction intersected with `set_direction` (RFC 3264 §6.1, RFC 8829
  §5.3.1); a `sendonly` hold we started no longer answers `recvonly`.
- **Session-level direction attributes** (`a=sendonly` at session level)
  now apply to media sections without their own (RFC 8866 §6.7); a SIP hold
  is answered `recvonly` instead of `sendrecv`.
- **Jitter buffer gap reset** no longer discards buffered packets when a
  deeply reordered packet lands behind a buffered successor (#98 follow-up).
- **NACK repair accounting**: a repair dropped by a send-side gate restores
  its request instead of silently burning it (#103 follow-up).
- **Deterministic relay tests**: the relay fast-path no longer consults the
  process-global packet-loss injection, which raced with parallel tests.
- `t38` now implies `std` (the fax endpoint binds UDP sockets); enabling it
  for a no_std target no longer fails to compile.

### Performance

- Reception-report writes no longer block the RTP receive/relay path (#95).
- Relay rewrite reuses the negotiated MID extension block for packets without
  source extensions instead of re-encoding per packet (#101).
- Latching-disabled transports skip a per-packet `local_addr()` query (#96).
- Stats collection copies bounded rows under the lock and builds JSON after
  releasing it (#99).

No breaking API changes; `RtpRelaySendOutcome` is `#[non_exhaustive]`.

## 0.6.10 — 2026-11-28

RTCP now follows a plain SIP peer without rtcp-mux: reports and the BYE go to
its RTCP port, every compound packet starts with a report and its CNAME, and a
sender reports as an SR only while it sends RTP.

### Fixed

- **RTCP BYE routing (no rtcp-mux)**: the close path's best-effort BYE used the
  RTP socket and address; it now uses the same RTCP socket/address as
  `send_rtcp` (the RTP ones with rtcp-mux), and is sent per sender as a compound
  `RR + SDES(CNAME) + BYE` (RFC 3550 §6.1, §11).
- **Sender reports**: the sender's RTCP loop sends an SR only if it sent RTP
  since the report before the last, otherwise an RR with its report blocks
  (RFC 3550 §6.4); stopping (e.g. on hold) no longer keeps sending SRs with an
  unchanging packet count.
- **Duplicate RRs**: while a sender's loop reports, or the sender sent RTP
  within two report intervals, `StatsCollector` no longer emits its own RR, so
  the peer gets one report per interval instead of an RR and SR back to back.

No breaking API changes.

## 0.6.9 — 2026-11-25

Peer teardown now cancels the long-lived ICE/DTLS loops instead of relying on
their own timeouts, fixing connections that survived `close()`/drop and kept
their ICE state alive.

### Fixed

- **PeerConnection teardown**: gathering, transport and ICE-runner loops are
  tracked and aborted by `close()` and `Drop`, including a transport loop
  parked in `start_transport`.
- **DTLS close during handshake**: publishes `DtlsState::Closed` before the
  runner exits, and `start_dtls` fails fast instead of waiting forever for a
  terminal state; the runner is aborted if the transport start is cancelled
  but kept alive after a successful handshake.
- **Late ICE check rounds**: `Closed` is terminal, so a connectivity-check or
  nomination round that outlives `stop()` can no longer publish `Connected`,
  commit a pair, or signal nomination.

No breaking API changes.

## 0.6.8 — 2026-11-23

Control-plane refinements: DTMF/control packets ride media sequences without
stealing playout time, and a local re-offer can be rolled back before the
answer lands.

### Added

- **Local re-offer rollback** (`PeerConnection::rollback_local_offer`,
  `set_local_description(rollback)`): cancels a pending local re-offer on an
  established session and restores the previous SDP and transceiver state.
  Local-only: refused once a remote answer has begun applying, and not
  supported for initial offers, ICE restarts or transport/topology changes.
- **Shared outbound sequence for control packets**
  (`OutboundTimeline::write_control`): locally generated control packets
  (e.g. RFC 4733 telephone events) take the next sequence on the media
  timeline while keeping their own payload-clock timestamp; the next peer
  frame continues after them.
- **RTP observer callbacks**: `RtpObserver::on_ingress_parse_error` (inbound
  RTP/SRTP datagram failed header parsing) and `on_send_complete` (awaited
  send finished with bytes written). Both have default no-op impls; existing
  observers are unaffected.

### Fixed

- **JitterBuffer control packets** (`push_control`): negotiated control
  packets sharing the media SSRC are buffered in sequence order but no
  longer consume playout duration, skew `last_delivered_timestamp`, or
  trigger spurious timestamp-discontinuity resets; capacity is enforced on
  media duration, not packet count.
- **Peer event stream**: closing the connection no longer blocks concurrent
  `recv()` waiters on an internal mutex — waiters share the queued backlog
  and all wake on close; queued events keep weak references so a backlog
  cannot pin the transceiver graph.
- **Unsequenced video fragments**: locally packetized video frames without
  RTP sequence numbers now get distinct, continuous sequence numbers on the
  outbound timeline instead of failing the peer mapping and being dropped.
- **BUNDLE tag re-selection**: when the offered BUNDLE tag's m-line is
  rejected (port 0), the answer re-selects the tag among the remaining
  bundled members even if they are bundle-only (wire port 0, RFC 9143
  §7.3.3) — previously the whole group was dropped and no
  `a=group:BUNDLE` line was emitted.
- **First nomination follows immediately**: a controlled agent adopts the
  controlling peer's nominated pair at once even when its own check round
  already committed a best-effort pair (e.g. a relay pair that raced
  ahead). Previously the first nomination was downgraded to a deferred
  verification while the PC reported connected, leaving both sides on
  different 5-tuples until the verification landed (RFC 8445
  §7.3.1.5/§8.1.2). Later nominations keep the defer+verify switching
  protection.
- The pion interop example now negotiates `transport-cc` rtcp-fb so TWCC
  feedback (and the GCC estimator it feeds) is actually exercised.

No breaking API changes.

## 0.6.7 — 2026-11-20

### Added

- **RFC 4588 RTX relay**: retransmission-stream relay with FID source/RTX
  stream tracking and dynamic video payload capabilities negotiated after
  construction.

### Fixed

- Late pre-anchor peer RTP packets on a fresh source are dropped instead of
  re-anchoring the timeline mid-run.
- RTCP: unsupported feedback formats are skipped instead of blocking the
  compound packet; the direct UDP receive buffer is raised.
- ICE: the unlatched RTCP source IP is synced when RTP latches first behind
  NAT (asymmetric port rebinding).

## 0.6.6 — 2026-11-19

H.265/HEVC payloads, faster SRTP, and a leaner SCTP send path.

### Added

- **H.265/HEVC RTP payload (RFC 7798)**: `H265Payloader`, `H265Packetizer` /
  `H265Fragments` and `H265Depacketizer` handle Single NAL, AP (type 48) and
  FU (type 49) with sequence/timestamp continuity checks;
  `VideoCapability::h265()`, `h265_with_rtx(pt)` and
  `h265_with_param_sets(vps, sps, pps)` (base64 `sprop-*` fmtp) advertise it
  in SDP. No DONL (`sprop-max-don-diff=0`, the WebRTC default).

### Changed

- **SRTP AES-GCM now uses `ring` by default** (`srtp-ring`, part of the
  default feature set): the 1200-byte protect path drops from ~628 ns to
  ~306 ns per packet (1.8 → 3.7 GB/s). The wire format is unchanged (RFC 3711
  vectors pass on both backends); `no_std` and
  `--no-default-features --features std` keep the pure-Rust RustCrypto path.
- **SCTP send path**: the DTLS hand-off is inline (the pump task/queue is
  gone), and isolated small messages flush from the sender instead of waking
  the run loop; large/batched sends keep the batched path.

### Performance

- Standalone libwebrtc (M150) vs rustrtc on the same host — data channels
  (SCTP over DTLS): RTT p50 445–459 vs 326–376 µs; 64 KB throughput 59 vs
  157–164 MB/s; 1 KB message rate 28.6k vs 140k msg/s; setup 126–131 vs
  5–15 ms; PSS 13–18 vs 9–10 MB.
- SRTP AES-GCM (protect/roundtrip, 1200 B, single core) against libsrtp (the
  engine libwebrtc wraps): 3762/1645 vs 2724/1295 MB/s (1.38×/1.27×); 200 B
  1.41×/1.47×; 64 B 2.06×/1.68×.
- Known gap: AES-CM/HMAC-SHA1 at 1200 B is still ~0.68× of libsrtp on hosts
  without SHA-NI (Coffee Lake); browsers/libwebrtc negotiate AES-GCM.

No breaking API changes.

## 0.6.5 — 2026-11-19

Idle `PeerConnection` teardown is deterministic.

### Changed

- `PeerConnection::recv()` now ends when the connection is closed: events
  queued before `close()` are still delivered, then `None` is returned, and
  later calls return `None` immediately. A call that is already blocked wakes
  on close. This makes `while let Some(event) = pc.recv().await` terminate on
  its own, so tasks holding a `PeerConnection` handle no longer pin the
  connection (and its per-call state) forever. `Failed` keeps the stream open
  so ICE restarts and renegotiation can still be observed. Regression guards:
  `tests/recv_closed.rs`, `tests/resource_reclaim_test.rs`.

### Fixed

- **ICE runner release on close.** `IceTransportRunner::run` drives its arms
  through a hand-rolled `poll_fn` that rebuilds — and therefore drops — its
  sub-futures on every poll, so the waker registered by
  `watch::Receiver::changed()` does not survive a `Pending`. `stop()` only
  flipped the state to `Closed`, so a runner closed before it carried any
  traffic stayed parked until the next 1 s keepalive tick, keeping the whole
  `IceTransportInner` (≈20 KB plus its sockets) alive per closed connection;
  sustained connection churn accumulated them. `stop()` now also sends
  `IceCommand::Shutdown` over the command channel, whose waker is owned by the
  receiver, so the runner returns immediately. Regression guard:
  `transports::ice::tests::stop_wakes_the_runner_promptly`.
- `run_gathering_loop` checks for a terminal ICE state when it starts, so a
  loop first polled after `stop()` can no longer miss `Closed` and park
  forever waiting for the next update.

No compile-time API changes. `recv()` terminates on close now; see the
behaviour note above.

## 0.6.4 — 2026-11-09

no_std GCC/TWCC congestion control + an injectable hardware clock.

### Added

- `platform::time::set_now_fn(fn() -> u64)`: embedders inject a hardware
  monotonic millisecond clock. Without it the no_std logical clock only moves
  when `advance_ms` is called, which freezes every `Instant`-delta consumer
  (GCC trendline, retransmit timers, TWCC cadence) on real hardware.
- GCC and TWCC now compile and run without `std`:
  - `media::gcc` / `media::twcc_feedback` lose their `std` module gates.
  - `parking_lot::Mutex` → `platform::sync::Mutex` (parking_lot-compatible
    guard API on both backends).
  - `tokio::sync::watch` → `platform::sync::watch`.
  - `tokio::time::interval` → `platform::task::interval_after` (the mock
    executor drives it through the injected sleep factory).
  - `std::time::Instant` → `platform::time::Instant`.
  - `std::collections::HashMap` → `alloc::collections::BTreeMap`;
    `AtomicU64` → `platform::atomic64::AtomicU64` (RV32/Xtensa have no 64-bit
    atomics); `std::net::SocketAddr` → `core::net::SocketAddr`.
  - Removed the inert `std_gated` GCC/TWCC stubs from `peer_connection`.
  - `RtpSender::target_bitrate()` / `subscribe_target_bitrate()` and the
    `as_gcc_stats` downcast are available on every target.
- `tests/time_now_seam.rs`: injected clock drives `Instant::now()` deltas.
- The no_std WebRTC e2e asserts `transport-cc` negotiation and the sender's
  GCC estimator/watch; `scripts/check-no_std.sh` runs the clock-seam test.

No API-breaking changes.

## 0.6.3 — 2026-11-09

Patch release: no_std SCTP data channels are now usable end to end.

### Added

- `no_std` DataChannel API. `PeerConnection::create_data_channel`,
  `send_data`, `send_text`, `sctp_buffered_amount`,
  `sctp_diagnostic_info`, and `sctp_link_stats` are available without the
  `std` feature; `DataChannel`, `DataChannelConfig`, `DataChannelEvent`,
  `DataChannelState`, and `SctpLinkStats` are re-exported from the crate
  root on every target.
- `tests/no_std_datachannel_e2e.rs`: two no_std `PeerConnection`s on the
  mock embedded runtime negotiate `m=application`, run ICE + DTLS + SCTP,
  exchange DCEP OPEN/ACK for two channels, and carry binary messages in both
  directions.
- `scripts/check-no_std.sh` now also runs the no_std WebRTC and data-channel
  end-to-end suites.

### Fixed

- Embedded mpsc `try_recv` was `unimplemented!`; the SCTP runner's batch
  drain after a wake therefore panicked on the first data packet. It now
  pops the queue and reports an empty closed channel as `Ok(None)`.
- Unit tests that fabricate timer deadlines now start the std test clock at
  a non-zero base, so `now - 1.5 s` no longer saturates at zero and makes
  the fabricated TSN look newer than the RTO deadline.
- `test_slower_higher_priority_pair_upgrades_after_nomination` pins the ICE
  agents to loopback and derives the slow candidate priority from the
  controlled host candidates, removing multi-interface/clock flakiness.
- `direct_av_offer_proposes_bundle_with_a_port_per_mline` no longer assumes
  the RTCP port is exactly `RTP + 1` (parallel tests can take the adjacent
  port); it asserts a distinct, non-zero reservation per m-line instead.

No API-breaking changes.
