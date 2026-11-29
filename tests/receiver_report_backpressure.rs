#![cfg(feature = "std")]

use anyhow::Result;
use rustrtc::config::{AudioCapability, MediaCapabilities};
use rustrtc::media::{MediaKind, track::sample_track};
use rustrtc::platform::net::{NetError, UdpSocket, set_udp_bind_fn};
use rustrtc::rtp::{RtpHeader, RtpPacket};
use rustrtc::transports::rtp::RtpRewriteBridgeParams;
use rustrtc::{PeerConnection, RtcConfiguration, RtpCodecParameters, SdpType, SessionDescription};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

// A real UDP socket whose receiver-report writes temporarily lose writability.
// This integration binary owns its bind factory; other test binaries are isolated.
struct SlowReports(tokio::net::UdpSocket);

#[async_trait::async_trait]
impl UdpSocket for SlowReports {
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), NetError> {
        self.0.recv_from(buf).await.map_err(|_| NetError::Other)
    }

    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> Result<usize, NetError> {
        if buf.get(1) == Some(&201) {
            tokio::time::sleep(Duration::from_millis(230)).await;
        }
        self.0.send_to(buf, addr).await.map_err(|_| NetError::Other)
    }

    fn local_addr(&self) -> Result<SocketAddr, NetError> {
        self.0.local_addr().map_err(|_| NetError::Other)
    }
}

async fn leg(peer: SocketAddr, rtcp: SocketAddr) -> Result<(PeerConnection, u16)> {
    let pc = PeerConnection::new(RtcConfiguration {
        bind_ips: vec!["127.0.0.1".parse()?],
        media_capabilities: Some(MediaCapabilities {
            audio: vec![AudioCapability::g729()],
            ..Default::default()
        }),
        ..RtcConfiguration::sip()
    });
    let (_, track, _) = sample_track(MediaKind::Audio, 64);
    pc.add_track(
        track,
        RtpCodecParameters {
            payload_type: 18,
            name: "G729".into(),
            clock_rate: 8000,
            channels: 1,
        },
    )?;
    let offer = format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {} RTP/AVP 18\r\na=rtpmap:18 G729/8000\r\na=rtcp:{}\r\na=ssrc:4411 cname:diagnostic\r\na=sendrecv\r\n",
        peer.port(),
        rtcp.port()
    );
    pc.set_remote_description(SessionDescription::parse(SdpType::Offer, &offer)?)
        .await?;
    let _ = pc.create_answer().await?;
    pc.wait_for_gathering_complete().await;
    let answer = pc.create_answer().await?;
    let port = answer.media_sections[0].port;
    pc.set_local_description(answer)?;
    pc.wait_for_connected().await?;
    Ok((pc, port))
}

#[tokio::test]
async fn slow_receiver_report_does_not_stop_g729_relay_or_lose_feedback() -> Result<()> {
    set_udp_bind_fn(|addr| {
        let s = std::net::UdpSocket::bind(addr)?;
        s.set_nonblocking(true)?;
        Ok(Arc::new(SlowReports(tokio::net::UdpSocket::from_std(s)?)))
    });
    let media = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let control = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let (ingress, port) = leg(media.local_addr()?, control.local_addr()?).await?;
    let (egress, _) = leg(sink.local_addr()?, sink.local_addr()?).await?;
    ingress.bridge_rtp_with_rewrite_to(&egress, RtpRewriteBridgeParams::default())?;
    let dest = SocketAddr::from(([127, 0, 0, 1], port));
    let traffic = async {
        for seq in 1..=65u16 {
            let p = RtpPacket::new(
                RtpHeader::new(18, seq, 160 * u32::from(seq), 4411),
                vec![seq as u8; 20],
            );
            media.send_to(&p.marshal()?, dest).await?;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        anyhow::Ok(())
    };
    let playout = async {
        let mut buf = [0; 1500];
        let mut previous = tokio::time::Instant::now();
        let mut gap = Duration::ZERO;
        for seq in 1..=65u8 {
            let (n, _) = sink.recv_from(&mut buf).await?;
            assert_eq!(buf[n - 1], seq, "real payload order");
            let now = tokio::time::Instant::now();
            if seq > 1 {
                gap = gap.max(now - previous);
            }
            previous = now;
        }
        anyhow::Ok(gap)
    };
    let (_, gap) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(traffic, playout)
    })
    .await??;
    let mut rr = [0; 1500];
    tokio::time::timeout(Duration::from_secs(1), control.recv_from(&mut rr)).await??;
    assert_eq!(rr[1], 201, "RR delivered on the negotiated RTCP port");
    assert!(
        gap < Duration::from_millis(150),
        "RTP forwarding waited {gap:?} on a 230 ms RTCP write"
    );
    Ok(())
}
