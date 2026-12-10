//! Regression test: SDES-SRTP negotiation and rekeying (both local-answer and
//! remote-answer directions) must spawn SRTP packet replay tasks onto the
//! PeerConnection's configured `runtime_handle`, never onto the caller's
//! signaling runtime.

use std::time::Duration;

use rustrtc::{
    Keying, PeerConnection, RtcConfiguration, RtpCodecParameters,
    media::{MediaKind, track::sample_track},
};

fn sdes_pc(media_handle: tokio::runtime::Handle) -> PeerConnection {
    let mut cfg = RtcConfiguration::sip();
    cfg.keying = Keying::Sdes;
    cfg.runtime_handle = Some(media_handle);
    let pc = PeerConnection::new(cfg);
    let (_tx, track, _) = sample_track(MediaKind::Audio, 32);
    let _ = pc.add_track(
        track,
        RtpCodecParameters {
            payload_type: 0,
            name: "PCMU".to_string(),
            clock_rate: 8000,
            channels: 1,
        },
    );
    pc
}

#[test]
fn sdes_rekey_replay_uses_configured_runtime_handle() {
    let media_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("media-worker")
        .enable_all()
        .build()
        .expect("build media runtime");
    let media_handle = media_rt.handle().clone();

    // Single-threaded caller ("SIP") runtime: any task accidentally spawned
    // onto sip_rt sits in its queue until we yield, so num_alive_tasks()
    // deterministically catches even one-shot replay tasks.
    let sip_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build sip runtime");
    let sip_handle = sip_rt.handle().clone();

    sip_rt.block_on(async move {
        let pc_a = sdes_pc(media_handle.clone());
        let pc_b = sdes_pc(media_handle.clone());

        // Initial SDES-SRTP offer/answer.
        let offer1 = pc_a.create_offer().await.expect("offer1");
        pc_a.set_local_description(offer1.clone())
            .expect("set_local offer1");
        pc_b.set_remote_description(offer1)
            .await
            .expect("set_remote offer1");
        let answer1 = pc_b.create_answer().await.expect("answer1");
        pc_b.set_local_description(answer1.clone())
            .expect("set_local answer1");
        pc_a.set_remote_description(answer1)
            .await
            .expect("set_remote answer1");
        assert_eq!(
            sip_handle.metrics().num_alive_tasks(),
            0,
            "initial SDES-SRTP setup must not spawn tasks on the caller runtime"
        );

        // Local-answer rekey: fresh peer sends a new SDES key to pc_b,
        // triggering setup_sdes -> spawn_srtp_replay inside set_local_description.
        let pc_rekey1 = sdes_pc(media_handle.clone());
        let offer2 = pc_rekey1.create_offer().await.expect("offer2");
        pc_rekey1
            .set_local_description(offer2.clone())
            .expect("set_local offer2");
        pc_b.set_remote_description(offer2)
            .await
            .expect("set_remote offer2");
        let answer2 = pc_b.create_answer().await.expect("answer2");
        pc_b.set_local_description(answer2)
            .expect("set_local rekey answer2");
        assert_eq!(
            sip_handle.metrics().num_alive_tasks(),
            0,
            "local-answer SDES rekey must not spawn replay tasks on the caller runtime"
        );

        // Remote-answer rekey: pc_a sends a re-offer and receives a new SDES
        // key from pc_rekey2, triggering setup_sdes -> spawn_srtp_replay inside
        // set_remote_description.
        let pc_rekey2 = sdes_pc(media_handle.clone());
        let offer3 = pc_a.create_offer().await.expect("offer3");
        pc_a.set_local_description(offer3.clone())
            .expect("set_local offer3");
        pc_rekey2
            .set_remote_description(offer3)
            .await
            .expect("set_remote offer3");
        let answer3 = pc_rekey2.create_answer().await.expect("answer3");
        pc_rekey2
            .set_local_description(answer3.clone())
            .expect("set_local answer3");
        pc_a.set_remote_description(answer3)
            .await
            .expect("set_remote rekey answer3");
        assert_eq!(
            sip_handle.metrics().num_alive_tasks(),
            0,
            "remote-answer SDES rekey must not spawn replay tasks on the caller runtime"
        );

        pc_a.close();
        pc_b.close();
        pc_rekey1.close();
        pc_rekey2.close();
        assert_eq!(
            sip_handle.metrics().num_alive_tasks(),
            0,
            "closing PeerConnections must not spawn cleanup tasks on the caller runtime"
        );
    });

    drop(sip_rt);
    media_rt.shutdown_timeout(Duration::from_secs(5));
}
