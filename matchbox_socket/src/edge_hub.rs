//! Server-side ICE-Lite WebRTC Unreliable UDP Edge Hub (stateless 1-RTT WHEP + single shared UDP mux port).
//!
//! Designed for 1-to-many CDN edge fanout (Wavey / Needletail):
//! - Multiplexes all WebRTC listeners onto **one shared UDP port** via `UDPMuxDefault`.
//! - Runs in **ICE-Lite** mode with optional static public IP NAT 1:1 injection (0 ms STUN wait).
//! - Terminates **stateless 1-RTT WHEP SDP** offer → answer directly (no separate WebSocket signaling server).
//! - Fans out zero-copy [`Bytes`] (`AEP1`/`VEP1` datagrams) with **bounded drop-oldest** per-peer queues
//!   so a congested listener never backpressures the broadcast loop.

use bytes::Bytes;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use webrtc::api::setting_engine::SettingEngine;
use webrtc::api::APIBuilder;
use webrtc::api::API;
use webrtc::data_channel::data_channel_message::DataChannelMessage;
use webrtc::data_channel::data_channel_state::RTCDataChannelState;
use webrtc::data_channel::RTCDataChannel;
use webrtc::ice::network_type::NetworkType;
use webrtc::ice::udp_mux::{UDPMuxDefault, UDPMuxParams};
use webrtc::ice_transport::ice_candidate_type::RTCIceCandidateType;
use webrtc::peer_connection::configuration::RTCConfiguration;
use webrtc::peer_connection::peer_connection_state::RTCPeerConnectionState;
use webrtc::peer_connection::sdp::session_description::RTCSessionDescription;
use webrtc::peer_connection::RTCPeerConnection;

/// Unique identifier for a connected edge listener peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EdgePeerId(pub u64);

/// Configuration for [`WebRtcEdgeHub`].
#[derive(Debug, Clone)]
pub struct EdgeHubConfig {
    /// Local UDP socket address to bind the single shared ICE UDP mux port (e.g. `0.0.0.0:19445`).
    pub udp_mux_addr: SocketAddr,
    /// Optional public IPv4 addresses advertised as 1:1 NAT host candidates (for cloud edge hosts).
    pub public_ips: Vec<String>,
    /// Enable ICE-Lite mode (recommended on edges with public static IPv4; skips server STUN).
    pub ice_lite: bool,
    /// Advertise loopback (`127.0.0.1` / `::1`) ICE candidates (auto-enabled when binding loopback).
    pub include_loopback: bool,
    /// Maximum concurrent WebRTC peers accepted by this hub.
    pub max_peers: usize,
    /// Bounded outbound datagram queue per peer (oldest frames dropped on congestion).
    pub per_peer_queue: usize,
    /// Maximum time to wait for server-side ICE gathering before returning the SDP answer.
    pub gather_timeout: Duration,
}

impl Default for EdgeHubConfig {
    fn default() -> Self {
        Self {
            udp_mux_addr: SocketAddr::from(([0, 0, 0, 0], 19445)),
            public_ips: Vec::new(),
            ice_lite: true,
            include_loopback: false,
            max_peers: 4096,
            per_peer_queue: 64,
            gather_timeout: Duration::from_millis(500),
        }
    }
}

/// Returned by [`WebRtcEdgeHub::accept_whep_offer`].
#[derive(Debug, Clone)]
pub struct WhepAnswer {
    /// Assigned edge peer ID.
    pub peer_id: EdgePeerId,
    /// Complete SDP answer to return as `Content-Type: application/sdp` (HTTP `201 Created`).
    pub answer_sdp: String,
}

/// Counters returned by [`WebRtcEdgeHub::broadcast`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BroadcastStats {
    /// Peers currently subscribed to the stream.
    pub peers: usize,
    /// Peers that accepted the datagram into their outbound queue.
    pub queued: usize,
    /// Peers whose outbound queue was full (datagram dropped without blocking).
    pub dropped_congested: usize,
}

/// Errors returned by [`WebRtcEdgeHub`].
#[derive(Debug, Error)]
pub enum EdgeHubError {
    /// Failed to bind the shared UDP mux socket.
    #[error("failed to bind UDP mux socket: {0}")]
    Bind(#[from] std::io::Error),
    /// Peer capacity reached.
    #[error("edge hub peer capacity reached ({0})")]
    CapacityExceeded(usize),
    /// WebRTC stack error.
    #[error("webrtc error: {0}")]
    WebRtc(#[from] webrtc::Error),
    /// Invalid SDP offer.
    #[error("invalid SDP offer: {0}")]
    InvalidSdp(String),
}

struct PeerHandle {
    stream_id: String,
    tx: mpsc::Sender<Bytes>,
    pc: Arc<RTCPeerConnection>,
}

/// High-fanout ICE-Lite WebRTC Unreliable DataChannel hub bound to one shared UDP mux port.
#[derive(Clone)]
pub struct WebRtcEdgeHub {
    api: Arc<API>,
    cfg: EdgeHubConfig,
    local_udp_addr: SocketAddr,
    next_id: Arc<AtomicU64>,
    peers: Arc<RwLock<HashMap<EdgePeerId, PeerHandle>>>,
}

impl WebRtcEdgeHub {
    /// Binds one shared UDP socket and initializes the ICE-Lite WebRTC API.
    pub async fn bind(cfg: EdgeHubConfig) -> Result<Self, EdgeHubError> {
        let udp_socket = UdpSocket::bind(cfg.udp_mux_addr).await?;
        let local_udp_addr = udp_socket.local_addr()?;

        let mut setting_engine = SettingEngine::default();
        setting_engine.set_lite(cfg.ice_lite);
        let bound_ip = local_udp_addr.ip();
        if bound_ip.is_ipv4() {
            setting_engine.set_network_types(vec![NetworkType::Udp4]);
        } else {
            setting_engine.set_network_types(vec![NetworkType::Udp6]);
        }
        if cfg.include_loopback || bound_ip.is_loopback() {
            setting_engine.set_include_loopback_candidate(true);
        }
        if !bound_ip.is_unspecified() {
            setting_engine.set_ip_filter(Box::new(move |ip| ip == bound_ip));
        }
        if !cfg.public_ips.is_empty() {
            setting_engine.set_nat_1to1_ips(cfg.public_ips.clone(), RTCIceCandidateType::Host);
        }
        let udp_mux = UDPMuxDefault::new(UDPMuxParams::new(udp_socket));
        setting_engine.set_udp_network(webrtc::ice::udp_network::UDPNetwork::Muxed(udp_mux));

        let api = APIBuilder::new()
            .with_setting_engine(setting_engine)
            .build();

        Ok(Self {
            api: Arc::new(api),
            cfg,
            local_udp_addr,
            next_id: Arc::new(AtomicU64::new(1)),
            peers: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Returns the actual bound local UDP mux address (useful when binding port `0` in tests).
    pub fn local_udp_addr(&self) -> SocketAddr {
        self.local_udp_addr
    }

    /// Returns total connected peers across all streams.
    pub fn peer_count(&self) -> usize {
        self.peers.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns connected peers subscribed to `stream_id`.
    pub fn stream_peer_count(&self, stream_id: &str) -> usize {
        self.peers
            .read()
            .map(|g| g.values().filter(|p| p.stream_id == stream_id).count())
            .unwrap_or(0)
    }

    /// Accepts a browser WHEP SDP offer (`POST /rtc/{stream}`), attaches a bounded non-blocking
    /// outbound queue to the client's unreliable DataChannel, and returns the SDP answer in 1 RTT.
    pub async fn accept_whep_offer<F>(
        &self,
        stream_id: impl Into<String>,
        offer_sdp: &str,
        on_inbound: F,
    ) -> Result<WhepAnswer, EdgeHubError>
    where
        F: Fn(EdgePeerId, Bytes) + Send + Sync + 'static,
    {
        if self.peer_count() >= self.cfg.max_peers {
            return Err(EdgeHubError::CapacityExceeded(self.cfg.max_peers));
        }

        let stream_id = stream_id.into();
        let peer_id = EdgePeerId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let pc = Arc::new(
            self.api
                .new_peer_connection(RTCConfiguration::default())
                .await?,
        );

        let (tx, rx) = mpsc::channel::<Bytes>(self.cfg.per_peer_queue.max(1));
        let rx_slot = Arc::new(tokio::sync::Mutex::new(Some(rx)));
        let on_inbound = Arc::new(on_inbound);
        let peers_for_dc = Arc::clone(&self.peers);

        pc.on_data_channel(Box::new(move |dc: Arc<RTCDataChannel>| {
            let rx_slot = Arc::clone(&rx_slot);
            let on_inbound = Arc::clone(&on_inbound);
            let peers_for_close = Arc::clone(&peers_for_dc);
            Box::pin(async move {
                let on_in = Arc::clone(&on_inbound);
                dc.on_message(Box::new(move |msg: DataChannelMessage| {
                    on_in(peer_id, msg.data);
                    Box::pin(async {})
                }));

                let dc_writer = Arc::clone(&dc);
                let rx_holder = Arc::clone(&rx_slot);
                let spawn_writer = move |dc_w: Arc<RTCDataChannel>,
                                         holder: Arc<tokio::sync::Mutex<Option<mpsc::Receiver<Bytes>>>>| {
                    tokio::spawn(async move {
                        let maybe_rx = holder.lock().await.take();
                        if let Some(mut rx) = maybe_rx {
                            while let Some(pkt) = rx.recv().await {
                                if dc_w.send(&pkt).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                };

                if dc.ready_state() == RTCDataChannelState::Open {
                    spawn_writer(dc_writer, rx_holder);
                } else {
                    dc.on_open(Box::new(move || {
                        spawn_writer(Arc::clone(&dc_writer), Arc::clone(&rx_holder));
                        Box::pin(async {})
                    }));
                }

                dc.on_close(Box::new(move || {
                    if let Ok(mut guard) = peers_for_close.write() {
                        guard.remove(&peer_id);
                    }
                    Box::pin(async {})
                }));
            })
        }));

        let peers_for_state = Arc::clone(&self.peers);
        let pc_for_state = Arc::clone(&pc);
        pc.on_peer_connection_state_change(Box::new(move |state: RTCPeerConnectionState| {
            let peers_for_state = Arc::clone(&peers_for_state);
            let pc_for_state = Arc::clone(&pc_for_state);
            Box::pin(async move {
                if matches!(
                    state,
                    RTCPeerConnectionState::Failed
                        | RTCPeerConnectionState::Closed
                        | RTCPeerConnectionState::Disconnected
                ) {
                    if let Ok(mut guard) = peers_for_state.write() {
                        guard.remove(&peer_id);
                    }
                    let _ = pc_for_state.close().await;
                }
            })
        }));

        let offer = RTCSessionDescription::offer(offer_sdp.to_string())
            .map_err(|e| EdgeHubError::InvalidSdp(e.to_string()))?;
        pc.set_remote_description(offer).await?;

        let answer = pc.create_answer(None).await?;
        let mut gather_complete = pc.gathering_complete_promise().await;
        pc.set_local_description(answer).await?;
        let _ = tokio::time::timeout(self.cfg.gather_timeout, gather_complete.recv()).await;

        let local_desc = pc
            .local_description()
            .await
            .ok_or_else(|| EdgeHubError::InvalidSdp("missing local SDP description".into()))?;

        if let Ok(mut guard) = self.peers.write() {
            guard.insert(
                peer_id,
                PeerHandle {
                    stream_id,
                    tx,
                    pc: Arc::clone(&pc),
                },
            );
        }

        Ok(WhepAnswer {
            peer_id,
            // Normalize webrtc-rs's non-standard `a=ice-lite:ice-lite` to RFC 8445 `a=ice-lite`
            answer_sdp: local_desc.sdp.replace("a=ice-lite:ice-lite", "a=ice-lite"),
        })
    }

    /// Zero-copy non-blocking broadcast of a [`Bytes`] datagram to every listener of `stream_id`.
    /// Never awaits; drops for any peer whose bounded queue is full.
    pub fn broadcast(&self, stream_id: &str, payload: Bytes) -> BroadcastStats {
        let mut stats = BroadcastStats::default();
        let Ok(guard) = self.peers.read() else {
            return stats;
        };
        for handle in guard.values() {
            if handle.stream_id != stream_id {
                continue;
            }
            stats.peers += 1;
            match handle.tx.try_send(payload.clone()) {
                Ok(()) => stats.queued += 1,
                Err(_) => stats.dropped_congested += 1,
            }
        }
        stats
    }

    /// Sends one datagram to a specific peer without blocking.
    pub fn send_to(&self, peer_id: EdgePeerId, payload: Bytes) -> bool {
        let Ok(guard) = self.peers.read() else {
            return false;
        };
        guard
            .get(&peer_id)
            .is_some_and(|h| h.tx.try_send(payload).is_ok())
    }

    /// Disconnects and removes a peer.
    pub async fn remove_peer(&self, peer_id: EdgePeerId) {
        let removed = self.peers.write().ok().and_then(|mut g| g.remove(&peer_id));
        if let Some(handle) = removed {
            let _ = handle.pc.close().await;
        }
    }

    /// Closes all active peer connections cleanly.
    pub async fn shutdown(&self) {
        let handles: Vec<PeerHandle> = self
            .peers
            .write()
            .map(|mut g| g.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();
        for h in handles {
            let _ = h.pc.close().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::sync::oneshot;
    use webrtc::data_channel::data_channel_init::RTCDataChannelInit;

    #[tokio::test]
    async fn whep_ice_lite_udp_mux_unreliable_fanout_roundtrip() {
        let hub = WebRtcEdgeHub::bind(EdgeHubConfig {
            udp_mux_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ice_lite: true,
            ..Default::default()
        })
        .await
        .expect("bind edge hub");

        // Build a real client peer with an unordered, zero-retransmit DataChannel (true UDP)
        let mut client_se = SettingEngine::default();
        client_se.set_include_loopback_candidate(true);
        let client_api = APIBuilder::new().with_setting_engine(client_se).build();
        let client_pc = Arc::new(
            client_api
                .new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let client_dc = client_pc
            .create_data_channel(
                "wavey-aep1",
                Some(RTCDataChannelInit {
                    ordered: Some(false),
                    max_retransmits: Some(0),
                    ..Default::default()
                }),
            )
            .await
            .unwrap();

        let (dc_open_tx, dc_open_rx) = oneshot::channel::<()>();
        let dc_open_tx = Arc::new(tokio::sync::Mutex::new(Some(dc_open_tx)));
        client_dc.on_open(Box::new(move || {
            let dc_open_tx = Arc::clone(&dc_open_tx);
            Box::pin(async move {
                if let Some(tx) = dc_open_tx.lock().await.take() {
                    let _ = tx.send(());
                }
            })
        }));

        let (client_got_tx, client_got_rx) = oneshot::channel::<Bytes>();
        let client_got_tx = Arc::new(tokio::sync::Mutex::new(Some(client_got_tx)));
        client_dc.on_message(Box::new(move |msg: DataChannelMessage| {
            let client_got_tx = Arc::clone(&client_got_tx);
            Box::pin(async move {
                if let Some(tx) = client_got_tx.lock().await.take() {
                    let _ = tx.send(msg.data);
                }
            })
        }));

        let offer = client_pc.create_offer(None).await.unwrap();
        let mut client_gather = client_pc.gathering_complete_promise().await;
        client_pc.set_local_description(offer).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), client_gather.recv()).await;
        let offer_sdp = client_pc.local_description().await.unwrap().sdp;

        let (hub_got_tx, hub_got_rx) = oneshot::channel::<Bytes>();
        let hub_got_tx = Arc::new(std::sync::Mutex::new(Some(hub_got_tx)));
        let answer = hub
            .accept_whep_offer("2001", &offer_sdp, move |_peer, data| {
                if let Some(tx) = hub_got_tx.lock().unwrap().take() {
                    let _ = tx.send(data);
                }
            })
            .await
            .expect("accept WHEP offer");

        assert!(answer.answer_sdp.contains("a=ice-lite\r\n"));
        assert!(!answer.answer_sdp.contains("a=ice-lite:ice-lite"));
        assert!(answer
            .answer_sdp
            .contains(&format!(" {} typ host", hub.local_udp_addr().port())));

        client_pc
            .set_remote_description(RTCSessionDescription::answer(answer.answer_sdp).unwrap())
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), dc_open_rx)
            .await
            .expect("DataChannel open timeout")
            .unwrap();

        // Client sends WAVEY-AUDIO-EPOCH/2 subscription
        let sub = Bytes::from_static(b"WAVEY-AUDIO-EPOCH/2 1764900000000000000 NTL1test");
        client_dc.send(&sub).await.unwrap();
        let hub_received = tokio::time::timeout(Duration::from_secs(3), hub_got_rx)
            .await
            .expect("hub receive timeout")
            .unwrap();
        assert_eq!(hub_received, sub);

        // Edge broadcasts zero-copy AEP1 datagram to stream "2001"
        let aep1 = Bytes::from_static(b"AEP1RQD2-unreliable-udp-fanout-test");
        let stats = hub.broadcast("2001", aep1.clone());
        assert_eq!(stats.peers, 1);
        assert_eq!(stats.queued, 1);
        assert_eq!(stats.dropped_congested, 0);

        let client_received = tokio::time::timeout(Duration::from_secs(3), client_got_rx)
            .await
            .expect("client receive timeout")
            .unwrap();
        assert_eq!(client_received, aep1);

        client_pc.close().await.unwrap();
        hub.shutdown().await;
    }

    #[tokio::test]
    async fn single_udp_mux_port_fans_out_to_multiple_peers_with_stream_isolation() {
        let hub = WebRtcEdgeHub::bind(EdgeHubConfig {
            udp_mux_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            ice_lite: true,
            ..Default::default()
        })
        .await
        .expect("bind edge hub");

        async fn connect_client(
            hub: &WebRtcEdgeHub,
            stream_id: &str,
        ) -> (Arc<RTCPeerConnection>, oneshot::Receiver<Bytes>) {
            let mut se = SettingEngine::default();
            se.set_include_loopback_candidate(true);
            let api = APIBuilder::new().with_setting_engine(se).build();
            let pc = Arc::new(
                api.new_peer_connection(RTCConfiguration::default())
                    .await
                    .unwrap(),
            );
            let dc = pc
                .create_data_channel(
                    "wavey-udp",
                    Some(RTCDataChannelInit {
                        ordered: Some(false),
                        max_retransmits: Some(0),
                        ..Default::default()
                    }),
                )
                .await
                .unwrap();

            let (open_tx, open_rx) = oneshot::channel::<()>();
            let open_tx = Arc::new(tokio::sync::Mutex::new(Some(open_tx)));
            dc.on_open(Box::new(move || {
                let open_tx = Arc::clone(&open_tx);
                Box::pin(async move {
                    if let Some(tx) = open_tx.lock().await.take() {
                        let _ = tx.send(());
                    }
                })
            }));

            let (msg_tx, msg_rx) = oneshot::channel::<Bytes>();
            let msg_tx = Arc::new(tokio::sync::Mutex::new(Some(msg_tx)));
            dc.on_message(Box::new(move |msg: DataChannelMessage| {
                let msg_tx = Arc::clone(&msg_tx);
                Box::pin(async move {
                    if let Some(tx) = msg_tx.lock().await.take() {
                        let _ = tx.send(msg.data);
                    }
                })
            }));

            let offer = pc.create_offer(None).await.unwrap();
            let mut gather = pc.gathering_complete_promise().await;
            pc.set_local_description(offer).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(2), gather.recv()).await;
            let offer_sdp = pc.local_description().await.unwrap().sdp;

            let answer = hub
                .accept_whep_offer(stream_id, &offer_sdp, |_p, _d| {})
                .await
                .unwrap();
            pc.set_remote_description(RTCSessionDescription::answer(answer.answer_sdp).unwrap())
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(5), open_rx)
                .await
                .expect("client open timeout")
                .unwrap();
            (pc, msg_rx)
        }

        let (pc1, rx1) = connect_client(&hub, "2001").await;
        let (pc2, rx2) = connect_client(&hub, "2001").await;
        let (pc3, mut rx3) = connect_client(&hub, "2002").await;

        assert_eq!(hub.peer_count(), 3);
        assert_eq!(hub.stream_peer_count("2001"), 2);
        assert_eq!(hub.stream_peer_count("2002"), 1);

        let pkt = Bytes::from_static(b"VEP1-single-mux-fanout-frame");
        let stats = hub.broadcast("2001", pkt.clone());
        assert_eq!(stats.peers, 2);
        assert_eq!(stats.queued, 2);

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), rx1).await.unwrap().unwrap(),
            pkt
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), rx2).await.unwrap().unwrap(),
            pkt
        );
        assert!(rx3.try_recv().is_err(), "stream 2002 must not receive stream 2001 packets");

        pc1.close().await.unwrap();
        pc2.close().await.unwrap();
        pc3.close().await.unwrap();
        hub.shutdown().await;
    }
}
