#![warn(missing_docs)]
#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

#[cfg(all(feature = "edge-hub", not(target_arch = "wasm32")))]
pub mod edge_hub;
mod error;
#[cfg(feature = "ggrs")]
mod ggrs_socket;
mod webrtc_socket;

pub use async_trait;
#[cfg(all(feature = "edge-hub", not(target_arch = "wasm32")))]
pub use edge_hub::{BroadcastStats, EdgeHubConfig, EdgeHubError, EdgePeerId, WebRtcEdgeHub, WhepAnswer};
pub use error::{Error, SignalingError};
pub use matchbox_protocol::PeerId;
pub use webrtc_socket::{
    ChannelConfig, MessageLoopFuture, Packet, PeerEvent, PeerRequest, PeerSignal, PeerState,
    RtcIceServerConfig, Signaller, SignallerBuilder, WebRtcChannel, WebRtcSocket,
    WebRtcSocketBuilder, error::ChannelError,
};
