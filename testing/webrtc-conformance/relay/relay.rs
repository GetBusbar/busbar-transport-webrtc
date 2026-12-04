// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The browser fixture uses the streaming companion for SDP, caller admission, media and
//! session lifetime. Its data channel carries SCTP messages in both directions, without
//! applying a provider's text-event dialect. Only the far browser produces an echo.

use busbar_plane_streams::{plane::Session, Streaming};
use busbar_plugin_sdk::fail::refused::R_INVALID;
use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::plane as p;
use busbar_plugin_sdk::typed::plane::{
    Answer, Answers, Body, Out, Piece, Plane, Req, Res, Sink, Target,
};
use busbar_plugin_sdk::typed::{Ctx, Describe, Endpoints, Fail, Plugin};

struct Relay(Streaming);

impl Plugin for Relay {
    const SCHEMA: &'static str = Streaming::SCHEMA;

    fn open(cx: Ctx<'static>, settings: &[u8]) -> Res<Self> {
        Streaming::open(cx, settings).map(Self)
    }

    async fn opened(self, cx: Ctx<'static>) -> Res<Self> {
        self.0.opened(cx).await.map(Self)
    }

    fn check(cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Res {
        Streaming::check(cx, settings, ends)
    }

    fn describe(d: &mut Describe<'_>) {
        Streaming::describe(d);
    }
}

struct Call {
    signaling: Session,
    // The fixture negotiates one data channel. A stream id is local to its leg.
    channels: [Channel; 2],
}

#[derive(Default)]
struct Channel {
    address: Option<(u32, u64)>,
    received: usize,
    submitted: usize,
    pending: Vec<(u32, Vec<u8>)>,
    pending_bytes: usize,
}

fn invalid(reason: &'static str) -> Fail {
    Fail::refused_because(R_INVALID, reason)
}

impl Call {
    /// Preserve the kind, FIN and payload of every channel piece, including empty messages.
    /// Media and session control still go through Streaming. The two RTC exchange ids are
    /// those selected by its SDP door (1 accepted, 0 mirrored).
    fn relay(&mut self, cx: Ctx<'_>, piece: Piece<'_>, out: &mut Out<'_, '_>) -> Res<bool> {
        let side: usize = match (piece.from, piece.exchange) {
            (p::FROM_CLIENT, 1) => 1,
            (p::FROM_UPSTREAM, 0) => 0,
            _ => return Ok(false),
        };
        if piece.flags & (p::P_END | p::P_ERROR) != 0 {
            cx.services().log(
                level::INFO,
                &format!(
                    "RTC fixture leg {side} ended: flags={}, channel pieces received={}",
                    piece.flags, self.channels[side].received
                ),
            );
            if piece.flags == p::P_END
                && self.channels[side]
                    .address
                    .is_some_and(|(_, id)| piece.bytes == id.to_le_bytes())
            {
                // The SDP request already received its 201. FINISH closes the held legs;
                // Streaming::end still settles the session's final usage.
                out.finish()?;
                return Ok(true);
            }
        }
        if piece.flags & (p::P_HEAD | p::P_TEXT | p::P_BINARY) == 0 {
            return Ok(false);
        }
        let (prefix, bytes) = piece
            .bytes
            .split_at_checked(8)
            .ok_or_else(|| invalid("RTC piece has no stream id"))?;
        let stream = u64::from_le_bytes(prefix.try_into().expect("eight-byte prefix"));

        if piece.flags & p::P_HEAD != 0 {
            let Some(Ok(Answer::StreamKind {
                kind: p::SK_CHANNEL,
                line,
                ..
            })) = Answers::new(bytes).next()
            else {
                return Ok(false);
            };
            if self.channels[1 - side]
                .address
                .is_some_and(|(peer_line, _)| peer_line != line)
            {
                return Err(invalid("the far data channel has a different line"));
            }
            let channel = &mut self.channels[side];
            cx.services().log(level::INFO, &format!("RTC fixture leg {side} channel head: line={line}, stream={stream}, queued pieces={}", channel.pending.len()));
            if channel
                .address
                .is_some_and(|address| address != (line, stream))
            {
                return Err(invalid("the fixture requires one data channel per leg"));
            }
            channel.address = Some((line, stream));
            for (flags, frame) in channel.pending.drain(..) {
                out.ex_msg(piece.exchange, flags, stream, &frame)?;
                channel.submitted += 1;
            }
            channel.pending_bytes = 0;
            return Ok(false); // Signaling also observes the stream head.
        }

        if !self.channels[side]
            .address
            .is_some_and(|(_, id)| id == stream)
        {
            return Ok(false);
        }
        let mut flags = match piece.flags & (p::P_TEXT | p::P_BINARY) {
            p::P_TEXT => p::MSG_TEXT,
            p::P_BINARY => p::MSG_BINARY,
            _ => return Err(invalid("RTC channel piece has conflicting message kinds")),
        };
        if piece.flags & p::P_FIN != 0 {
            flags |= p::MSG_FIN;
        }
        self.channels[side].received += 1;
        let first = self.channels[side].received == 1;
        let peer = &mut self.channels[1 - side];
        if first {
            cx.services().log(level::INFO, &format!("RTC fixture leg {side} received first channel piece: stream={stream}, bytes={}, peer={:?}", bytes.len(), peer.address));
        }
        if let Some((_, id)) = peer.address {
            out.ex_msg(1 - piece.exchange, flags, id, bytes)?;
            peer.submitted += 1;
            // The binary message ends the browser's burst in each direction.
            if flags & p::MSG_BINARY != 0 {
                cx.services().log(level::INFO, &format!("RTC fixture submitted binary from leg {side}: pieces={}, bytes={}, fin={}", peer.submitted, bytes.len(), flags & p::MSG_FIN != 0));
            }
        } else {
            // The browser can send its burst before the mirrored channel's head arrives.
            // Bound buffering and fail visibly if the peer never opens.
            if peer.pending.len() >= 128 || bytes.len() > (1024 * 1024) - peer.pending_bytes {
                return Err(invalid(
                    "mirrored data channel did not open within the fixture buffer",
                ));
            }
            peer.pending.push((flags, bytes.to_vec()));
            peer.pending_bytes += bytes.len();
        }
        Ok(true)
    }
}

impl Plane for Relay {
    type Session = Call;
    const METHODS: u64 = Streaming::METHODS;

    fn request(
        &self,
        cx: Ctx<'_>,
        req: &Req<'_>,
        body: Body<'_>,
        out: &mut Out<'_, '_>,
    ) -> Res<Call> {
        if req.route() != busbar_plane_streams::door::Door::Sdp.route() {
            return Err(invalid("the RTC fixture serves only the SDP door"));
        }
        Ok(Call {
            signaling: self.0.request(cx, req, body, out)?,
            channels: Default::default(),
        })
    }

    fn upstream(
        &self,
        cx: Ctx<'_>,
        call: &mut Call,
        target: &Target<'_>,
        out: &mut Out<'_, '_>,
    ) -> Res {
        self.0.upstream(cx, &mut call.signaling, target, out)
    }

    fn piece(&self, cx: Ctx<'_>, call: &mut Call, piece: Piece<'_>, out: &mut Out<'_, '_>) -> Res {
        if !call.relay(cx, piece, out)? {
            self.0.piece(cx, &mut call.signaling, piece, out)?;
        }
        Ok(())
    }

    fn end(&self, cx: Ctx<'_>, call: Call, out: &mut Out<'_, '_>) -> Res {
        self.0.end(cx, call.signaling, out)
    }

    fn render(
        &self,
        cx: Ctx<'_>,
        req: &Req<'_>,
        what: u32,
        arg: &[u8],
        out: &mut Out<'_, '_>,
    ) -> Res {
        self.0.render(cx, req, what, arg, out)
    }
}

busbar_plugin_sdk::typed_plugin!(Plane, Relay, former_names: "rtc-relay", name: "webrtc-conformance-relay");
busbar_plugin_sdk::export!(PLUGIN);
