// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE ASSOCIATION'S FRAMING: the media stack (ICE, SRTP, SCTP) over the host's datagram port and
//! secure layer, with no ABI type in it ([`crate::door`] lowers it onto the transport kind's table).

use core::net::SocketAddr;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use foldhash::{HashMap, HashMapExt as _, HashSet, HashSetExt as _};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::ChannelId;
use str0m::format::Codec;
use str0m::media::{Direction, Frequency, MediaKind, MediaTime, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, IceCreds, Input, Output, Rtc};

use crate::cold;
use crate::crypto::wipe_all;
use crate::secure::{SecureString, SecureVec};
use crate::shim;
use crate::stun::{self, Check};

/// The stream this end's own session description is yielded on.
pub const DESCRIPTION: u64 = 0;
/// The first media stream: media line `n` (in the order it appeared) is `MEDIA_BASE + n`.
pub const MEDIA_BASE: u64 = 1 << 32;

/// The registry codes of the protection profiles this framer admits (RFC 7714 §14.2).
pub const PROFILE_AEAD_AES_128_GCM: u32 = 0x0007;
/// `SRTP_AEAD_AES_256_GCM`.
pub const PROFILE_AEAD_AES_256_GCM: u32 = 0x0008;

/// The most messages held for one channel (not yet open, or with no room in the stack).
const MAX_HELD: usize = 256;
/// The most routes, and the most data pieces, queued for the host at once: past it a route is
/// dropped (a datagram network loses them anyway); an output overflow that cannot report a
/// stream failure ends the association.
pub(crate) const MAX_QUEUED: usize = MAX_HELD * 4;
/// Payloads leave one slot within the output cap for a stream failure notification.
const MAX_QUEUED_PAYLOADS: usize = MAX_QUEUED - 1;

/// The most outputs one drain takes from the media stack before it yields to the host.
const MAX_DRAIN_OUTPUTS: usize = 10_000;

/// How long ICE may stay "disconnected" before its path counts as failed and the association ends
/// (the media stack has no "failed" state of its own: a disconnected agent may come back as it
/// checks pairs again). Browsers fail a connection after the same 30 seconds without a working
/// pair.
const ICE_FAILED_AFTER: Duration = Duration::from_secs(30);
/// The most nominating checks awaiting their answer.
const MAX_NOMINATING: usize = 64;
/// The most candidates read from the far end's description: the rendezvous terms stay small enough
/// to fit a host's frame buffer whole.
const MAX_CANDIDATES: usize = 32;
/// The largest message a channel carries: the media stack's send buffer (its default), which a
/// larger message could never enter.
pub const MAX_MESSAGE: usize = 128 * 1024;
/// Why an empty channel message fails its stream: the media stack cannot send one (its SCTP writes
/// no chunk for it, yet spends the ordered stream's next sequence number, wedging the channel).
const EMPTY_REFUSED: &str = "an empty message, which the media stack cannot send";
/// A channel's held messages at which its stream is FULL (the host emits nothing more on it until
/// its writable piece) ...
const HIGH_WATER: usize = 64;
/// ... and at or below which a full stream is writable again.
const LOW_WATER: usize = 16;

/// Which end of the association this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Answers the far end's offer (ICE-lite).
    Accept,
    /// Offers (full ICE, controlling).
    Dial,
}

/// The lane a datagram travels on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    /// As the port carried it.
    Clear,
    /// Plaintext of the host's secure layer.
    Secured,
}

/// One datagram for the host to send.
#[derive(Clone, PartialEq, Eq)]
pub struct Route {
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Its path.
    pub path: u32,
    /// Its lane.
    pub lane: Lane,
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Route")
            .field("len", &self.bytes.len())
            .field("path", &self.path)
            .field("lane", &self.lane)
            .finish()
    }
}

/// One piece for the layer above.
#[derive(Clone, PartialEq, Eq)]
pub struct Piece {
    /// The stream.
    pub stream: u64,
    /// The bytes.
    pub bytes: Vec<u8>,
    /// A field block (a stream's head).
    pub fields: bool,
    /// The message was text.
    pub text: bool,
    /// The stream ENDS here (its data channel closed): the door states it as its own empty piece
    /// with `PIECE_END`. An empty piece without it is an empty message, never the end.
    pub end: bool,
    /// The stream FAILED here, alone; the bytes are the reason (never secret material).
    pub failed: bool,
    /// The stream is WRITABLE again after it was full: an empty piece, alone.
    pub writable: bool,
}

impl Piece {
    /// Consume this piece while retaining wiping ownership of its payload.
    ///
    /// Session descriptions contain ICE credentials. Keep the returned owner alive across
    /// borrowed crossings, or transfer it into another owner that wipes on release.
    #[cfg(test)]
    pub fn into_bytes(mut self) -> SecureVec {
        SecureVec::from(std::mem::take(&mut self.bytes))
    }
}

impl Drop for Piece {
    fn drop(&mut self) {
        if self.stream == DESCRIPTION {
            wipe_all(&mut self.bytes);
        }
    }
}

impl std::fmt::Debug for Piece {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("Piece");
        d.field("stream", &self.stream);
        if self.stream == DESCRIPTION {
            d.field("bytes", &"<redacted session description>");
        } else {
            d.field("bytes", &self.bytes);
        }
        d.field("fields", &self.fields)
            .field("text", &self.text)
            .field("end", &self.end)
            .field("failed", &self.failed)
            .field("writable", &self.writable)
            .finish()
    }
}

/// A path request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    /// Bind this path.
    Bind(u32),
    /// Move from the first (bound) path to the second.
    Rebind(u32, u32),
}

/// What the host's secure layer runs under.
#[derive(Clone, PartialEq, Eq)]
pub struct Terms {
    /// This end opens the handshake.
    pub initiates: bool,
    /// The user name the far end's checks carry first (ours).
    pub local_user: SecureString,
    /// Our secret.
    pub local_secret: SecureString,
    /// The far end's user name.
    pub remote_user: SecureString,
    /// The far end's secret.
    pub remote_secret: SecureString,
    /// The far end's certificate fingerprint.
    pub peer_fingerprint: [u8; 32],
    /// The far end's datagram candidates, `ip:port` each.
    pub candidates: Candidates,
}

impl std::fmt::Debug for Terms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Terms")
            .field("initiates", &self.initiates)
            .field("local_user", &self.local_user.as_str())
            .field("local_secret", &"<redacted>")
            .field("remote_user", &self.remote_user.as_str())
            .field("remote_secret", &"<redacted>")
            .field("peer_fingerprint", &self.peer_fingerprint)
            .field("candidates", &self.candidates)
            .finish()
    }
}

/// The far end's datagram candidates, at most [`MAX_CANDIDATES`], in its description's order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Candidates {
    addrs: [SocketAddr; MAX_CANDIDATES],
    len: usize,
}

impl Default for Candidates {
    fn default() -> Self {
        Candidates {
            addrs: [SocketAddr::V4(core::net::SocketAddrV4::new(
                core::net::Ipv4Addr::UNSPECIFIED,
                0,
            )); MAX_CANDIDATES],
            len: 0,
        }
    }
}

impl Candidates {
    /// Add `addr`, while there is room (past [`MAX_CANDIDATES`] it is dropped).
    pub fn push(&mut self, addr: SocketAddr) {
        if let Some(slot) = self.addrs.get_mut(self.len) {
            *slot = addr;
            self.len += 1;
        }
    }
}

impl std::ops::Deref for Candidates {
    type Target = [SocketAddr];
    fn deref(&self) -> &[SocketAddr] {
        &self.addrs[..self.len]
    }
}

impl std::fmt::Debug for Candidates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// What a dialling framing offers: its channels' labels and whether it carries audio.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opening {
    /// The data channels, by label, in stream order (stream `1 + i`).
    pub channels: Vec<String>,
    /// One audio line (Opus, sent and received).
    pub audio: bool,
}

/// Why a framing failed. Never secret material. Fixed words are borrowed; only a failure that states a
/// value (the media stack's error, a stream number) owns its text, built once as it fails.
pub type Failed = Cow<'static, str>;

/// The room core's certificate fingerprint takes in SDP form at its longest: `sha-512`, a space and 64
/// colon-joined octets.
const FINGERPRINT_ROOM: usize = 8 + 64 * 3;

/// Core's DTLS certificate fingerprint, SDP form, held in place: copied once as the association
/// begins, with no allocation.
struct Fingerprint {
    bytes: [u8; FINGERPRINT_ROOM],
    len: usize,
}

impl Fingerprint {
    /// `text` held, or `None` when it is longer than any SDP fingerprint.
    fn new(text: &str) -> Option<Self> {
        let mut bytes = [0_u8; FINGERPRINT_ROOM];
        bytes
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        Some(Fingerprint {
            bytes,
            len: text.len(),
        })
    }

    /// The fingerprint text (always the whole of what `new` took: it was a `str`).
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }
}

/// The room a host-candidate line takes in a description (an IPv6 address at its longest).
const CANDIDATE_LINE_CAPACITY: usize = 96;

/// How many finished payload buffers a framing keeps for reuse.
const SPARE_BUFFERS: usize = 16;

/// One association's framing.
pub struct Framing {
    side: Side,
    rtc: Rtc,
    /// The description pair settled: the media stack's handshake slot takes the relay.
    settled: bool,
    /// What the framer owes its shim and could not hand it yet (the description pair is not
    /// settled): keying, then "connected". Zeroed on drop.
    relay: VecDeque<SecureVec>,
    told_connected: bool,
    /// The buffer an opened plaintext is relayed in, reused (zeroed between uses).
    opened_buf: SecureVec,
    local: Option<SocketAddr>,
    local_creds: IceCreds,
    /// Core's DTLS certificate fingerprint, SDP form: the one this end's descriptions state.
    fingerprint: Fingerprint,
    /// The far end's check secret: the key its answers to this end's checks are signed under.
    remote_secret: Option<SecureString>,
    /// The far end's check user, from its last description (a restart must change it).
    remote_user: Option<SecureString>,
    /// The far end's certificate digest, from its first description (DTLS carries over a restart).
    peer_fingerprint: Option<[u8; 32]>,
    /// The kinds of the first offer's media lines, in order, each followed by a space (the streams
    /// core mirrors carry over a restart).
    media_kinds: String,
    /// The far end's signed check bytes are gathered here to be MACed, reused.
    stun_scratch: Vec<u8>,
    /// A dialling end's channels, by id, held from their creation until its offer is built.
    dialled_channels: Vec<ChannelId>,
    pending: Option<SdpPendingOffer>,
    described: bool,
    paths: HashMap<u32, SocketAddr>,
    addrs: HashMap<SocketAddr, u32>,
    bound: u32,
    verified: bool,
    keyed: bool,
    ice: IceConnectionState,
    /// Checks that nominate, by transaction id, and the path each travels.
    nominating: HashMap<[u8; 12], u32>,
    asked: Option<Request>,
    request: Option<Request>,
    terms: Option<Terms>,
    routes: VecDeque<Route>,
    pieces: VecDeque<Piece>,
    channels: HashMap<ChannelId, u64>,
    channel_by_stream: HashMap<u64, ChannelId>,
    held: HashMap<u64, VecDeque<(bool, Vec<u8>)>>,
    /// The streams a drain flushes, reused between drains.
    flush_order: Vec<u64>,
    /// Payload buffers the host has finished with, reused for the next held message or media frame.
    spare: Vec<Vec<u8>>,
    /// Streams answered FULL and not yet writable again.
    full: HashSet<u64>,
    /// SCTP stream ids (one per data channel) that failed alone.
    failed_sids: HashSet<u64>,
    next_channel: u64,
    /// Mixed offers must publish channel metadata before the host mirrors their opening.
    opening_channel_pending: bool,
    medias: HashMap<Mid, u64>,
    media_by_stream: HashMap<u64, Mid>,
    media_clock: HashMap<u64, u64>,
    next_timeout: Option<Instant>,
    /// The deadline the media stack itself last stated (before the clock clamps it).
    stack_timeout: Option<Instant>,
    /// The media stack was last drained until it waited, and has been handed nothing since: a
    /// drain would find nothing to collect (only the clock's duties remain, [`Self::idle`]).
    quiet: bool,
    /// When ICE went "disconnected" and has not come back; past [`ICE_FAILED_AFTER`] the path has
    /// failed and the association ends.
    disconnected_since: Option<Instant>,
    /// The clock the last call ran at: an event the media stack hands up is stamped with it.
    now: Option<Instant>,
    failed: Option<Failed>,
    ended: bool,
}

impl std::fmt::Debug for Framing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Framing")
            .field("side", &self.side)
            .field("bound", &self.bound)
            .field("verified", &self.verified)
            .field("keyed", &self.keyed)
            .finish_non_exhaustive()
    }
}

impl Drop for Framing {
    /// This framing's own copy of its check secret is cleared with it (the keying material it has
    /// not yet relayed is held zeroising).
    fn drop(&mut self) {
        drop(SecureString::from(std::mem::take(
            &mut self.local_creds.pass,
        )));
    }
}

/// One fingerprint octet: exactly two hex digits (RFC 4572 §5), never one digit or a sign.
fn hex_pair(s: &str) -> Option<u8> {
    let digits = s.as_bytes();
    if digits.len() != 2 {
        return None;
    }
    let high = (digits[0] as char).to_digit(16)?;
    let low = (digits[1] as char).to_digit(16)?;
    u8::try_from((high << 4) | low).ok()
}

/// A description's line values for `prefix` (`a=ice-ufrag:` and the like), in order.
fn values<'a>(description: &'a str, prefix: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    description
        .lines()
        .filter_map(move |l| l.trim_end_matches('\r').strip_prefix(prefix))
}

/// The kinds of a description's media lines (`audio`, `application`, ...), in order.
fn media_kinds(description: &str) -> impl Iterator<Item = &str> + '_ {
    values(description, "m=").map(|v| v.split_whitespace().next().unwrap_or(""))
}

/// Apply first-media transport overrides before handing the SDP to the pinned single-transport stack.
fn transport_description(description: &str) -> SecureString {
    let Some(at) = description.find("\nm=").map(|n| n + 1) else {
        return SecureString::from(description);
    };
    let (session, media) = description.split_at(at);
    let first_media = media.find("\nm=").map_or(media, |end| &media[..end]);
    let prefixes = ["a=ice-ufrag:", "a=ice-pwd:", "a=fingerprint:", "a=setup:"];
    let overridden = |line: &str| {
        prefixes
            .iter()
            .any(|prefix| line.starts_with(prefix) && values(first_media, prefix).next().is_some())
    };
    let capacity = session
        .lines()
        .filter(|line| !overridden(line))
        .chain(first_media.lines().filter(|line| overridden(line)))
        .map(|line| line.len() + 2)
        .sum::<usize>()
        + media.len();
    let mut normalized = SecureString::with_capacity(capacity);
    for line in session.lines().filter(|line| !overridden(line)) {
        normalized.push_str(line);
        normalized.push_str("\r\n");
    }
    for line in first_media.lines().filter(|line| overridden(line)) {
        normalized.push_str(line.trim_end_matches('\r'));
        normalized.push_str("\r\n");
    }
    normalized.push_str(media);
    normalized
}

/// The far end's half of the terms: check user, check secret, certificate fingerprint, candidates.
type Remote = (SecureString, SecureString, [u8; 32], Candidates);

/// The terms a description pair settles, read from the far end's description text.
fn read_remote(description: &str) -> Result<Remote, Failed> {
    let user = SecureString::from(
        values(description, "a=ice-ufrag:")
            .next()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or("the far end's description has no check user")?,
    );
    let secret = SecureString::from(
        values(description, "a=ice-pwd:")
            .next()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or("the far end's description has no check secret")?,
    );
    let print = values(description, "a=fingerprint:")
        .find_map(|v| {
            let (alg, hex) = v.trim().split_once(' ')?;
            alg.eq_ignore_ascii_case("sha-256").then_some(hex)
        })
        .ok_or("the far end's description has no sha-256 fingerprint")?;
    let mut fingerprint = [0u8; 32];
    let mut octets = 0usize;
    for part in print.split(':') {
        let octet = hex_pair(part).ok_or("a malformed fingerprint")?;
        if let Some(slot) = fingerprint.get_mut(octets) {
            *slot = octet;
        }
        octets += 1;
    }
    if octets != fingerprint.len() {
        return Err("a fingerprint that is not 32 bytes".into());
    }
    let mut candidates = Candidates::default();
    let found = values(description, "a=candidate:")
        .filter_map(|v| {
            let mut f = v.split_whitespace();
            let proto = f.nth(2)?;
            let ip = f.nth(1)?;
            let port = f.next()?;
            if !proto.eq_ignore_ascii_case("udp") {
                return None;
            }
            let mut joined = [0u8; 128];
            let mut cursor = &mut joined[..];
            let written = std::io::Write::write_fmt(&mut cursor, format_args!("{ip}:{port}"))
                .ok()
                .map(|()| 128 - cursor.len());
            written
                .and_then(|n| std::str::from_utf8(&joined[..n]).ok())
                .and_then(|text| text.parse::<SocketAddr>().ok())
                .or_else(|| {
                    let ip: core::net::IpAddr = ip.parse().ok()?;
                    Some(SocketAddr::new(ip, port.parse().ok()?))
                })
        })
        .take(MAX_CANDIDATES);
    for addr in found {
        candidates.push(addr);
    }
    Ok((user, secret, fingerprint, candidates))
}

/// Whether this end opens the handshake. The media stack takes the role opposite the far end's
/// `a=setup:` (an `actpass` or absent one leaves this end passive), so this end initiates exactly
/// when the far end said `passive`, read as the media stack reads it: the first value that is
/// exactly one of its lower-case words (it skips any other spelling, and the host must agree with
/// the role it takes).
fn initiates(description: &str) -> bool {
    values(description, "a=setup:")
        .map(str::trim)
        .find(|v| matches!(*v, "actpass" | "active" | "passive"))
        == Some("passive")
}

/// A fresh check credential: `n` random bytes as lower-case hex (RFC 8445 §5.3: the user at least
/// 24 bits, the secret at least 128).
fn credential(n: usize) -> Result<SecureString, Failed> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes: [u8; 32] = crate::crypto::random().ok_or("the host has no randomness")?;
    let mut out = SecureString::with_capacity(2 * n);
    for b in &bytes[..n] {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    crate::crypto::wipe(&mut bytes);
    Ok(out)
}

/// How many 48 kHz samples an Opus packet spans, from its table-of-contents byte (RFC 6716 §3.1).
#[must_use]
pub fn opus_samples(packet: &[u8]) -> u64 {
    let Some(&toc) = packet.first() else {
        return 0;
    };
    let config = toc >> 3;

    let unit = match config {
        0..=11 => [4, 8, 16, 24][usize::from(config % 4)],
        12..=15 => [4, 8][usize::from(config % 2)],
        _ => [1, 2, 4, 8][usize::from(config % 4)],
    };
    let frames = match toc & 3 {
        0 => 1,
        1 | 2 => 2,
        _ => packet.get(1).map_or(0, |b| u64::from(b & 0x3f)),
    };
    120 * unit * frames
}

impl Framing {
    /// Begin a framing on `side`. `fingerprint` is core's DTLS certificate fingerprint in SDP form
    /// (`sha-256 AB:CD:...`): it is what this end's description states. `opening` is what a dialling end
    /// offers.
    pub fn begin(
        side: Side,
        fingerprint: &str,
        local: Option<SocketAddr>,
        opening: &Opening,
        now: Instant,
    ) -> Result<Self, Failed> {
        if crate::crypto::failed() {
            return Err("the host refused a media crypto operation".into());
        }
        let fingerprint = Fingerprint::new(fingerprint)
            .ok_or("core's certificate fingerprint is longer than any SDP fingerprint")?;
        // The media stack draws from the host and nothing else (`open` installed it; this is a no-op then).
        crate::crypto::install_fill();
        let local_creds = IceCreds {
            ufrag: credential(4)?.into_string(),
            pass: credential(16)?.into_string(),
        };
        let config = Rtc::builder().set_crypto_provider(Arc::new(crate::crypto::provider()));
        let mut config = shim::present(config)
            .set_local_ice_credentials(local_creds.clone())
            .set_ice_lite(side == Side::Accept)
            .clear_codecs()
            .enable_opus(true, false);
        config = config.set_stats_interval(None);
        let rtc = config.build(now);
        let mut f = Framing {
            side,
            rtc,
            settled: false,
            relay: VecDeque::new(),
            told_connected: false,
            opened_buf: SecureVec::new(),
            local: None,
            local_creds,
            fingerprint,
            remote_secret: None,
            remote_user: None,
            peer_fingerprint: None,
            media_kinds: String::new(),
            stun_scratch: Vec::new(),
            dialled_channels: Vec::new(),
            pending: None,
            described: false,
            paths: HashMap::new(),
            addrs: HashMap::new(),
            bound: 0,
            verified: false,
            keyed: false,
            ice: IceConnectionState::New,
            nominating: HashMap::new(),
            asked: None,
            request: None,
            terms: None,
            routes: VecDeque::new(),
            pieces: VecDeque::new(),
            channels: HashMap::new(),
            channel_by_stream: HashMap::new(),
            held: HashMap::new(),
            flush_order: Vec::new(),
            spare: Vec::new(),
            full: HashSet::new(),
            failed_sids: HashSet::new(),
            next_channel: 1,
            opening_channel_pending: false,
            medias: HashMap::new(),
            media_by_stream: HashMap::new(),
            media_clock: HashMap::new(),
            next_timeout: None,
            stack_timeout: None,
            quiet: false,
            disconnected_since: None,
            now: None,
            failed: None,
            ended: false,
        };
        f.check_crypto()?;
        if let Some(addr) = local {
            f.local(addr)?;
        }
        if side == Side::Dial {
            if opening.channels.is_empty() && !opening.audio {
                return Err("a dialling framing offers nothing".into());
            }
            let mut api = f.rtc.sdp_api();
            let mid = opening
                .audio
                .then(|| api.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None));
            for label in &opening.channels {
                f.dialled_channels.push(api.add_channel(label.clone()));
            }
            let applied = api.apply();
            f.check_crypto()?;
            let (offer, pending) = applied.ok_or("the offer could not be built")?;
            f.pending = Some(pending);
            f.describe(offer.to_sdp_string());
            if let Some(mid) = mid {
                let s = f.media(mid, 0);
                f.head(s, &[("kind", "audio"), ("codec", "opus")]);
            }
            let mut ids = std::mem::take(&mut f.dialled_channels);
            for id in ids.drain(..) {
                f.channel_stream(id);
            }
            f.dialled_channels = ids;
        }
        f.check_crypto()?;
        Ok(f)
    }

    fn describe(&mut self, description: String) {
        let description = self.stated(description);
        let bytes = self.with_candidate(description);
        self.described = true;
        self.push_piece(Piece {
            stream: DESCRIPTION,
            bytes,
            fields: false,
            text: true,
            end: false,
            failed: false,
            writable: false,
        });
    }

    /// `description` with every `a=fingerprint:` line replaced by core's certificate fingerprint: the
    /// media stack computed its own from the placeholder certificate, which no peer should ever see.
    /// Built in a wiping buffer sized first, since the description carries the check secret.
    fn stated(&self, description: String) -> String {
        let description = SecureString::from(description);
        let lines = description.matches("a=fingerprint:").count();
        let mut out = SecureString::with_capacity(
            description.len()
                + lines * (self.fingerprint.as_str().len() + "a=fingerprint:\r\n".len()),
        );
        for line in description.split_inclusive('\n') {
            if line.starts_with("a=fingerprint:") {
                out.push_str("a=fingerprint:");
                out.push_str(self.fingerprint.as_str());
                out.push_str("\r\n");
            } else {
                out.push_str(line);
            }
        }
        out.into_string()
    }

    /// A description with this end's one host candidate, when the host has told it its port, as
    /// the description piece's bytes, in a reused buffer sized first (no growth while the check
    /// secret is in it). The media stack's own text is wiped as it is dropped.
    fn with_candidate(&mut self, description: String) -> Vec<u8> {
        let description = SecureString::from(description);
        let local = self.local.filter(|_| !description.contains("a=candidate:"));
        let count = values(&description, "a=ice-pwd:").count();
        let mut out = self.buffer();
        out.reserve(description.len() + CANDIDATE_LINE_CAPACITY * count);
        for l in description.split_inclusive('\n') {
            out.extend_from_slice(l.as_bytes());
            if let Some(local) = local.filter(|_| l.starts_with("a=ice-pwd:")) {
                let _ = std::io::Write::write_fmt(
                    &mut out,
                    format_args!(
                        "a=candidate:1 1 udp 2130706431 {} {} typ host\r\n",
                        local.ip(),
                        local.port()
                    ),
                );
            }
        }
        out
    }

    /// The host port's own address: the one candidate this end advertises, once.
    pub fn local(&mut self, addr: SocketAddr) -> Result<(), Failed> {
        self.check_crypto()?;
        if self.local.is_some() {
            return Ok(());
        }
        let c = Candidate::host(addr, "udp").map_err(|_| {
            cold::text(format_args!(
                "the host port's address {addr} is no candidate the media stack takes"
            ))
        })?;
        self.quiet = false;
        self.rtc.add_local_candidate(c);
        self.check_crypto()?;
        self.local = Some(addr);
        Ok(())
    }

    /// Paths the host knows.
    pub fn paths(&mut self, paths: impl IntoIterator<Item = (u32, SocketAddr)>) {
        for (path, addr) in paths {
            self.point(path, addr);
        }
    }

    /// Path `path` is at `addr` (path `0` is none): an address it pointed at before, or a path
    /// `addr` belonged to before, is forgotten, so the two maps hold only what is current.
    fn point(&mut self, path: u32, addr: SocketAddr) {
        if path == 0 || self.failed.is_some() {
            return;
        }
        // The usual case, on every call: the host restates a path the maps already hold. The maps
        // are kept each other's inverse, so `addrs` maps `addr` back to `path` too: nothing moves.
        if self.paths.get(&path) == Some(&addr) {
            debug_assert_eq!(self.addrs.get(&addr), Some(&path));
            return;
        }
        if self.paths.len() >= MAX_QUEUED
            && !self.paths.contains_key(&path)
            && !self.addrs.contains_key(&addr)
        {
            self.fail("the association's path history reached its capacity".into());
            return;
        }
        if let Some(old) = self.paths.insert(path, addr) {
            if old != addr && self.addrs.get(&old) == Some(&path) {
                self.addrs.remove(&old);
            }
        }
        if let Some(prev) = self.addrs.insert(addr, path) {
            if prev != path && self.paths.get(&prev) == Some(&addr) {
                self.paths.remove(&prev);
            }
        }
    }

    /// The far end's session description.
    pub fn rendezvous(&mut self, description: &[u8], now: Instant) -> Result<(), Failed> {
        self.check_crypto()?;
        self.quiet = false;
        let text =
            std::str::from_utf8(description).map_err(|_| "a description that is not text")?;
        let normalized = transport_description(text);
        let text = normalized.as_str();
        let (remote_user, remote_secret, peer_fingerprint, candidates) = read_remote(text)?;
        match self.side {
            Side::Accept => {
                let restart = self.described;
                if restart {
                    self.restartable(text, &remote_user, &remote_secret, &peer_fingerprint)?;
                } else {
                    self.opening_channel_pending = values(text, "m=application ").any(|line| {
                        line.split_whitespace()
                            .next()
                            .is_some_and(|port| port != "0")
                    });
                    self.media_kinds.clear();
                    for kind in media_kinds(text) {
                        self.media_kinds.push_str(kind);
                        self.media_kinds.push(' ');
                    }
                }
                let offer = SdpOffer::from_sdp_string(text)
                    .map_err(|e| cold::unparsed("the offer did not parse", &e))?;
                let answer = self.rtc.sdp_api().accept_offer(offer);
                self.check_crypto()?;
                let answer =
                    answer.map_err(|e| cold::text(format_args!("the offer was refused: {e}")))?;
                if restart {
                    self.restarted()?;
                }
                self.describe(answer.to_sdp_string());
            }
            Side::Dial => {
                let pending = self.pending.take().ok_or("an answer with no offer out")?;
                let answer = SdpAnswer::from_sdp_string(text)
                    .map_err(|e| cold::unparsed("the answer did not parse", &e))?;
                let accepted = self.rtc.sdp_api().accept_answer(pending, answer);
                self.check_crypto()?;
                accepted.map_err(|e| cold::text(format_args!("the answer was refused: {e}")))?;
            }
        }
        self.settled = true;
        self.remote_secret = Some(remote_secret.clone());
        self.remote_user = Some(remote_user.clone());
        self.peer_fingerprint = Some(peer_fingerprint);
        // A restart's new terms replace the earlier ones; the session answers them before anything
        // else for this offer (IF §8.7 round 18, C-WEBRTC-ICE-RESTART (b)).
        self.terms = Some(Terms {
            initiates: initiates(text),
            local_user: SecureString::from(self.local_creds.ufrag.as_str()),
            local_secret: SecureString::from(self.local_creds.pass.as_str()),
            remote_user,
            remote_secret,
            peer_fingerprint,
            candidates,
        });
        self.flush_relay(now);
        self.drain(now);
        self.check_crypto()
    }

    /// Whether a second offer may be taken: only as an ICE restart (RFC 8839 §4.4.1.1.1: a new check
    /// user and a new check secret) that keeps the far end's certificate (DTLS carries over a restart)
    /// and the media lines (so do the streams core mirrors from the opening).
    fn restartable(
        &self,
        text: &str,
        user: &SecureString,
        secret: &SecureString,
        fingerprint: &[u8; 32],
    ) -> Result<(), Failed> {
        let same_user = self
            .remote_user
            .as_ref()
            .is_none_or(|u| u.as_str() == user.as_str());
        let same_secret = self
            .remote_secret
            .as_ref()
            .is_none_or(|s| s.as_str() == secret.as_str());
        if same_user || same_secret {
            return Err("a second offer on one association".into());
        }
        if self.peer_fingerprint != Some(*fingerprint) {
            return Err("a restart that changes the far end's certificate".into());
        }
        if !media_kinds(text).eq(self.media_kinds.split_whitespace()) {
            return Err("a restart that changes the media lines".into());
        }
        Ok(())
    }

    /// After the media stack took a restarting offer: it made new check credentials (from the host's
    /// fill, [`crate::crypto::fill`]); they become this end's, the old secret is wiped, and checks in
    /// flight under the old ones are forgotten.
    fn restarted(&mut self) -> Result<(), Failed> {
        let creds = self.rtc.direct_api().local_ice_credentials();
        self.check_crypto()?;
        if creds.ufrag == self.local_creds.ufrag || creds.pass == self.local_creds.pass {
            drop(SecureString::from(creds.pass));
            return Err("the media stack kept its check credentials across a restart".into());
        }
        let old = std::mem::replace(&mut self.local_creds, creds);
        drop(SecureString::from(old.pass));
        self.nominating.clear();
        Ok(())
    }

    /// The host's state at this call: the bound path, the verified bit, and the keying-material item
    /// when it presents one (`(profile, material)`).
    pub fn host(
        &mut self,
        bound: u32,
        verified: bool,
        keying: Option<(u32, &[u8])>,
        now: Instant,
    ) -> Result<(), Failed> {
        self.check_crypto()?;
        if bound != self.bound {
            self.bound = bound;
            if self.asked.is_some_and(|r| target(r) == bound) {
                self.asked = None;
            }
        }
        if verified && !self.verified {
            self.verified = true;
        }
        if let Some((profile, material)) = keying {
            if !self.verified {
                return Err("keying material before the far end was verified".into());
            }
            if self.keyed {
                return Err("keying material twice".into());
            }
            self.relay.push_back(shim::keying_frame(material, profile)?);
            self.keyed = true;
        }
        if self.verified && self.keyed && !self.told_connected {
            self.told_connected = true;
            self.relay
                .push_back(SecureVec::from(&shim::CONNECTED_FRAME[..]));
        }
        // Most calls restate the host's state and relay nothing: the media stack was drained to
        // its wait by the last call and has been handed nothing since, so it is not polled again.
        // Held messages still drain: the stack may have freed room for them while it was polled.
        let relays = self.settled && !self.relay.is_empty();
        self.flush_relay(now);
        if relays || !self.quiet || !self.held.is_empty() {
            self.drain(now);
        } else {
            self.idle(now);
        }
        match self.failure_owned() {
            Some(why) => Err(why),
            None => Ok(()),
        }
    }

    /// Hand the shim what it is owed, once the description pair settled (before that, the media
    /// stack's handshake slot takes nothing).
    fn flush_relay(&mut self, now: Instant) {
        if !self.settled {
            return;
        }
        while let Some(frame) = self.relay.pop_front() {
            self.relay_one(&frame, now);
        }
    }

    /// One datagram of the framer's own to its shim, through the media stack.
    fn relay_one(&mut self, frame: &[u8], now: Instant) {
        if self.failed.is_some() {
            return;
        }
        let at = self
            .local
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        self.quiet = false;
        let Ok(receive) = Receive::new(Protocol::Udp, at, at, frame) else {
            self.fail("the media stack refused the relay frame".into());
            return;
        };
        let result = self.rtc.handle_input(Input::Receive(now, receive));
        if self.check_crypto().is_err() {
            return;
        }
        if let Err(e) = result {
            self.fail(cold::text(format_args!(
                "the media stack refused the relay: {e}"
            )));
        }
    }

    /// One datagram from `path` on `lane`.
    pub fn datagram(
        &mut self,
        path: u32,
        from: SocketAddr,
        lane: Lane,
        bytes: &[u8],
        now: Instant,
    ) {
        if self.check_crypto().is_err() || bytes.is_empty() {
            return;
        }
        self.point(path, from);
        if self.failed.is_some() {
            return;
        }
        match lane {
            Lane::Secured => {
                if self.verified && self.keyed && self.settled {
                    let mut b = std::mem::take(&mut self.opened_buf);
                    shim::opened_frame(&mut b, bytes);
                    self.relay_one(&b, now);
                    self.opened_buf = b;
                    self.drain(now);
                }
            }

            Lane::Clear if shim::is_relay_range(bytes) => {}
            Lane::Clear if stun::is_stun(bytes) => {
                match stun::read(bytes) {
                    Some(Check::Request {
                        txid,
                        nominates: true,
                    }) if self.side == Side::Accept => {
                        self.track(txid, path);
                    }
                    Some(Check::Success { txid })
                        if self.side == Side::Dial && self.nominating.get(&txid) == Some(&path) =>
                    {
                        let genuine = self.remote_secret.as_ref().is_some_and(|k| {
                            stun::integrity_holds(bytes, k.as_bytes(), &mut self.stun_scratch)
                        });
                        if genuine {
                            self.nominating.remove(&txid);
                        }
                        self.feed(from, bytes, now);
                        if genuine
                            && matches!(
                                self.ice,
                                IceConnectionState::Connected | IceConnectionState::Completed
                            )
                        {
                            self.nominate(path);
                        }
                        return;
                    }
                    _ => {}
                }
                self.feed(from, bytes, now);
            }
            Lane::Clear => {
                if self.verified && self.keyed && path == self.bound && path != 0 {
                    self.feed(from, bytes, now);
                }
            }
        }
    }

    fn feed(&mut self, from: SocketAddr, bytes: &[u8], now: Instant) {
        let Some(local) = self.local else {
            return;
        };
        let Ok(receive) = Receive::new(Protocol::Udp, from, local, bytes) else {
            return;
        };
        self.quiet = false;
        let result = self.rtc.handle_input(Input::Receive(now, receive));
        if self.check_crypto().is_err() {
            return;
        }
        if let Err(e) = result {
            self.fail(cold::text(format_args!(
                "the media stack refused a datagram: {e}"
            )));
            return;
        }
        self.drain(now);
    }

    /// Remember a nominating check, holding the set bounded (a flood of checks evicts the set,
    /// never grows it).
    fn track(&mut self, txid: [u8; 12], path: u32) {
        if self.nominating.len() >= MAX_NOMINATING {
            self.nominating.clear();
        }
        self.nominating.insert(txid, path);
    }

    fn nominate(&mut self, path: u32) {
        let want = if self.bound == 0 {
            Request::Bind(path)
        } else if self.bound != path {
            Request::Rebind(self.bound, path)
        } else {
            return;
        };
        if self.asked != Some(want) {
            self.asked = Some(want);
            self.request = Some(want);
        }
    }

    /// A message for the far end on `stream`.
    pub fn emit(
        &mut self,
        stream: u64,
        bytes: &[u8],
        text: bool,
        now: Instant,
    ) -> Result<(), Failed> {
        self.check_crypto()?;
        self.quiet = false;
        if let Some(mid) = self.media_by_stream.get(&stream).copied() {
            if bytes.is_empty() {
                return Ok(());
            }
            if !(self.verified && self.keyed) || self.failed_sids.contains(&stream) {
                return Ok(());
            }
            if self.rtc.writer(mid).is_none() {
                return Ok(());
            }
            let clock = self.media_clock.entry(stream).or_insert(0);
            let at = *clock;
            *clock = clock.wrapping_add(opus_samples(bytes));
            let Some(writer) = self.rtc.writer(mid) else {
                return Ok(());
            };
            let pt: Option<Pt> = writer
                .payload_params()
                .find(|p| p.spec().codec == Codec::Opus)
                .map(|p| p.pt());
            let Some(pt) = pt else {
                self.fail_stream(stream, "the media line carries no Opus");
                self.drain(now);
                return self.check_crypto();
            };
            let written = writer.write(
                pt,
                now,
                MediaTime::new(at, Frequency::FORTY_EIGHT_KHZ),
                bytes,
            );
            self.check_crypto()?;
            if let Err(e) = written {
                self.fail_stream(
                    stream,
                    &cold::text(format_args!("the media frame was refused: {e}")),
                );
            }
            self.drain(now);
            return self.check_crypto();
        }
        let Some(id) = self.channel_by_stream.get(&stream).copied() else {
            if self.stream_ended(stream) {
                return Ok(());
            }
            return Err(cold::text(format_args!(
                "no stream {stream} on this association"
            )));
        };
        if self.failed_sids.contains(&stream) {
            return Ok(());
        }
        if bytes.is_empty() {
            self.fail_stream(stream, EMPTY_REFUSED);
            self.drain(now);
            return self.check_crypto();
        }
        if bytes.len() > MAX_MESSAGE {
            self.fail_stream(stream, "a message larger than the channel can ever send");
            self.drain(now);
            return self.check_crypto();
        }

        let queued = self.held.get(&stream).is_some_and(|q| !q.is_empty());
        let written = if queued {
            None
        } else {
            self.rtc.channel(id).map(|mut ch| ch.write(!text, bytes))
        };
        self.check_crypto()?;
        let sent = match written {
            Some(result) => match result {
                Ok(sent) => sent,
                Err(e) => {
                    self.fail_stream(
                        stream,
                        &cold::text(format_args!("the channel refused the message: {e}")),
                    );
                    self.drain(now);
                    return self.check_crypto();
                }
            },
            _ => false,
        };
        if !sent {
            let held = self.held.entry(stream).or_default();
            if held.len() >= MAX_HELD {
                self.fail_stream(stream, "too many messages held for the channel");
                self.drain(now);
                return self.check_crypto();
            }
            let mut copy = self.spare.pop().unwrap_or_default();
            copy.clear();
            copy.extend_from_slice(bytes);
            held.push_back((text, copy));
            if held.len() >= HIGH_WATER {
                self.full.insert(stream);
            }
        }
        self.drain(now);
        self.check_crypto()
    }

    /// Stream `stream` fails, alone: its held messages are dropped and the layer above gets its
    /// failure piece, once. The association and every other stream carry on.
    pub fn fail_stream(&mut self, stream: u64, why: &str) {
        if !self.carries(stream) || !self.failed_sids.insert(stream) {
            return;
        }
        self.held.remove(&stream);
        self.full.remove(&stream);
        let mut bytes = self.buffer();
        bytes.extend_from_slice(why.as_bytes());
        self.push_piece(Piece {
            stream,
            bytes,
            fields: false,
            text: false,
            end: false,
            failed: true,
            writable: false,
        });
    }

    /// Whether this framing carries `stream` (a data channel or a media line).
    #[must_use]
    pub fn carries(&self, stream: u64) -> bool {
        self.channel_by_stream.contains_key(&stream) || self.media_by_stream.contains_key(&stream)
    }

    /// Whether `stream` is FULL: the host emits nothing more on it until its writable piece.
    #[must_use]
    pub fn stream_full(&self, stream: u64) -> bool {
        self.full.contains(&stream)
    }

    /// Whether `stream` was a data channel that has since closed (its END piece told the host, or,
    /// for a channel that failed first, its failure piece did).
    #[must_use]
    pub fn stream_ended(&self, stream: u64) -> bool {
        (1..self.next_channel).contains(&stream) && !self.channel_by_stream.contains_key(&stream)
    }

    /// Whether `stream` failed.
    #[must_use]
    pub fn stream_failed(&self, stream: u64) -> bool {
        self.failed_sids.contains(&stream)
    }

    /// The clock reached `now`.
    pub fn timeout(&mut self, now: Instant) {
        if self.check_crypto().is_err() {
            return;
        }
        self.quiet = false;
        let result = self.rtc.handle_input(Input::Timeout(now));
        if self.check_crypto().is_err() {
            return;
        }
        if let Err(e) = result {
            self.fail(cold::text(format_args!("the media stack failed: {e}")));
            return;
        }
        self.drain(now);
    }

    /// Close the association.
    pub fn finish(&mut self, now: Instant) {
        if self.check_crypto().is_err() {
            self.ended = true;
            return;
        }
        self.quiet = false;
        let _ = self.rtc.close();
        self.drain(now);
        self.ended = true;
    }

    fn check_crypto(&mut self) -> Result<(), Failed> {
        if crate::crypto::failed() {
            self.fail("the host refused a media crypto operation".into());
        }
        match self.failure_owned() {
            Some(why) => Err(why),
            None => Ok(()),
        }
    }

    fn fail(&mut self, why: Failed) {
        if self.failed.is_some() {
            return;
        }
        self.quiet = false;
        self.rtc.disconnect();
        self.failed = Some(why);
        self.routes.clear();
        self.pieces.clear();
        self.request = None;
        self.asked = None;
        self.terms = None;
        self.pending = None;
        for queue in self.held.values_mut() {
            for (_, bytes) in queue {
                wipe_all(bytes);
            }
        }
        self.held.clear();
        self.relay.clear();
        self.opened_buf.clear();
        self.next_timeout = None;
        self.stack_timeout = None;
        self.nominating.clear();
    }

    fn channel_stream(&mut self, id: ChannelId) -> u64 {
        if let Some(s) = self.channels.get(&id) {
            return *s;
        }
        let s = self.next_channel;
        self.next_channel += 1;
        self.channels.insert(id, s);
        self.channel_by_stream.insert(s, id);
        s
    }

    fn media(&mut self, mid: Mid, n: u64) -> u64 {
        let s = MEDIA_BASE + n;
        self.medias.insert(mid, s);
        self.media_by_stream.insert(s, mid);
        s
    }

    fn push_piece(&mut self, piece: Piece) {
        if self.failed.is_some() {
            return;
        }
        if self.pieces.len() >= MAX_QUEUED {
            self.fail("the association's output queue reached its capacity".into());
            return;
        }
        self.pieces.push_back(piece);
    }

    /// A payload buffer the host has finished with: kept, up to a few, for the next copy.
    pub fn recycle(&mut self, bytes: Vec<u8>) {
        if bytes.capacity() != 0 && self.spare.len() < SPARE_BUFFERS {
            self.spare.push(bytes);
        }
    }

    /// A payload buffer for a piece: one the host finished with, emptied, or a new one.
    fn buffer(&mut self) -> Vec<u8> {
        let mut bytes = self.spare.pop().unwrap_or_default();
        bytes.clear();
        bytes
    }

    fn head(&mut self, stream: u64, fields: &[(&str, &str)]) {
        let mut block = self.buffer();
        for (n, v) in fields {
            block.extend_from_slice(n.as_bytes());
            block.extend_from_slice(b": ");
            block.extend_from_slice(v.as_bytes());
            block.extend_from_slice(b"\r\n");
        }
        self.push_piece(Piece {
            stream,
            bytes: block,
            fields: true,
            text: false,
            end: false,
            failed: false,
            writable: false,
        });
    }

    /// Run the media stack until it waits, collecting what it owes.
    fn drain(&mut self, now: Instant) {
        if self.check_crypto().is_err() {
            return;
        }
        self.now = Some(now);
        self.quiet = false;

        if !self.held.is_empty() {
            let mut order = std::mem::take(&mut self.flush_order);
            order.clear();
            order.extend(self.held.keys().copied());
            for &stream in &order {
                self.flush_held(stream);
            }
            self.flush_order = order;
        }
        if self.check_crypto().is_err() {
            return;
        }
        for _ in 0..MAX_DRAIN_OUTPUTS {
            let polled =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.rtc.poll_output()));
            if self.check_crypto().is_err() {
                return;
            }
            let out = match polled {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => {
                    self.fail(cold::text(format_args!("the media stack failed: {e}")));
                    return;
                }
                Err(_) => {
                    self.fail("the media stack panicked while producing output".into());
                    self.ended = true;
                    return;
                }
            };
            let waits = match out {
                Output::Timeout(t) => {
                    self.stack_timeout = Some(t);
                    self.next_timeout = Some(t.max(now));
                    true
                }
                Output::Transmit(t) => {
                    self.transmit(t.destination, t.contents.into());
                    false
                }
                Output::Event(e) => {
                    self.event(e);
                    false
                }
            };
            if self.check_crypto().is_err() {
                return;
            }
            if waits {
                self.quiet = true;
                break;
            }
        }
        self.clock(now);
    }

    /// [`Self::drain`] when the media stack is [`Self::quiet`]: polling it would hand nothing but
    /// the deadline it last stated, so only the clock's own duties run (the deadline clamped to
    /// `now`, the liveness and disconnect checks), exactly as the drain would have run them.
    fn idle(&mut self, now: Instant) {
        if self.check_crypto().is_err() {
            return;
        }
        // The claim this rests on, checked wherever debug assertions are on (every test): the
        // media stack, polled now, would answer only the deadline it stated before.
        #[cfg(debug_assertions)]
        {
            let polled = self.rtc.poll_output();
            if self.check_crypto().is_err() {
                return;
            }
            match polled {
                Ok(Output::Timeout(t)) => debug_assert_eq!(Some(t), self.stack_timeout),
                _ => debug_assert!(false, "a quiet media stack handed output"),
            }
        }
        self.now = Some(now);
        if let Some(t) = self.stack_timeout {
            self.next_timeout = Some(t.max(now));
        }
        self.clock(now);
    }

    /// The end of every drain: a stack no longer alive ends the association, and an ICE outage
    /// past [`ICE_FAILED_AFTER`] ends it too (or bounds the next deadline).
    fn clock(&mut self, now: Instant) {
        if !self.rtc.is_alive() && self.failed.is_none() {
            self.ended = true;
        }

        if let Some(since) = self.disconnected_since {
            let fails_at = since + ICE_FAILED_AFTER;
            if now >= fails_at {
                self.ended = true;
            } else {
                self.next_timeout = Some(self.next_timeout.map_or(fails_at, |t| t.min(fails_at)));
            }
        }
    }

    /// A held queue's messages, in order, while the media stack takes them. A full stream drained
    /// to its low-water mark is writable again; a write the stack refuses fails the stream alone.
    fn flush_held(&mut self, stream: u64) {
        if self.check_crypto().is_err() {
            return;
        }
        let Some(id) = self.channel_by_stream.get(&stream).copied() else {
            return;
        };
        let mut refused = None;
        while let Some((text, mut bytes)) = self.held.get_mut(&stream).and_then(VecDeque::pop_front)
        {
            let written = self.rtc.channel(id).map(|mut ch| ch.write(!text, &bytes));
            if self.check_crypto().is_err() {
                wipe_all(&mut bytes);
                return;
            }
            let sent = match written {
                Some(result) => match result {
                    Ok(sent) => sent,
                    Err(e) => {
                        let why = cold::text(format_args!("the channel refused the message: {e}"));
                        refused = Some(why);
                        break;
                    }
                },
                None => false,
            };
            if !sent {
                if let Some(q) = self.held.get_mut(&stream) {
                    q.push_front((text, bytes));
                }
                break;
            }
            self.recycle(bytes);
        }
        if let Some(why) = refused {
            self.fail_stream(stream, &why);
            return;
        }
        let left = self.held.get(&stream).map_or(0, VecDeque::len);
        if left == 0 {
            self.held.remove(&stream);
        }
        if left <= LOW_WATER && self.full.remove(&stream) {
            self.push_piece(Piece {
                stream,
                bytes: Vec::new(),
                fields: false,
                text: false,
                end: false,
                failed: false,
                writable: true,
            });
        }
    }

    fn transmit(&mut self, to: SocketAddr, bytes: Vec<u8>) {
        if self.routes.len() >= MAX_QUEUED {
            return;
        }
        if stun::is_stun(&bytes) {
            let Some(path) = self.addrs.get(&to).copied() else {
                return;
            };
            match stun::read(&bytes) {
                Some(Check::Success { txid })
                    if self.side == Side::Accept && self.nominating.remove(&txid) == Some(path) =>
                {
                    self.nominate(path);
                }
                Some(Check::Request {
                    txid,
                    nominates: true,
                }) if self.side == Side::Dial => {
                    self.track(txid, path);
                }
                _ => {}
            }
            self.routes.push_back(Route {
                bytes,
                path,
                lane: Lane::Clear,
            });
            return;
        }
        match shim::sealed(bytes) {
            Ok(plain) => {
                if self.bound != 0 {
                    self.routes.push_back(Route {
                        bytes: plain,
                        path: self.bound,
                        lane: Lane::Secured,
                    });
                }
            }

            Err(bytes) => {
                if self.bound != 0 && self.verified && self.keyed {
                    self.routes.push_back(Route {
                        bytes,
                        path: self.bound,
                        lane: Lane::Clear,
                    });
                }
            }
        }
    }

    fn event(&mut self, e: Event) {
        if self.failed.is_some() {
            return;
        }
        match e {
            Event::IceConnectionStateChange(s) => {
                self.ice = s;

                if s == IceConnectionState::Disconnected {
                    if self.disconnected_since.is_none() {
                        self.disconnected_since = self.now;
                    }
                } else {
                    self.disconnected_since = None;
                }
            }
            Event::ChannelOpen(id, label) => {
                let s = self.channel_stream(id);

                if label.contains(['\r', '\n']) {
                    self.fail_stream(s, "the far end's channel label holds a line break");
                    return;
                }
                if std::mem::take(&mut self.opening_channel_pending) {
                    self.head(s, &[("label", &label), ("opening-pending", "0")]);
                } else {
                    self.head(s, &[("label", &label)]);
                }
            }
            Event::ChannelData(d) => {
                if !(self.verified && self.keyed) {
                    return;
                }

                let Some(s) = self.channels.get(&d.id).copied() else {
                    return;
                };
                if self.failed_sids.contains(&s) {
                    return;
                }

                if self.pieces.len() >= MAX_QUEUED_PAYLOADS {
                    self.fail_stream(
                        s,
                        "the data channel's messages outran the host: its queue reached the cap",
                    );
                    return;
                }
                self.push_piece(Piece {
                    stream: s,
                    bytes: d.data,
                    fields: false,
                    text: !d.binary,
                    end: false,
                    failed: false,
                    writable: false,
                });
            }
            Event::ChannelClose(id) => {
                if let Some(s) = self.channels.remove(&id) {
                    self.channel_by_stream.remove(&s);
                    self.held.remove(&s);
                    self.full.remove(&s);
                    if self.failed_sids.remove(&s) {
                        return;
                    }
                    self.push_piece(Piece {
                        stream: s,
                        bytes: Vec::new(),
                        fields: false,
                        text: false,
                        end: true,
                        failed: false,
                        writable: false,
                    });
                }
            }
            Event::MediaAdded(m)
                if m.kind == MediaKind::Audio && !self.medias.contains_key(&m.mid) =>
            {
                let n = self.medias.len() as u64;
                let s = self.media(m.mid, n);
                if self.opening_channel_pending {
                    self.head(
                        s,
                        &[
                            ("kind", "audio"),
                            ("codec", "opus"),
                            ("opening-pending", "1"),
                        ],
                    );
                } else {
                    self.head(s, &[("kind", "audio"), ("codec", "opus")]);
                }
            }
            Event::MediaData(d) => {
                if !(self.verified && self.keyed) || self.pieces.len() >= MAX_QUEUED_PAYLOADS {
                    return;
                }
                if let Some(s) = self
                    .medias
                    .get(&d.mid)
                    .copied()
                    .filter(|s| !self.failed_sids.contains(s))
                {
                    let mut bytes = self.spare.pop().unwrap_or_default();
                    bytes.clear();
                    bytes.extend_from_slice(&d.data);
                    self.push_piece(Piece {
                        stream: s,
                        bytes,
                        fields: false,
                        text: false,
                        end: false,
                        failed: false,
                        writable: false,
                    });
                }
            }
            Event::Closed => self.ended = true,
            _ => {}
        }
    }

    /// This end's check user name and secret (what core demuxes and verifies checks by).
    #[must_use]
    pub fn local_credentials(&self) -> (&str, &str) {
        (&self.local_creds.ufrag, &self.local_creds.pass)
    }

    /// The address path `path` is at, when the host has told this framing.
    #[must_use]
    pub fn address(&self, path: u32) -> Option<SocketAddr> {
        self.paths.get(&path).copied()
    }

    /// Put a piece back at the front (the answer had no room for it, or it may not travel in this answer).
    pub fn unpiece(&mut self, p: Piece) {
        if self.check_crypto().is_ok() {
            self.pieces.push_front(p);
        }
    }

    /// Core ended `stream` (refused, reset or stalled): its held messages are dropped and it takes no more
    /// messages. Silent: core already knows, so no failure piece is owed.
    pub fn refuse_stream(&mut self, stream: u64) {
        if !self.carries(stream) {
            return;
        }
        self.failed_sids.insert(stream);
        self.held.remove(&stream);
        self.full.remove(&stream);
    }

    /// The next route.
    pub fn next_route(&mut self) -> Option<Route> {
        self.check_crypto().ok()?;
        self.routes.pop_front()
    }

    /// Put a route back at the front (the host's buffer was full).
    pub fn unroute(&mut self, r: Route) {
        if self.check_crypto().is_ok() {
            self.routes.push_front(r);
        }
    }

    /// The next piece.
    pub fn next_piece(&mut self) -> Option<Piece> {
        self.check_crypto().ok()?;
        self.pieces.pop_front()
    }

    /// Whether anything is still owed.
    #[must_use]
    pub fn owes(&self) -> bool {
        self.failed.is_none()
            && !crate::crypto::failed()
            && (!self.routes.is_empty() || !self.pieces.is_empty() || self.terms.is_some())
    }

    /// The path request, taken.
    pub fn take_request(&mut self) -> Option<Request> {
        self.check_crypto().ok()?;
        self.request.take()
    }

    /// The rendezvous terms, taken.
    pub fn take_terms(&mut self) -> Option<Terms> {
        self.check_crypto().ok()?;
        self.terms.take()
    }

    /// When [`Self::timeout`] is next owed.
    #[must_use]
    pub fn next_timeout(&self) -> Option<Instant> {
        if self.failed.is_some() || crate::crypto::failed() {
            None
        } else {
            self.next_timeout
        }
    }

    /// Why the framing failed (tests read it as words).
    #[cfg(test)]
    #[must_use]
    pub fn failure(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    /// Why the association failed, as the failure an op ends with: fixed words are borrowed again,
    /// stated text is the one copy of it.
    #[must_use]
    pub fn failure_owned(&self) -> Option<Failed> {
        self.failed.clone()
    }

    /// Whether the association ended.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Whether keying material is held un-handed (it is cleared once relayed to the stack).
    #[must_use]
    #[cfg(test)]
    pub fn holds_keying(&self) -> bool {
        self.relay.iter().any(|f| shim::is_keying(f))
    }
}

fn target(r: Request) -> u32 {
    match r {
        Request::Bind(p) | Request::Rebind(_, p) => p,
    }
}

#[cfg(test)]
#[path = "tests/framing_tests.rs"]
mod tests;
