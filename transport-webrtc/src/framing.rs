// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE ASSOCIATION'S FRAMING: the media stack (ICE, SRTP, SCTP) over the host's datagram port and
//! secure layer, with no ABI type in it ([`crate::webrtc`] lowers it onto the transport kind's table).

use core::net::SocketAddr;
use std::borrow::Cow;
use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_plugin_sdk::codec::hex_decode;
use foldhash::{HashMap, HashMapExt as _, HashSet, HashSetExt as _};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::ChannelId;
use str0m::format::Codec;
use str0m::media::{Direction, Frequency, MediaKind, MediaTime, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, IceCreds, Input, Output, Rtc};

mod path_state;
use path_state::{IndexedQueue, Keyed, PathChecks, ProofQueue};

use crate::cold;
use crate::crypto::wipe;
use crate::secure::{release, SecureString, SecureVec};
use crate::shim;
use crate::stun::{self, Check};

/// The stream this end's own session description is yielded on.
pub const DESCRIPTION: u64 = 0;
/// The first media stream: audio line `n` (counting audio lines only, in the order they appeared)
/// is `MEDIA_BASE + n`.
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
/// The stream refusal shared by message assembly and the channel writer.
pub const MESSAGE_TOO_LARGE: &str = "a message larger than the channel can ever send";
/// Why an empty channel message fails its stream: the media stack cannot send one (its SCTP writes
/// no chunk for it, yet spends the ordered stream's next sequence number, wedging the channel).
const EMPTY_REFUSED: &str = "an empty message, which the media stack cannot send";
/// The association-wide refusal when any host media crypto operation fails.
const CRYPTO_REFUSED: &str = "the host refused a media crypto operation";
/// Why the association ended when the media stack panicked on a session description (offer or answer).
const STACK_PANICKED_ON_DESCRIPTION: &str = "the media stack panicked on a session description";
/// A channel's held messages at which its stream is FULL (the host emits nothing more on it until
/// its writable piece) ...
const HIGH_WATER: usize = 64;
/// ... and at or below which a full stream is writable again.
const LOW_WATER: usize = 16;

/// Which end of the association this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Answers the far end's offer (full ICE, controlled: it runs checks of its own, and only an
    /// answer to one of them proves a path).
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
    /// The media stack's datagram, including the shim prefix on the secured lane.
    frame: Vec<u8>,
    /// Its path.
    pub path: u32,
    /// Its lane.
    pub lane: Lane,
}

impl Route {
    /// The payload for the host. Secured frames retain the shim's one-byte prefix in storage.
    pub fn bytes(&self) -> &[u8] {
        match self.lane {
            Lane::Clear => &self.frame,
            Lane::Secured => &self.frame[1..],
        }
    }
}

/// A secured route is DTLS plaintext (and every route is peer-bound bytes): wiped as it is released.
impl Drop for Route {
    fn drop(&mut self) {
        release(&mut self.frame);
    }
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Route")
            .field("len", &self.bytes().len())
            .field("path", &self.path)
            .field("lane", &self.lane)
            .finish()
    }
}

impl Keyed for Route {
    type Key = u32;

    fn key(&self) -> u32 {
        self.path
    }
}

/// One piece for the layer above.
#[derive(Clone, PartialEq, Eq)]
pub struct Piece {
    /// The stream.
    pub stream: u64,
    /// The bytes.
    pub payload: Vec<u8>,
    /// A field block (a stream's head).
    pub fields: bool,
    /// The message was text.
    pub text: bool,
    /// The stream ENDS here (its data channel closed): the session states it as its own record,
    /// `STREAM_END`. An empty piece without it is an empty message, never the end.
    pub end: bool,
    /// The stream FAILED here, alone; the bytes are the reason (never secret material).
    pub failed: bool,
    /// The stream is WRITABLE again after it was full: an empty piece, alone.
    pub writable: bool,
}

impl Keyed for Piece {
    type Key = u64;

    fn key(&self) -> u64 {
        self.stream
    }
}

impl Piece {
    /// A message of `payload` on `stream`, text or binary, with no other flag raised.
    fn message(stream: u64, payload: Vec<u8>, text: bool) -> Self {
        Self {
            stream,
            payload,
            fields: false,
            text,
            end: false,
            failed: false,
            writable: false,
        }
    }

    /// A binary piece of `payload` on `stream` with the one flag `flag` picks raised.
    fn flagged(stream: u64, payload: Vec<u8>, flag: fn(&mut Self) -> &mut bool) -> Self {
        let mut piece = Self::message(stream, payload, false);
        *flag(&mut piece) = true;
        piece
    }

    /// The bytes for the host, borrowed across output attempts.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.payload
    }

    /// Consume this piece while retaining wiping ownership of its payload.
    ///
    /// Session descriptions contain ICE credentials. Keep the returned owner alive across
    /// borrowed crossings, or transfer it into another owner that wipes on release.
    #[cfg(test)]
    pub fn into_bytes(mut self) -> SecureVec {
        SecureVec::from(std::mem::take(&mut self.payload))
    }
}

/// Every piece's bytes are wiped as it is released: a description carries the check secret, and a
/// data-channel message or media frame is the far end's decrypted payload.
impl Drop for Piece {
    fn drop(&mut self) {
        release(&mut self.payload);
    }
}

/// One channel's held messages, `(text, bytes)` each, in order. A message let go unsent (the queue
/// removed, cleared or dropped with the framing) is wiped as it goes; one the media stack takes is
/// wiped by [`Framing::flush_held`].
#[derive(Default)]
struct Held(VecDeque<(bool, Vec<u8>)>);

impl Held {
    fn push_back(&mut self, message: (bool, Vec<u8>)) {
        self.0.push_back(message);
    }

    fn push_front(&mut self, message: (bool, Vec<u8>)) {
        self.0.push_front(message);
    }

    fn pop_front(&mut self) -> Option<(bool, Vec<u8>)> {
        self.0.pop_front()
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The messages, read only (a test reads the queue; nothing here can drop one unwiped).
    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = &(bool, Vec<u8>)> {
        self.0.iter()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        for (_, bytes) in &mut self.0 {
            release(bytes);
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
            d.field("bytes", &self.bytes());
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

/// What a settled description pair hands the host: the far addresses to make paths to and what its
/// secure layer runs under. No check credential: the media stack keeps both ends' and runs the
/// connectivity checks itself (D-MEDIA-GENERIC-PATH).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    /// This end opens the handshake.
    pub initiates: bool,
    /// The far end's certificate fingerprint.
    pub peer_fingerprint: [u8; 32],
    /// The far end's datagram candidates, `ip:port` each.
    pub candidates: Candidates,
}

/// The far end's datagram candidates, at most [`MAX_CANDIDATES`], in its description's order: held
/// by the terms from the description that states them until the session has told core each one.
pub type Candidates = Vec<SocketAddr>;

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

/// One association's framing.
pub struct Framing {
    side: Side,
    rtc: Rtc,
    /// The description pair settled: the media stack's handshake slot takes the relay.
    settled: bool,
    /// Once the description pair settles, hand the shim this keying frame followed by "connected".
    pending_keying: Option<SecureVec>,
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
    pending: Option<SdpPendingOffer>,
    described: bool,
    paths: HashMap<u32, SocketAddr>,
    addrs: HashMap<SocketAddr, u32>,
    bound: u32,
    verified: bool,
    keyed: bool,
    ice: IceConnectionState,
    /// Checks that nominate, by transaction id, and the path each travels.
    nominating: PathChecks,
    /// The accepting end's own checks, by transaction id, and the path each went to.
    checking: PathChecks,
    /// Paths a check of this end's own came back answered on, the answer genuine (return
    /// routability: the far address returned what this end sent it).
    answered: HashSet<u32>,
    /// Paths the far end nominated to the accepting end, owed a proof once also answered.
    nominated: HashSet<u32>,
    /// Paths whose nominated pair passed the media stack's check, owed to the host as PATH_PROVEN.
    proofs: ProofQueue,
    /// Paths proven to the host and not since rejected or gone (each is proven once while judged).
    proven: HashSet<u32>,
    /// Paths the host verified (it accepted their proof): only these are asked to be bound.
    verified_paths: HashSet<u32>,
    /// Far addresses the host's egress judgement denied: never named again, never sent to.
    denied: HashSet<SocketAddr>,
    /// The path the host runs DTLS on (SECURE went out for it). Core's datagram security is path-local and
    /// seals only to the bound path, so while that path stays verified no other path is bound.
    secured: Option<u32>,
    asked: Option<Request>,
    request: Option<Request>,
    terms: Option<Terms>,
    routes: IndexedQueue<Route>,
    pieces: IndexedQueue<Piece>,
    channels: HashMap<ChannelId, u64>,
    channel_by_stream: HashMap<u64, ChannelId>,
    held: HashMap<u64, Held>,
    /// An SCTP input or channel event may have opened a channel or freed send capacity.
    retry_held: bool,
    /// The streams a drain flushes, reused between drains.
    flush_order: Vec<u64>,
    /// The channels a dialling framing declared in its offer, in stream order, held until their streams open.
    dialled: Vec<ChannelId>,
    /// Streams answered FULL and not yet writable again.
    full: HashSet<u64>,
    /// SCTP stream ids (one per data channel) that failed alone.
    failed_sids: HashSet<u64>,
    next_channel: u64,
    /// Mixed offers must publish channel metadata before the host mirrors their opening.
    opening_channel_pending: bool,
    medias: HashMap<Mid, u64>,
    /// Media ID and next 48 kHz sample timestamp for each outbound stream.
    media_by_stream: HashMap<u64, (Mid, u64)>,
    live_media: BTreeSet<u64>,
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
    /// A call into the media stack panicked (caught by [`Self::guard`]): the stack is never called again.
    poisoned: bool,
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
    let octet = hex_decode(s.as_bytes())?;
    (octet.len() == 1).then(|| octet.as_slice()[0])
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
    // The transport lines the first media section states itself (read once): they replace the session's.
    let stated = ["a=ice-ufrag:", "a=ice-pwd:", "a=fingerprint:", "a=setup:"]
        .map(|prefix| values(first_media, prefix).next().map(|_| prefix));
    let overridden = |line: &str| {
        stated
            .iter()
            .flatten()
            .any(|prefix| line.starts_with(*prefix))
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
    let mut candidates = Candidates::new();
    let found = values(description, "a=candidate:").filter_map(|v| {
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
    });
    for addr in found {
        if !candidates.contains(&addr) {
            candidates.push(addr);
            if candidates.len() == MAX_CANDIDATES {
                break;
            }
        }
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
            return Err(CRYPTO_REFUSED.into());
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
            // Never ICE-lite: a lite agent sends no check of its own, so all it could prove a path by is
            // an inbound request it answered, and receiving an authenticated request is no proof.
            .set_ice_lite(false)
            .clear_codecs()
            .enable_opus(true, false);
        config = config.set_stats_interval(None);
        // Outside the guard on purpose: this builds the stack from this end's own fixed settings, no peer
        // input in it (the same call every association makes), so it has no input to panic on.
        let rtc = config.build(now);
        let mut f = Framing {
            side,
            rtc,
            settled: false,
            pending_keying: None,
            opened_buf: SecureVec::new(),
            local: None,
            local_creds,
            fingerprint,
            remote_secret: None,
            remote_user: None,
            peer_fingerprint: None,
            media_kinds: String::new(),
            stun_scratch: Vec::new(),
            pending: None,
            described: false,
            paths: HashMap::new(),
            addrs: HashMap::new(),
            bound: 0,
            verified: false,
            keyed: false,
            ice: IceConnectionState::New,
            nominating: PathChecks::new(),
            checking: PathChecks::new(),
            answered: HashSet::new(),
            nominated: HashSet::new(),
            proofs: ProofQueue::new(),
            proven: HashSet::new(),
            verified_paths: HashSet::new(),
            denied: HashSet::new(),
            secured: None,
            asked: None,
            request: None,
            terms: None,
            routes: IndexedQueue::new(),
            pieces: IndexedQueue::new(),
            channels: HashMap::new(),
            channel_by_stream: HashMap::new(),
            held: HashMap::new(),
            retry_held: false,
            flush_order: Vec::new(),
            dialled: Vec::new(),
            full: HashSet::new(),
            failed_sids: HashSet::new(),
            next_channel: 1,
            opening_channel_pending: false,
            medias: HashMap::new(),
            media_by_stream: HashMap::new(),
            live_media: BTreeSet::new(),
            next_timeout: None,
            stack_timeout: None,
            quiet: false,
            disconnected_since: None,
            now: None,
            failed: None,
            ended: false,
            poisoned: false,
        };
        f.check_crypto()?;
        if let Some(addr) = local {
            f.local(addr)?;
        }
        if side == Side::Dial {
            if opening.channels.is_empty() && !opening.audio {
                return Err("a dialling framing offers nothing".into());
            }
            // The offered channels go into the framing's own `dialled` buffer (no per-call collection); it is
            // lent out of `f` for the guarded call, which borrows `f` itself, and handed back after.
            let mut dialled = std::mem::take(&mut f.dialled);
            let built = f.guard(|rtc| {
                let mut api = rtc.sdp_api();
                let mid = opening.audio.then(|| {
                    api.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None)
                });
                dialled.extend(
                    opening
                        .channels
                        .iter()
                        .map(|label| api.add_channel(label.clone())),
                );
                (mid, api.apply())
            });
            f.dialled = dialled;
            let Some((mid, applied)) = built else {
                return Err(f.described_panic());
            };
            f.check_crypto()?;
            let (offer, pending) = applied.ok_or("the offer could not be built")?;
            f.pending = Some(pending);
            let Some(text) = f.guard(|_| offer.to_sdp_string()) else {
                return Err(f.described_panic());
            };
            f.describe(text);
            if let Some(mid) = mid {
                let s = f.media(mid, 0);
                f.head(s, &[("kind", "audio"), ("codec", "opus")]);
            }
            let mut at = 0;
            while let Some(&id) = f.dialled.get(at) {
                f.channel_stream(id);
                at += 1;
            }
            f.dialled.clear();
        }
        f.check_crypto()?;
        Ok(f)
    }

    /// This end's description as its piece: the media stack's text with every `a=fingerprint:` line
    /// stating core's certificate fingerprint (the stack computed its own from the placeholder
    /// certificate, which no peer should ever see) and, when the host has told this end its port and
    /// the stack states no candidate, this end's one host candidate after each `a=ice-pwd:` line.
    /// Written once, into a buffer sized first (no growth while the check secret is in it), which
    /// the piece wipes as it drops; the media stack's own text is wiped as it is dropped here.
    fn describe(&mut self, description: String) {
        let description = SecureString::from(description);
        let print = self.fingerprint.as_str();
        let local = self.local.filter(|_| !description.contains("a=candidate:"));
        let prints = description.matches("a=fingerprint:").count();
        let secrets = values(&description, "a=ice-pwd:").count();
        let mut bytes = SecureVec::with_capacity(
            description.len()
                + prints * (print.len() + "a=fingerprint:\r\n".len())
                + secrets * CANDIDATE_LINE_CAPACITY,
        )
        .unwrap_or_default();
        for line in description.split_inclusive('\n') {
            if line.starts_with("a=fingerprint:") {
                bytes.extend_from_slice(b"a=fingerprint:");
                bytes.extend_from_slice(print.as_bytes());
                bytes.extend_from_slice(b"\r\n");
                continue;
            }
            bytes.extend_from_slice(line.as_bytes());
            if let Some(local) = local.filter(|_| line.starts_with("a=ice-pwd:")) {
                let _ = std::io::Write::write_fmt(
                    &mut bytes,
                    format_args!(
                        "a=candidate:1 1 udp 2130706431 {} {} typ host\r\n",
                        local.ip(),
                        local.port()
                    ),
                );
            }
        }
        self.described = true;
        self.push_piece(Piece::message(DESCRIPTION, bytes.into_vec(), true));
    }

    /// The host port's own address: the one candidate this end advertises, once.
    pub fn local(&mut self, addr: SocketAddr) -> Result<(), Failed> {
        self.check_crypto()?;
        if self.local.is_some() {
            return Ok(());
        }
        // Outside the guard on purpose: a plain constructor over the host port's own address (the host's,
        // not the peer's), returning an error for what it refuses; it touches no stack state.
        let c = Candidate::host(addr, "udp").map_err(|_| {
            cold::text(format_args!(
                "the host port's address {addr} is no candidate the media stack takes"
            ))
        })?;
        self.quiet = false;
        if self
            .guard(|rtc| rtc.add_local_candidate(c).is_some())
            .is_none()
        {
            return Err(self.stack_panicked("the media stack panicked on the local candidate"));
        }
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
            if old != addr {
                // What this end's checks and the host learnt about the path was learnt of its old
                // address: the new one is proven, verified and bound afresh.
                self.forget(path);
                if self.addrs.get(&old) == Some(&path) {
                    self.addrs.remove(&old);
                }
            }
        }
        if let Some(prev) = self.addrs.insert(addr, path) {
            if prev != path && self.paths.get(&prev) == Some(&addr) {
                self.paths.remove(&prev);
                self.forget(prev);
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
                let Some(parsed) = self.guard(|_| SdpOffer::from_sdp_string(text)) else {
                    return Err(self.described_panic());
                };
                let offer = parsed.map_err(|e| cold::unparsed("the offer did not parse", &e))?;
                let Some(answer) = self.guard(|rtc| rtc.sdp_api().accept_offer(offer)) else {
                    return Err(self.described_panic());
                };
                self.check_crypto()?;
                let answer =
                    answer.map_err(|e| cold::text(format_args!("the offer was refused: {e}")))?;
                if restart {
                    self.restarted()?;
                }
                let Some(sdp) = self.guard(|_| answer.to_sdp_string()) else {
                    return Err(self.described_panic());
                };
                self.describe(sdp);
            }
            Side::Dial => {
                let pending = self.pending.take().ok_or("an answer with no offer out")?;
                let Some(parsed) = self.guard(|_| SdpAnswer::from_sdp_string(text)) else {
                    return Err(self.described_panic());
                };
                let answer = parsed.map_err(|e| cold::unparsed("the answer did not parse", &e))?;
                let Some(accepted) = self.guard(|rtc| rtc.sdp_api().accept_answer(pending, answer))
                else {
                    return Err(self.described_panic());
                };
                self.check_crypto()?;
                accepted.map_err(|e| cold::text(format_args!("the answer was refused: {e}")))?;
            }
        }
        self.settled = true;
        self.remote_secret = Some(remote_secret);
        self.remote_user = Some(remote_user);
        self.peer_fingerprint = Some(peer_fingerprint);
        // A restart's new terms replace the earlier ones: the session names the far addresses it
        // states (PATH_TARGET) as it answers this description.
        self.terms = Some(Terms {
            initiates: initiates(text),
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
        let Some(creds) = self.guard(|rtc| rtc.direct_api().local_ice_credentials()) else {
            return Err(self.described_panic());
        };
        self.check_crypto()?;
        if creds.ufrag == self.local_creds.ufrag || creds.pass == self.local_creds.pass {
            drop(SecureString::from(creds.pass));
            return Err("the media stack kept its check credentials across a restart".into());
        }
        let old = std::mem::replace(&mut self.local_creds, creds);
        drop(SecureString::from(old.pass));
        self.nominating.clear();
        self.checking.clear();
        // Answers and nominations of the old generation prove nothing under the new credentials: a
        // path is proven again only once both happen anew.
        self.answered.clear();
        self.nominated.clear();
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
            // A request still queued was built from the bound path at its nomination: it is restated
            // from the path bound now (or dropped, its target being bound already).
            if let Some(queued) = self.request {
                let to = target(queued);
                let restated = if to == bound {
                    None
                } else if bound == 0 {
                    Some(Request::Bind(to))
                } else {
                    Some(Request::Rebind(bound, to))
                };
                if self.asked == Some(queued) {
                    self.asked = restated;
                }
                self.request = restated;
            }
        }
        self.verified |= verified;
        if let Some((profile, material)) = keying {
            if !self.verified {
                return Err("keying material before the far end was verified".into());
            }
            if self.keyed {
                return Err("keying material twice".into());
            }
            self.pending_keying = Some(shim::keying_frame(material, profile)?);
            self.keyed = true;
        }
        // Most calls restate the host's state and relay nothing: the media stack was drained to
        // its wait by the last call and has been handed nothing since, so it is not polled again.
        self.flush_relay(now);
        if !self.quiet || self.retry_held {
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
        if let Some(frame) = self.pending_keying.take() {
            self.relay_one(&frame, now);
            drop(frame);
            self.relay_one(&shim::CONNECTED_FRAME, now);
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
        let result = self.guard(|rtc| {
            let receive = Receive::new(Protocol::Udp, at, at, frame).ok()?;
            Some(rtc.handle_input(Input::Receive(now, receive)))
        });
        if self.check_crypto().is_err() {
            return;
        }
        match result {
            Some(Some(Ok(()))) => {}
            Some(Some(Err(e))) => self.fail(cold::text(format_args!(
                "the media stack refused the relay: {e}"
            ))),
            Some(None) => self.fail("the media stack refused the relay frame".into()),
            None => {
                self.stack_panicked("the media stack panicked on a relay frame");
            }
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
                    // Wiped as soon as the shim has its copy, not when the next datagram arrives.
                    b.clear();
                    self.opened_buf = b;
                    self.drain(now);
                    // SCTP acknowledgements can free space shared by all channels.
                    self.retry_held = !self.held.is_empty();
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
                    Some(Check::Success { txid })
                        if self.side == Side::Accept && self.checking.get(&txid) == Some(&path) =>
                    {
                        let genuine = self.remote_secret.as_ref().is_some_and(|k| {
                            stun::integrity_holds(bytes, k.as_bytes(), &mut self.stun_scratch)
                        });
                        self.feed(from, bytes, now);
                        if genuine {
                            self.checking.remove(&txid);
                            self.own_check_answered(path);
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
        self.quiet = false;
        let result = self.guard(|rtc| {
            let receive = Receive::new(Protocol::Udp, from, local, bytes).ok()?;
            Some(rtc.handle_input(Input::Receive(now, receive)))
        });
        if self.check_crypto().is_err() {
            return;
        }
        match result {
            Some(Some(Ok(()))) => self.drain(now),
            Some(Some(Err(e))) => self.fail(cold::text(format_args!(
                "the media stack refused a datagram: {e}"
            ))),
            Some(None) => {}
            None => {
                self.stack_panicked("the media stack panicked on a datagram");
            }
        }
    }

    /// THE ONE WAY INTO THE MEDIA STACK. Every call this framing makes into str0m (the stack itself, its SDP
    /// parsers and writers, its channels) runs here, and `self.rtc` is named nowhere else (check: `grep -n
    /// 'self\.rtc\|f\.rtc' framing.rs` finds this function and nothing more). A panic inside the stack is
    /// caught: the stack is then poisoned and no later call reaches it, not even `disconnect`, and the caller
    /// ends the association ([`Self::stack_panicked`]). `None` = the stack panicked (now or before).
    /// The panic payload is dropped unread: it can carry peer bytes, and nothing of it is kept. The default
    /// panic hook still prints the panic's message and place to the process's stderr; that text can quote
    /// peer-fed data, so a host that collects stderr treats it as untrusted. Containment needs the shipped
    /// artifact built `panic = "unwind"` (the workspace profiles set no `panic` key).
    fn guard<T>(&mut self, call: impl FnOnce(&mut Rtc) -> T) -> Option<T> {
        if self.poisoned {
            return None;
        }
        #[cfg(test)]
        let inject = PANIC_ON_STACK_CALL.with(|n| {
            let left = n.get();
            n.set(left.saturating_sub(1));
            left == 1
        });
        let rtc = &mut self.rtc;
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            #[cfg(test)]
            assert!(!inject, "the test seam panics the media stack");
            call(rtc)
        }));
        if let Ok(value) = caught {
            Some(value)
        } else {
            self.poisoned = true;
            None
        }
    }

    /// The media stack panicked on `why`'s call ([`Self::guard`] returned `None`): the association fails and
    /// ends, without touching the stack again. Returns the failure for a caller that refuses with it.
    fn stack_panicked(&mut self, why: &'static str) -> Failed {
        self.poisoned = true;
        self.fail(why.into());
        self.ended = true;
        why.into()
    }

    /// [`Self::stack_panicked`] for a description the stack panicked on.
    fn described_panic(&mut self) -> Failed {
        self.stack_panicked(STACK_PANICKED_ON_DESCRIPTION)
    }

    /// Remember a nominating check, holding the set bounded (a flood of checks evicts the set,
    /// never grows it).
    fn track(&mut self, txid: [u8; 12], path: u32) {
        if self.nominating.len() >= MAX_NOMINATING {
            self.nominating.clear();
        }
        self.nominating.insert(txid, path);
    }

    /// The accepting end sent its own check `txid` on `path`; held bounded like [`Self::track`].
    fn check_sent(&mut self, txid: [u8; 12], path: u32) {
        if self.checking.len() >= MAX_NOMINATING {
            self.checking.clear();
        }
        self.checking.insert(txid, path);
    }

    /// A check the accepting end sent on `path` came back answered, genuine: the far address returned
    /// what this end sent it. A path the far end also nominated is proven now.
    fn own_check_answered(&mut self, path: u32) {
        if !self.paths.contains_key(&path) {
            return;
        }
        self.answered.insert(path);
        if self.nominated.contains(&path) {
            self.nominate(path);
        }
    }

    /// The far end nominated `path` to the accepting end (its check, answered by the media stack). An
    /// answered inbound request is no return routability, so the path is proven only once a check of
    /// this end's own was answered on it ([`Self::own_check_answered`]).
    fn far_nominated(&mut self, path: u32) {
        if !self.paths.contains_key(&path) {
            return;
        }
        self.nominated.insert(path);
        if self.answered.contains(&path) {
            self.nominate(path);
        }
    }

    /// The media stack's checks passed on the pair it nominated, on `path`: the host is owed the proof
    /// (PATH_PROVEN, once while it judges it) and the bind, which goes out once the host verified the
    /// path ([`Self::take_request`]).
    fn nominate(&mut self, path: u32) {
        if !self.verified_paths.contains(&path)
            && self.proofs.len() < MAX_QUEUED
            && self.proven.insert(path)
        {
            self.proofs.push_back(path);
        }
        // A later proof must not displace a pending bind for the path running DTLS.
        if self.secured.is_some_and(|secured| secured != path) {
            return;
        }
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
        if let Some((mid, clock)) = self.media_by_stream.get_mut(&stream) {
            if bytes.is_empty() {
                return Ok(());
            }
            if !(self.verified && self.keyed) || self.failed_sids.contains(&stream) {
                return Ok(());
            }
            let (mid, at) = (*mid, *clock);
            // Outer `Option`: the stack had a writer for the line; inner: the line carries Opus.
            let Some(wrote) = self.guard(|rtc| {
                let writer = rtc.writer(mid)?;
                let pt: Option<Pt> = writer
                    .payload_params()
                    .find(|p| p.spec().codec == Codec::Opus)
                    .map(|p| p.pt());
                Some(pt.map(|pt| {
                    writer.write(
                        pt,
                        now,
                        MediaTime::new(at, Frequency::FORTY_EIGHT_KHZ),
                        bytes,
                    )
                }))
            }) else {
                return Err(self.stack_panicked("the media stack panicked on a media frame"));
            };
            let Some(wrote) = wrote else {
                return Ok(());
            };
            if let Some((_, clock)) = self.media_by_stream.get_mut(&stream) {
                *clock = clock.wrapping_add(opus_samples(bytes));
            }
            let Some(written) = wrote else {
                self.fail_stream(stream, "the media line carries no Opus");
                self.drain(now);
                return self.check_crypto();
            };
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
            self.fail_stream(stream, MESSAGE_TOO_LARGE);
            self.drain(now);
            return self.check_crypto();
        }

        let queued = self.held.get(&stream).is_some_and(|q| !q.is_empty());
        let written = if queued {
            None
        } else {
            self.channel_write(id, text, bytes)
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
            // The queue keeps this copy until the media stack takes the message, then releases it.
            let mut copy = SecureVec::with_capacity(bytes.len()).unwrap_or_default();
            copy.extend_from_slice(bytes);
            held.push_back((text, copy.into_vec()));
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
        self.live_media.remove(&stream);
        self.held.remove(&stream);
        self.full.remove(&stream);
        if self.channel_by_stream.contains_key(&stream) {
            self.finish_pending_channel();
        }
        let mut bytes = SecureVec::with_capacity(why.len()).unwrap_or_default();
        bytes.extend_from_slice(why.as_bytes());
        self.push_piece(Piece::flagged(stream, bytes.into_vec(), |p| &mut p.failed));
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
        let result = self.guard(|rtc| rtc.handle_input(Input::Timeout(now)));
        if self.check_crypto().is_err() {
            return;
        }
        match result {
            Some(Ok(())) => self.drain(now),
            Some(Err(e)) => self.fail(cold::text(format_args!("the media stack failed: {e}"))),
            None => {
                self.stack_panicked("the media stack panicked on the clock");
            }
        }
    }

    /// Close the association.
    pub fn finish(&mut self, now: Instant) {
        if self.check_crypto().is_err() {
            self.ended = true;
            return;
        }
        self.quiet = false;
        let _ = self.guard(|rtc| rtc.close());
        self.drain(now);
        self.ended = true;
    }

    fn check_crypto(&mut self) -> Result<(), Failed> {
        if crate::crypto::failed() {
            self.fail(CRYPTO_REFUSED.into());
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
        let _ = self.guard(|rtc| rtc.disconnect());
        self.failed = Some(why);
        self.routes.clear();
        self.pieces.clear();
        self.request = None;
        self.asked = None;
        self.terms = None;
        self.pending = None;
        // Each queue wipes its messages as it drops.
        self.held.clear();
        self.pending_keying = None;
        self.opened_buf.clear();
        self.next_timeout = None;
        self.stack_timeout = None;
        self.proofs.clear();
        self.nominating.clear();
        self.checking.clear();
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
        self.media_by_stream.insert(s, (mid, 0));
        self.live_media.insert(s);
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

    fn head(&mut self, stream: u64, fields: &[(&str, &str)]) {
        let size = fields.iter().map(|(n, v)| n.len() + 2 + v.len() + 2).sum();
        let mut block = SecureVec::with_capacity(size).unwrap_or_default();
        for (n, v) in fields {
            block.extend_from_slice(n.as_bytes());
            block.extend_from_slice(b": ");
            block.extend_from_slice(v.as_bytes());
            block.extend_from_slice(b"\r\n");
        }
        self.push_piece(Piece::flagged(stream, block.into_vec(), |p| &mut p.fields));
    }

    /// Run the media stack until it waits, collecting what it owes.
    fn drain(&mut self, now: Instant) {
        if self.check_crypto().is_err() {
            return;
        }
        self.now = Some(now);
        self.quiet = false;

        if std::mem::take(&mut self.retry_held) && !self.held.is_empty() {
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
            let polled = self.guard(|rtc| rtc.poll_output());
            if self.check_crypto().is_err() {
                return;
            }
            let out = match polled {
                Some(Ok(o)) => o,
                Some(Err(e)) => {
                    self.fail(cold::text(format_args!("the media stack failed: {e}")));
                    return;
                }
                None => {
                    self.stack_panicked("the media stack panicked while producing output");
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
            let polled = self.guard(|rtc| rtc.poll_output());
            if self.check_crypto().is_err() {
                return;
            }
            match polled {
                Some(Ok(Output::Timeout(t))) => debug_assert_eq!(Some(t), self.stack_timeout),
                None => {
                    self.stack_panicked("the media stack panicked on the idle check");
                    return;
                }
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
        match self.guard(|rtc| rtc.is_alive()) {
            Some(false) if self.failed.is_none() => self.ended = true,
            Some(_) => {}
            None => {
                self.stack_panicked("the media stack panicked on the liveness check");
            }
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
        while let Some((text, mut bytes)) = self.held.get_mut(&stream).and_then(|q| q.pop_front()) {
            let written = self.write_held(id, text, &bytes);
            if self.check_crypto().is_err() {
                release(&mut bytes);
                return;
            }
            let sent = match written {
                Some(result) => match result {
                    Ok(sent) => sent,
                    Err(e) => {
                        release(&mut bytes);
                        let why = cold::text(format_args!("the channel refused the message: {e}"));
                        refused = Some(why);
                        break;
                    }
                },
                None => false,
            };
            if !sent {
                match self.held.get_mut(&stream) {
                    Some(q) => q.push_front((text, bytes)),
                    None => release(&mut bytes),
                }
                break;
            }
            // The media stack has its copy: this one is wiped as it goes.
            release(&mut bytes);
        }
        if let Some(why) = refused {
            self.fail_stream(stream, &why);
            return;
        }
        let left = self.held.get(&stream).map_or(0, Held::len);
        if left == 0 {
            self.held.remove(&stream);
        }
        if left <= LOW_WATER && self.full.remove(&stream) {
            self.push_piece(Piece::flagged(stream, Vec::new(), |p| &mut p.writable));
        }
    }

    /// One held message handed to the media stack's channel: `None` when the channel is gone.
    fn write_held(
        &mut self,
        id: ChannelId,
        text: bool,
        bytes: &[u8],
    ) -> Option<Result<bool, str0m::RtcError>> {
        #[cfg(test)]
        if REFUSE_NEXT_HELD_WRITE.with(|refuse| refuse.replace(false)) {
            return Some(Err(str0m::RtcError::Io(std::io::Error::other(
                "the test seam refused the write",
            ))));
        }
        self.channel_write(id, text, bytes)
    }

    /// One message to the media stack's channel `id`: `None` when the channel is gone or the stack
    /// panicked on it (then the association has ended, [`Self::stack_panicked`]).
    fn channel_write(
        &mut self,
        id: ChannelId,
        text: bool,
        bytes: &[u8],
    ) -> Option<Result<bool, str0m::RtcError>> {
        let written = self.guard(|rtc| rtc.channel(id).map(|mut ch| ch.write(!text, bytes)));
        if written.is_none() {
            self.stack_panicked("the media stack panicked on a channel write");
        }
        written.flatten()
    }

    fn transmit(&mut self, to: SocketAddr, bytes: Vec<u8>) {
        // Held as a route from here, so every path that drops the datagram unsent wipes it.
        let mut route = Route {
            frame: bytes,
            path: 0,
            lane: Lane::Clear,
        };
        if self.routes.len() >= MAX_QUEUED {
            return;
        }
        if stun::is_stun(&route.frame) {
            let Some(path) = self.addrs.get(&to).copied() else {
                return;
            };
            match stun::read(&route.frame) {
                Some(Check::Success { txid })
                    if self.side == Side::Accept && self.nominating.remove(&txid) == Some(path) =>
                {
                    self.far_nominated(path);
                }
                Some(Check::Request {
                    txid,
                    nominates: true,
                }) if self.side == Side::Dial => {
                    self.track(txid, path);
                }
                Some(Check::Request { txid, .. }) if self.side == Side::Accept => {
                    self.check_sent(txid, path);
                }
                _ => {}
            }
            route.path = path;
            self.routes.push_back(route);
            return;
        }
        if self.bound == 0 {
            return;
        }
        route.lane = if shim::is_seal(&route.frame) {
            Lane::Secured
        } else if self.verified && self.keyed {
            Lane::Clear
        } else {
            return;
        };
        route.path = self.bound;
        self.routes.push_back(route);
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
            Event::ChannelBufferedAmountLow(_) => self.retry_held = !self.held.is_empty(),
            Event::ChannelOpen(id, label) => {
                let s = self.channel_stream(id);
                if self.failed_sids.contains(&s) {
                    self.finish_pending_channel();
                    return;
                }
                if label.contains(['\r', '\n']) {
                    self.fail_stream(s, "the far end's channel label holds a line break");
                    return;
                }
                self.retry_held |= self.held.contains_key(&s);
                if std::mem::take(&mut self.opening_channel_pending) {
                    self.head(s, &[("label", &label), ("opening-pending", "0")]);
                } else {
                    self.head(s, &[("label", &label)]);
                }
            }
            Event::ChannelData(d) => {
                // The far end's decrypted message, held as a piece from here: every path that
                // drops it unsent wipes it.
                let mut piece = Piece::message(0, d.data, !d.binary);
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
                piece.stream = s;
                self.push_piece(piece);
            }
            Event::ChannelClose(id) => {
                self.finish_pending_channel();
                if let Some(s) = self.channels.remove(&id) {
                    self.channel_by_stream.remove(&s);
                    self.held.remove(&s);
                    self.full.remove(&s);
                    if self.failed_sids.remove(&s) {
                        return;
                    }
                    self.push_piece(Piece::flagged(s, Vec::new(), |p| &mut p.end));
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
            Event::MediaData(mut d) => {
                self.media_frame(&d);
                // The decrypted frame: when this event holds the media stack's last reference to
                // it, it is wiped here (a frame the stack still shares is the stack's to free).
                if let Some(frame) = Arc::get_mut(&mut d.data) {
                    wipe(frame);
                }
            }
            Event::Closed => self.ended = true,
            _ => {}
        }
    }

    /// A decrypted media frame for the layer above, copied into a piece that wipes it on release.
    fn media_frame(&mut self, d: &str0m::media::MediaData) {
        if !(self.verified && self.keyed) || self.pieces.len() >= MAX_QUEUED_PAYLOADS {
            return;
        }
        if let Some(s) = self
            .medias
            .get(&d.mid)
            .copied()
            .filter(|s| !self.failed_sids.contains(s))
        {
            // The media stack shares the frame; the piece keeps this copy until the answer that
            // carries it is written, then releases it wiped. The copy is the wiping store's, sized
            // once; its allocation moves into the piece unchanged.
            let mut bytes = SecureVec::with_capacity(d.data.len()).unwrap_or_default();
            bytes.extend_from_slice(&d.data);
            self.push_piece(Piece::message(s, bytes.into_vec(), false));
        }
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

    /// A failed channel cannot carry the opening completion. Core reads this field
    /// even on a previously announced media stream, without adding another line.
    fn finish_pending_channel(&mut self) {
        if !std::mem::take(&mut self.opening_channel_pending) {
            return;
        }
        if let Some(&stream) = self.live_media.first() {
            self.head(stream, &[("opening-pending", "0")]);
        }
    }

    /// Core ended `stream` (refused, reset or stalled): its held messages are dropped and it takes no more
    /// messages. Silent: core already knows, so no failure piece is owed.
    pub fn refuse_stream(&mut self, stream: u64) {
        // Even an already closed channel may have undelivered records under backpressure.
        let mut completion = false;
        self.pieces.remove_key(stream, |piece| {
            completion |= piece.fields && piece.bytes().ends_with(b"opening-pending: 0\r\n");
        });
        if self.carries(stream) {
            self.failed_sids.insert(stream);
            self.live_media.remove(&stream);
            self.held.remove(&stream);
            self.full.remove(&stream);
        }
        if completion || self.channel_by_stream.contains_key(&stream) {
            self.opening_channel_pending |= completion;
            self.finish_pending_channel();
        }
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
            && (!self.routes.is_empty()
                || !self.pieces.is_empty()
                || !self.proofs.is_empty()
                || self.terms.is_some())
    }

    /// The path request, taken once the host verified its path (it binds no other). A request that would
    /// bind away from the secured path is dropped: secured datagrams would have no security on the new
    /// path and core drops them, so the data channels go silent while media still flows.
    pub fn take_request(&mut self) -> Option<Request> {
        self.check_crypto().ok()?;
        let ready = self
            .request
            .is_some_and(|r| self.verified_paths.contains(&target(r)));
        if !ready {
            return None;
        }
        let r = self.request.take()?;
        let strands = self.secured.is_some_and(|s| s != target(r));
        if strands {
            None
        } else {
            Some(r)
        }
    }

    /// The host was asked to run DTLS on `path` (SECURE): its security belongs to that path alone.
    pub fn secured_on(&mut self, path: u32) {
        if self.secured.is_none() {
            self.secured = Some(path);
            // Several nominations can be awaiting verification. Restore the one core selected.
            if self.proven.contains(&path) {
                self.nominate(path);
            }
        }
    }

    /// Put a taken path request back (the host's answer had no room for it).
    pub fn unrequest(&mut self, r: Request) {
        if self.check_crypto().is_ok() && self.request.is_none() {
            self.request = Some(r);
        }
    }

    /// The next path owed a PATH_PROVEN: the media stack's checks passed on its nominated pair.
    pub fn next_proof(&mut self) -> Option<u32> {
        self.check_crypto().ok()?;
        self.proofs.pop_front()
    }

    /// Put a taken path proof back at the front (the host's answer had no room for it).
    pub fn unproof(&mut self, path: u32) {
        if self.check_crypto().is_ok() {
            self.proofs.push_front(path);
        }
    }

    /// The host verified `path` (it accepted the proof: it heard from the path's address after it
    /// sent to it).
    pub fn path_verified(&mut self, path: u32) {
        if self.paths.contains_key(&path) {
            self.verified_paths.insert(path);
        }
    }

    /// The host rejected a step on `path` (a proof for an address it never heard from after sending
    /// to it, a bind, or DTLS): the path is no longer counted verified, and a later nomination may
    /// prove it again. If `path` is the secured path, the association fails so the caller can
    /// establish a fresh DTLS session instead of binding an unsecured replacement.
    pub fn path_rejected(&mut self, path: u32) {
        self.proven.remove(&path);
        self.verified_paths.remove(&path);
        // A bind asked for the path is no longer outstanding: once it is verified again, the next
        // nomination asks for it anew.
        if self.asked.is_some_and(|r| target(r) == path) {
            self.asked = None;
        }
        if self.request.is_some_and(|r| target(r) == path) {
            self.request = None;
        }
        if self.secured == Some(path) {
            self.fail("the secured path was lost or rejected".into());
        }
    }

    /// Everything learnt about `path` (its checks, answers, nomination, proof, verification and
    /// any bind asked for it), forgotten: the path's address is gone or changed.
    fn forget(&mut self, path: u32) {
        self.path_rejected(path);
        self.routes.forget(path);
        self.answered.remove(&path);
        self.nominated.remove(&path);
        self.checking.forget(path);
        self.nominating.forget(path);
        self.proofs.forget(path);
    }

    /// The host forgot `path`: its address has no path any more, so nothing is sent to it.
    pub fn path_gone(&mut self, path: u32) {
        self.forget(path);
        if let Some(addr) = self.paths.remove(&path) {
            if self.addrs.get(&addr) == Some(&path) {
                self.addrs.remove(&addr);
            }
        }
    }

    /// The host's egress judgement denied `addr`: the candidate is dropped. It is never named again
    /// and, holding no path, never sent to. Duplicate denials stay idempotent; a new distinct denial
    /// once the history is at capacity fails the association rather than forgetting the denial.
    pub fn target_denied(&mut self, addr: SocketAddr) {
        if let Some(path) = self.addrs.get(&addr).copied() {
            self.path_gone(path);
        }
        if self.denied.contains(&addr) {
            return;
        }
        if self.denied.len() >= MAX_QUEUED {
            self.fail("the association's denied target history reached its capacity".into());
            return;
        }
        self.denied.insert(addr);
    }

    /// Whether `addr` is still to be named to the host (PATH_TARGET): it has no path and was not denied.
    #[must_use]
    pub fn may_target(&self, addr: SocketAddr) -> bool {
        !self.addrs.contains_key(&addr) && !self.denied.contains(&addr)
    }

    /// The rendezvous terms, taken.
    pub fn take_terms(&mut self) -> Option<Terms> {
        self.check_crypto().ok()?;
        self.terms.take()
    }

    /// Put taken rendezvous terms back (the host's answer had no room for them).
    pub fn unterms(&mut self, t: Terms) {
        if self.check_crypto().is_ok() && self.terms.is_none() {
            self.terms = Some(t);
        }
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
        self.pending_keying.is_some()
    }
}

fn target(r: Request) -> u32 {
    match r {
        Request::Bind(p) | Request::Rebind(_, p) => p,
    }
}

// Test-only seam, absent from every non-test build: set, the next `flush_held` write fails as a
// write the media stack refuses, without the stack seeing the message. The str0m/SCTP stack has no
// input that refuses a write deterministically (it takes an empty message, and the peer's send size
// is past its send buffer), so the refusal branch's wipe is proven through this.
#[cfg(test)]
thread_local! {
    static REFUSE_NEXT_HELD_WRITE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

// Test-only seam, absent from every non-test build: set to `n`, the `n`th next call into the media stack
// panics, as a panic inside the stack would. The pinned stack has no input that panics (its fixes
// removed the ones known), so the containment of the framing is proven through this, independent of
// the pin. `0` = off.
#[cfg(test)]
thread_local! {
    static PANIC_ON_STACK_CALL: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
#[path = "tests/framing_tests.rs"]
mod tests;
