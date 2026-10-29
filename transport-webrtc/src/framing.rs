// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Per-association ICE, SRTP, and SCTP framing over str0m without ABI types.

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
use str0m::{Candidate, Event, IceConnectionState, IceCreds, Input, Output, Rtc, RtcError};

mod path_state;
use path_state::{IndexedQueue, Keyed, PathChecks, ProofQueue};

use crate::cold;
use crate::crypto::wipe;
use crate::secure::{release, SecureString, SecureVec};
use crate::shim;
use crate::stun::{self, Check};

/// Stream ID for local session descriptions.
pub const DESCRIPTION: u64 = 0;
/// Base stream ID for audio media lines (`MEDIA_BASE + index`).
pub const MEDIA_BASE: u64 = 1 << 32;

/// Admitted SRTP protection profiles (RFC 7714 §14.2).
pub const PROFILE_AEAD_AES_128_GCM: u32 = 0x0007;
pub const PROFILE_AEAD_AES_256_GCM: u32 = 0x0008;

const MAX_HELD: usize = 256;
/// Queue cap for routes, pieces, path history, and denied targets.
pub(crate) const MAX_QUEUED: usize = MAX_HELD * 4;
/// Cap on queued message and media payloads.
const MAX_QUEUED_PAYLOADS: usize = MAX_QUEUED - 1;
/// Cap for end, failure and writable notices: streams that stop together each still say so.
const MAX_QUEUED_NOTICES: usize = 2 * MAX_QUEUED;
/// Bytes of outbound channel messages one association holds back, over all its channels.
pub const MAX_HELD_BYTES: usize = 8 * 1024 * 1024;
/// Shared-byte watermarks for `STREAM_FULL` / `STREAM_WRITABLE` hysteresis across all channels.
const HIGH_WATER_BYTES: usize = MAX_HELD_BYTES * 3 / 4;
const LOW_WATER_BYTES: usize = MAX_HELD_BYTES / 4;
/// Maximum concurrent data channels per association.
pub const MAX_CHANNELS: usize = 64;
/// Consecutive nominations of a rival path without a bound-path nomination before rebinding.
const RIVAL_REBIND_THRESHOLD: u8 = 4;
/// Maximum remote `a=ice-ufrag:` length so `<local>:<remote>` stays within str0m's 128-byte STUN USERNAME cap.
const MAX_REMOTE_UFRAG: usize = 119;

const MAX_DRAIN_OUTPUTS: usize = 10_000;

/// str0m has no ICE "failed" state; treat prolonged disconnect (30 s, matching browsers) as terminal.
const ICE_FAILED_AFTER: Duration = Duration::from_secs(30);
const MAX_NOMINATING: usize = 64;
/// Caps parsed remote candidates so rendezvous terms fit in a single host frame buffer.
const MAX_CANDIDATES: usize = 32;
/// Matches str0m's default SCTP send buffer capacity; descriptions advertise it as `a=max-message-size`.
pub const MAX_MESSAGE: usize = 128 * 1024;
pub const MESSAGE_TOO_LARGE: &str = "a message larger than the channel can ever send";
/// str0m's SCTP drops empty writes while still advancing the stream sequence number, wedging the channel.
const EMPTY_REFUSED: &str = "an empty message, which the media stack cannot send";
const CRYPTO_REFUSED: &str = "the host refused a media crypto operation";
/// Longest channel label str0m can open: its 1500-byte channel-open message less the 12-byte header.
pub const MAX_LABEL: usize = 1500 - 12;
const LABEL_TOO_LONG: &str = "a channel label longer than a channel opening carries";
/// One RTP payload at str0m's default MTU. An Opus packet never spans RTP packets (RFC 7587 §4.2).
const MAX_AUDIO_FRAME: usize = 1120;
/// Lateness past which an audio frame resumes after a pause rather than follows the last one.
const AUDIO_GAP: Duration = Duration::from_millis(120);
/// Wait, once SCTP is up, for an in-band channel. A pre-negotiated one never announces itself.
const OPENING_WAIT: Duration = Duration::from_secs(2);
const STACK_PANICKED_ON_DESCRIPTION: &str = "the media stack panicked on a session description";
/// Per-channel held-message watermarks for `STREAM_FULL` / `STREAM_WRITABLE` hysteresis.
const HIGH_WATER: usize = 64;
const LOW_WATER: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Answers the offer (full ICE; runs its own checks for return routability).
    Accept,
    Dial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Clear,
    Secured,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Route {
    /// Includes the one-byte shim prefix on [`Lane::Secured`].
    frame: Vec<u8>,
    pub path: u32,
    pub lane: Lane,
}

impl Route {
    pub fn bytes(&self) -> &[u8] {
        match self.lane {
            Lane::Clear => &self.frame,
            Lane::Secured => &self.frame[1..],
        }
    }
}

/// Wipes peer-bound/DTLS-plaintext datagram bytes on drop.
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

/// The bytes of a [`Piece`]: its own, or a received media frame kept in the allocation the stack made for it.
pub enum Payload {
    Owned(Vec<u8>),
    /// Never shared: only an unshared `Arc` can be wiped, so [`Payload::frame`] admits no other and `clone` copies.
    Frame(Arc<[u8]>),
}

impl Payload {
    fn copied(bytes: &[u8]) -> Self {
        Self::Owned(SecureVec::from(bytes).into_vec())
    }

    /// Takes a frame over without a copy. One something else still holds could not be wiped here, so it is copied.
    fn frame(mut data: Arc<[u8]>) -> Self {
        if Arc::get_mut(&mut data).is_some() {
            Self::Frame(data)
        } else {
            Self::copied(&data)
        }
    }

    fn wipe(&mut self) {
        match self {
            Self::Owned(bytes) => release(bytes),
            Self::Frame(frame) => {
                if let Some(bytes) = Arc::get_mut(frame) {
                    wipe(bytes);
                    #[cfg(test)]
                    wiped_frames::note(bytes);
                }
            }
        }
    }
}

/// What each wiped frame's allocation held afterwards, by its address.
#[cfg(test)]
mod wiped_frames {
    use std::cell::RefCell;

    thread_local! {
        static SEEN: RefCell<Vec<(usize, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn note(bytes: &[u8]) {
        SEEN.with_borrow_mut(|seen| seen.push((bytes.as_ptr() as usize, bytes.to_vec())));
    }

    pub(super) fn take() -> Vec<(usize, Vec<u8>)> {
        SEEN.take()
    }
}

impl From<Vec<u8>> for Payload {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Owned(bytes)
    }
}

impl std::ops::Deref for Payload {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::Frame(frame) => frame,
        }
    }
}

impl Clone for Payload {
    fn clone(&self) -> Self {
        Self::copied(self)
    }
}

impl PartialEq for Payload {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for Payload {}

#[derive(Clone, PartialEq, Eq)]
pub struct Piece {
    pub stream: u64,
    pub payload: Payload,
    pub fields: bool,
    pub text: bool,
    /// Marks `STREAM_END` (distinct from an empty message).
    pub end: bool,
    /// Marks single-stream failure; `payload` holds the non-secret reason.
    pub failed: bool,
    /// Marks `STREAM_WRITABLE` after backpressure clears.
    pub writable: bool,
}

impl Keyed for Piece {
    type Key = u64;

    fn key(&self) -> u64 {
        self.stream
    }
}

impl Piece {
    fn message(stream: u64, payload: impl Into<Payload>, text: bool) -> Self {
        Self {
            stream,
            payload: payload.into(),
            fields: false,
            text,
            end: false,
            failed: false,
            writable: false,
        }
    }

    fn flagged(stream: u64, payload: Vec<u8>, flag: fn(&mut Self) -> &mut bool) -> Self {
        let mut piece = Self::message(stream, payload, false);
        *flag(&mut piece) = true;
        piece
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.payload
    }

    /// A channel message or a media frame, not a record about its stream or the description.
    #[must_use]
    pub fn is_message(&self) -> bool {
        !(self.fields || self.end || self.failed || self.writable) && self.stream != DESCRIPTION
    }

    #[cfg(test)]
    pub fn into_bytes(self) -> SecureVec {
        SecureVec::from(self.bytes())
    }
}

/// Wipes SDP credentials and decrypted channel/media payloads on drop.
impl Drop for Piece {
    fn drop(&mut self) {
        self.payload.wipe();
    }
}

/// Per-channel outbound queue of `(text, bytes)`; unsent messages are wiped on drop.
#[derive(Default)]
struct Held {
    messages: VecDeque<(bool, Vec<u8>)>,
    bytes: usize,
}

impl Held {
    fn push_back(&mut self, message: (bool, Vec<u8>)) {
        self.bytes += message.1.len();
        self.messages.push_back(message);
    }

    fn push_front(&mut self, message: (bool, Vec<u8>)) {
        self.bytes += message.1.len();
        self.messages.push_front(message);
    }

    fn pop_front(&mut self) -> Option<(bool, Vec<u8>)> {
        let message = self.messages.pop_front()?;
        self.bytes -= message.1.len();
        Some(message)
    }

    fn len(&self) -> usize {
        self.messages.len()
    }

    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = &(bool, Vec<u8>)> {
        self.messages.iter()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        for (_, bytes) in &mut self.messages {
            release(bytes);
        }
    }
}

/// What flushing one channel did to the media stack.
#[derive(Clone, Copy, Default)]
struct Flushed {
    /// The stack took a message, or the channel was closed: it has output to hand over.
    stirred: bool,
    /// The stack had no room for the channel's next message.
    no_room: bool,
}

/// One outbound audio line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Line {
    mid: Mid,
    /// The next frame's 48 kHz timestamp.
    clock: u64,
    /// When the audio sent so far ends.
    ends: Option<Instant>,
}

impl std::fmt::Debug for Piece {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("Piece");
        d.field("stream", &self.stream);
        if self.stream == DESCRIPTION {
            d.field("bytes", &"<redacted session description>");
        } else if self.failed {
            d.field("bytes", &self.bytes());
        } else {
            d.field(
                "bytes",
                &format_args!("<redacted {} bytes>", self.bytes().len()),
            );
        }
        d.field("fields", &self.fields)
            .field("text", &self.text)
            .field("end", &self.end)
            .field("failed", &self.failed)
            .field("writable", &self.writable)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Bind(u32),
    Rebind(u32, u32),
}

/// Settled DTLS role, peer fingerprint, and remote UDP candidates (no ICE credentials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    pub initiates: bool,
    pub peer_fingerprint: [u8; 32],
    pub candidates: Candidates,
}

pub type Candidates = Vec<SocketAddr>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opening {
    pub channels: Vec<String>,
    pub audio: bool,
}

pub type Failed = Cow<'static, str>;

/// Max SDP fingerprint length: `sha-512 ` + 64 colon-separated octets.
const FINGERPRINT_ROOM: usize = 8 + 64 * 3;

struct Fingerprint {
    bytes: [u8; FINGERPRINT_ROOM],
    len: usize,
}

impl Fingerprint {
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

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }
}

const CANDIDATE_LINE_CAPACITY: usize = 96;

pub struct Framing {
    side: Side,
    /// Whether this end nominates: the dialling end, and the accepting end of an ICE-lite offer.
    controlling: bool,
    rtc: Rtc,
    /// True once SDP offer/answer settled and str0m accepts shim relay frames.
    settled: bool,
    pending_keying: Option<SecureVec>,
    opened_buf: SecureVec,
    local: Option<SocketAddr>,
    local_creds: IceCreds,
    fingerprint: Fingerprint,
    remote_secret: Option<SecureString>,
    remote_user: Option<SecureString>,
    peer_fingerprint: Option<[u8; 32]>,
    /// Space-separated media kinds from the initial offer (must remain invariant across ICE restarts).
    media_kinds: String,
    stun_scratch: Vec<u8>,
    pending: Option<SdpPendingOffer>,
    described: bool,
    paths: HashMap<u32, SocketAddr>,
    addrs: HashMap<SocketAddr, u32>,
    bound: u32,
    verified: bool,
    keyed: bool,
    ice: IceConnectionState,
    nominating: PathChecks,
    checking: PathChecks,
    /// Paths where our own STUN check received a verified Binding success (return routability).
    answered: HashSet<u32>,
    /// Paths the remote end nominated to a controlled peer, awaiting `answered` before proof.
    nominated: HashSet<u32>,
    /// Every path nominated since the last ICE restart.
    followed: HashSet<u32>,
    /// Highest STUN PRIORITY observed on each path's nominating checks.
    path_priority: HashMap<u32, u32>,
    /// Consecutive nominations of a rival path since the bound path was last nominated.
    rivals: HashMap<u32, u8>,
    proofs: ProofQueue,
    proven: HashSet<u32>,
    verified_paths: HashSet<u32>,
    denied: HashSet<SocketAddr>,
    /// Path running host DTLS (`SECURE`). Core moves DTLS from the bound path to the one that replaces it (RFC 8842
    /// §6), so no other path is asked for until this one is bound.
    secured: Option<u32>,
    asked: Option<Request>,
    request: Option<Request>,
    terms: Option<Terms>,
    routes: IndexedQueue<Route>,
    pieces: IndexedQueue<Piece>,
    channels: HashMap<ChannelId, u64>,
    channel_by_stream: HashMap<u64, ChannelId>,
    held: HashMap<u64, Held>,
    /// The bytes of every message in `held`.
    held_bytes: usize,
    /// The streams of `held`, in the order they get the send buffer's free room.
    waiting: IndexedQueue<u64>,
    retry_held: bool,
    /// The stack was told to close a channel and has not been polled since.
    closing: bool,
    dialled: Vec<ChannelId>,
    full: HashSet<u64>,
    failed_sids: HashSet<u64>,
    next_channel: u64,
    /// Mixed offers must publish channel metadata before core mirrors their opening.
    opening_channel_pending: bool,
    /// When the opening is complete without the channel it waits for.
    opening_due: Option<Instant>,
    medias: HashMap<Mid, u64>,
    media_by_stream: HashMap<u64, Line>,
    live_media: BTreeSet<u64>,
    next_timeout: Option<Instant>,
    stack_timeout: Option<Instant>,
    /// True when str0m drained to `Output::Timeout` with no new input since; enables [`Self::idle`].
    quiet: bool,
    disconnected_since: Option<Instant>,
    now: Option<Instant>,
    failed: Option<Failed>,
    ended: bool,
    aborted: bool,
    /// Set after a caught str0m panic; prevents any further calls into `self.rtc`.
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
    /// Wipes the local ICE password on drop.
    fn drop(&mut self) {
        drop(SecureString::from(std::mem::take(
            &mut self.local_creds.pass,
        )));
    }
}

/// Decodes one RFC 4572 §5 fingerprint octet (strictly two hex digits).
fn hex_pair(s: &str) -> Option<u8> {
    let octet = hex_decode(s.as_bytes())?;
    (octet.len() == 1).then(|| octet.as_slice()[0])
}

fn values<'a>(description: &'a str, prefix: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    description
        .lines()
        .filter_map(move |l| l.trim_end_matches('\r').strip_prefix(prefix))
}

fn media_kinds(description: &str) -> impl Iterator<Item = &str> + '_ {
    values(description, "m=").map(|v| v.split_whitespace().next().unwrap_or(""))
}

/// The session part, then each `m=` section, line ends kept.
fn sections(description: &str) -> impl Iterator<Item = &str> + '_ {
    let mut rest = description;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let end = rest.find("\nm=").map_or(rest.len(), |at| at + 1);
        let (section, after) = rest.split_at(end);
        rest = after;
        Some(section)
    })
}

fn section_mid(section: &str) -> Option<&str> {
    values(section, "a=mid:").next().map(str::trim)
}

/// The `at`th word of a section's `m=` line: 0 the kind, 1 the port, 2 the protocol, 3 the first format.
fn media_word(section: &str, at: usize) -> Option<&str> {
    let line = section.strip_prefix("m=")?.lines().next()?;
    line.split_whitespace().nth(at)
}

/// Whether the media stack took none of an offered section's formats: it writes the line without any.
fn unusable(section: &str) -> bool {
    media_word(section, 0).is_some() && media_word(section, 3).is_none()
}

/// Writes an unusable section as refused: port 0 and one offered format, which every `m=` line needs (RFC 8866 §5.14).
fn refuse_section(bytes: &mut SecureVec, section: &str, offer: &str) {
    let mid = section_mid(section).unwrap_or_default();
    let format = sections(offer)
        .filter(|s| s.starts_with("m="))
        .find(|s| section_mid(s) == Some(mid))
        .and_then(|s| media_word(s, 3))
        .unwrap_or("0");
    let _ = std::io::Write::write_fmt(
        bytes,
        format_args!(
            "m={} 0 {} {format}\r\nc=IN IP4 0.0.0.0\r\na=mid:{mid}\r\na=inactive\r\n",
            media_word(section, 0).unwrap_or_default(),
            media_word(section, 2).unwrap_or_default(),
        ),
    );
}

/// Writes the bundle group without the refused sections (RFC 8843 §7.3.3).
fn bundle(bytes: &mut SecureVec, mids: &str, description: &str) {
    let mut lead: &[u8] = b"a=group:BUNDLE ";
    for mid in mids.split_whitespace() {
        if sections(description).any(|s| unusable(s) && section_mid(s) == Some(mid)) {
            continue;
        }
        bytes.extend_from_slice(lead);
        bytes.extend_from_slice(mid.as_bytes());
        lead = b" ";
    }
    if lead == b" " {
        bytes.extend_from_slice(b"\r\n");
    }
}

/// Normalizes an SDP answer whose refused (port 0) m-lines are omitted from `a=group:BUNDLE` so str0m's
/// positional BUNDLE check matches each m-line while still treating port-0 lines as refused.
fn normalize_refused_bundle(description: &str) -> Option<SecureString> {
    let session = sections(description).next()?;
    let bundle_line = values(session, "a=group:BUNDLE ").next()?;
    // Verify existing bundle mids are an ordered subsequence of m-line mids, and at least one
    // missing mid belongs to a refused (port 0) section.
    let mut m_iter = sections(description).filter(|s| s.starts_with("m="));
    for bmid in bundle_line.split_whitespace() {
        let mut matched = false;
        for section in &mut m_iter {
            let mid = section_mid(section)?;
            if mid == bmid {
                matched = true;
                break;
            }
        }
        if !matched {
            return None;
        }
    }
    let mut has_missing_refused = false;
    for section in sections(description).filter(|s| s.starts_with("m=")) {
        let mid = section_mid(section)?;
        let refused = media_word(section, 1) == Some("0")
            && !section
                .lines()
                .any(|line| line.trim_end_matches('\r') == "a=bundle-only");
        if refused && !bundle_line.split_whitespace().any(|b| b == mid) {
            has_missing_refused = true;
        }
    }
    if !has_missing_refused {
        return None;
    }
    let mut out = SecureString::with_capacity(description.len() + 64);
    let mut replaced = false;
    for line in description.split_inclusive('\n') {
        if !replaced && line.starts_with("a=group:BUNDLE ") {
            replaced = true;
            out.push_str("a=group:BUNDLE");
            for section in sections(description).filter(|s| s.starts_with("m=")) {
                if let Some(mid) = section_mid(section) {
                    out.push(' ');
                    out.push_str(mid);
                }
            }
            out.push_str("\r\n");
        } else {
            out.push_str(line);
        }
    }
    Some(out)
}

/// Whether the far end is ICE-lite, read as the media stack reads it: a session-level attribute.
fn ice_lite(description: &str) -> bool {
    sections(description)
        .next()
        .is_some_and(|session| session.lines().any(|line| line == "a=ice-lite"))
}

/// Whether an SCTP packet shows the association up: its first chunk is DATA, COOKIE ECHO or COOKIE ACK (RFC 9260 §3).
fn sctp_is_up(packet: &[u8]) -> bool {
    matches!(packet.get(12), Some(0 | 10 | 11))
}

/// How long `samples` of 48 kHz audio play.
fn playtime(samples: u64) -> Duration {
    Duration::from_micros(samples * 1000 / 48)
}

/// Promotes first-media transport overrides to session level before handing SDP to str0m.
fn transport_description(description: &str) -> SecureString {
    let Some(at) = description.find("\nm=").map(|n| n + 1) else {
        return SecureString::from(description);
    };
    let (session, media) = description.split_at(at);
    let first_media = media.find("\nm=").map_or(media, |end| &media[..end]);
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

type Remote = (SecureString, SecureString, [u8; 32], Candidates);

fn read_remote(description: &str) -> Result<Remote, Failed> {
    let raw_user = values(description, "a=ice-ufrag:")
        .next()
        .map(|v| v.trim_end_matches('\r'))
        .filter(|v| !v.trim().is_empty())
        .ok_or("the far end's description has no check user")?;
    if raw_user.len() > MAX_REMOTE_UFRAG {
        return Err("the far end's check user is too long".into());
    }
    let user = SecureString::from(raw_user);
    let secret = SecureString::from(
        values(description, "a=ice-pwd:")
            .next()
            .map(|v| v.trim_end_matches('\r'))
            .filter(|v| !v.trim().is_empty())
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

/// Matches str0m's exact lowercase `a=setup:` parsing so core's DTLS role agrees with str0m.
fn initiates(description: &str) -> bool {
    values(description, "a=setup:")
        .map(|v| v.trim_end_matches('\r'))
        .find(|v| matches!(*v, "actpass" | "active" | "passive"))
        == Some("passive")
}

/// Generates `n` random bytes as lowercase hex for ICE credentials (RFC 8445 §5.3).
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

/// Returns the 48 kHz sample count spanned by an Opus packet from its TOC byte (RFC 6716 §3.1).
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
        crate::crypto::install_fill();
        let local_creds = IceCreds {
            ufrag: credential(4)?.into_string(),
            pass: credential(16)?.into_string(),
        };
        let config = Rtc::builder().set_crypto_provider(Arc::new(crate::crypto::provider()));
        let mut config = shim::present(config)
            .set_local_ice_credentials(local_creds.clone())
            // Full ICE required: ICE-lite sends no outbound checks and cannot prove return routability.
            .set_ice_lite(false)
            .clear_codecs()
            .enable_opus(true, false);
        config = config.set_stats_interval(None);
        // Built from fixed local config only (no peer input), so unguarded construction is safe.
        let rtc = config.build(now);
        let mut f = Framing {
            side,
            controlling: side == Side::Dial,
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
            followed: HashSet::new(),
            path_priority: HashMap::new(),
            rivals: HashMap::new(),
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
            held_bytes: 0,
            waiting: IndexedQueue::new(),
            retry_held: false,
            closing: false,
            dialled: Vec::new(),
            full: HashSet::new(),
            failed_sids: HashSet::new(),
            next_channel: 1,
            opening_channel_pending: false,
            opening_due: None,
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
            aborted: false,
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
            f.describe(text, "");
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

    /// Replaces str0m's placeholder fingerprint with core's, states the message size this transport carries, refuses
    /// each section of which str0m took no format of `offer`, and injects the local host candidate if omitted.
    /// Pre-sizes a wiping buffer so SDP containing `a=ice-pwd:` does not reallocate.
    fn describe(&mut self, description: String, offer: &str) {
        let description = SecureString::from(description);
        let print = self.fingerprint.as_str();
        let stated = sections(&description)
            .any(|section| !unusable(section) && section.contains("a=candidate:"));
        let local = self.local.filter(|_| !stated);
        let prints = description.matches("a=fingerprint:").count();
        let secrets = values(&description, "a=ice-pwd:").count();
        let mut bytes = SecureVec::with_capacity(
            description.len()
                + prints * (print.len() + "a=fingerprint:\r\n".len())
                + secrets * CANDIDATE_LINE_CAPACITY,
        )
        .unwrap_or_default();
        for section in sections(&description) {
            if unusable(section) {
                refuse_section(&mut bytes, section, offer);
                continue;
            }
            for line in section.split_inclusive('\n') {
                if line.starts_with("a=fingerprint:") {
                    bytes.extend_from_slice(b"a=fingerprint:");
                    bytes.extend_from_slice(print.as_bytes());
                    bytes.extend_from_slice(b"\r\n");
                    continue;
                }
                if line.starts_with("a=max-message-size:") {
                    let _ = std::io::Write::write_fmt(
                        &mut bytes,
                        format_args!("a=max-message-size:{MAX_MESSAGE}\r\n"),
                    );
                    continue;
                }
                if let Some(mids) = line.strip_prefix("a=group:BUNDLE ") {
                    bundle(&mut bytes, mids, &description);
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
        }
        self.described = true;
        self.push_piece(Piece::message(DESCRIPTION, bytes.into_vec(), true));
    }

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

    pub fn paths(&mut self, paths: impl IntoIterator<Item = (u32, SocketAddr)>) {
        for (path, addr) in paths {
            self.point(path, addr);
        }
    }

    /// Maintains the bijection between path IDs and addresses, forgetting stale path state on remap.
    fn point(&mut self, path: u32, addr: SocketAddr) {
        if path == 0 || self.failed.is_some() {
            return;
        }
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
                self.repointed(path);
                if self.addrs.get(&old) == Some(&path) {
                    self.addrs.remove(&old);
                }
            }
        }
        if let Some(prev) = self.addrs.insert(addr, path) {
            if prev != path && self.paths.get(&prev) == Some(&addr) {
                self.paths.remove(&prev);
                self.repointed(prev);
            }
        }
    }

    pub fn rendezvous(&mut self, description: &[u8], now: Instant) -> Result<(), Failed> {
        self.check_crypto()?;
        self.quiet = false;
        let text =
            std::str::from_utf8(description).map_err(|_| "a description that is not text")?;
        const MAX_DESCRIPTION: usize = 32 * 1024;
        const MAX_FORMATS: usize = 128;
        if text.len() > MAX_DESCRIPTION
            || sections(text).any(|s| values(s, "a=rtpmap:").count() > MAX_FORMATS)
        {
            return Err("a description larger than this transport takes".into());
        }
        let normalized = transport_description(text);
        let text = normalized.as_str();
        // Refuse live m=application sections with unsupported protocols (e.g. TCP/DTLS/SCTP)
        // before handing to str0m, which otherwise stops parsing at the first unknown m-line.
        for section in sections(text).filter(|s| s.starts_with("m=application ")) {
            let active = media_word(section, 1).is_some_and(|port| port != "0")
                || section
                    .lines()
                    .any(|line| line.trim_end_matches('\r') == "a=bundle-only");
            if active && !matches!(media_word(section, 2), Some("UDP/DTLS/SCTP" | "DTLS/SCTP")) {
                return Err("an unsupported application transport protocol in description".into());
            }
        }
        let (remote_user, remote_secret, peer_fingerprint, candidates) = read_remote(text)?;
        match self.side {
            Side::Accept => {
                let restart = self.described;
                if restart {
                    self.restartable(text, &remote_user, &remote_secret, &peer_fingerprint)?;
                } else {
                    // A lite end never nominates, so the media stack takes the controlling role from it.
                    self.controlling = ice_lite(text);
                    self.opening_channel_pending = sections(text).any(|section| {
                        section.starts_with("m=application ")
                            && (media_word(section, 1).is_some_and(|port| port != "0")
                                || section
                                    .lines()
                                    .any(|line| line.trim_end_matches('\r') == "a=bundle-only"))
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
                self.describe(sdp, text);
            }
            Side::Dial => {
                let pending = self.pending.take().ok_or("an answer with no offer out")?;
                let bundled = normalize_refused_bundle(text);
                let answer_text = bundled.as_deref().unwrap_or(text);
                let Some(parsed) = self.guard(|_| SdpAnswer::from_sdp_string(answer_text)) else {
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
        self.terms = Some(Terms {
            initiates: initiates(text),
            peer_fingerprint,
            candidates,
        });
        self.flush_relay(now);
        self.drain(now);
        self.check_crypto()
    }

    /// Admits a second offer only as an RFC 8839 §4.4.1.1.1 ICE restart preserving DTLS cert and media lines.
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

    /// Rotates local ICE credentials after a restart and clears prior-generation check state.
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
        self.answered.clear();
        self.nominated.clear();
        self.followed.clear();
        self.path_priority.clear();
        self.rivals.clear();
        Ok(())
    }

    pub fn host(
        &mut self,
        bound: u32,
        verified: bool,
        keying: Option<(u32, &[u8])>,
        now: Instant,
    ) -> Result<(), Failed> {
        self.check_crypto()?;
        if bound != self.bound {
            if bound != 0 && self.secured == Some(self.bound) {
                self.secured = Some(bound);
            }
            self.bound = bound;
            self.rivals.clear();
            if self.asked.is_some_and(|r| target(r) == bound) {
                self.asked = None;
            }
            // Rebase any queued bind/rebind onto the newly bound path.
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
            match shim::keying_frame(material, profile) {
                Ok(frame) => self.pending_keying = Some(frame),
                // Core exports keys once: refusing them leaves an association that can never carry anything.
                Err(why) => {
                    self.fail(why.into());
                    return Err(why.into());
                }
            }
            self.keyed = true;
        }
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

    /// Relays deferred keying and `CONNECTED` once SDP settles (str0m rejects relay frames before then).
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
                    if bytes.len() > shim::MAX_PLAIN {
                        self.fail(
                            "a secured datagram exceeded the media stack's plaintext buffer".into(),
                        );
                        return;
                    }
                    let mut b = std::mem::take(&mut self.opened_buf);
                    shim::opened_frame(&mut b, bytes);
                    self.relay_one(&b, now);
                    // Wipe immediately rather than retaining plaintext until the next datagram.
                    b.clear();
                    self.opened_buf = b;
                    if self.opening_channel_pending
                        && self.opening_due.is_none()
                        && sctp_is_up(bytes)
                    {
                        self.opening_due = Some(now + OPENING_WAIT);
                    }
                    // SCTP acknowledgements can free space shared by all channels.
                    self.retry_held = !self.held.is_empty();
                    self.drain(now);
                }
            }

            Lane::Clear if shim::is_relay_range(bytes) => {}
            Lane::Clear if stun::is_stun(bytes) => {
                match stun::read(bytes) {
                    Some(Check::Request {
                        txid,
                        nominates: true,
                        priority,
                        ..
                    }) if !self.controlling => {
                        // A nomination only if the far end signed it as one.
                        let secret = self.local_creds.pass.as_bytes();
                        if stun::integrity_holds(bytes, secret, &mut self.stun_scratch) {
                            if let Some(prio) = priority {
                                self.path_priority.insert(path, prio);
                            }
                            self.track(txid, path);
                        }
                    }
                    Some(Check::Success { txid })
                        if self.controlling && self.nominating.get(&txid) == Some(&path) =>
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
                        if !self.controlling && self.checking.get(&txid) == Some(&path) =>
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
                if self.verified
                    && self.keyed
                    && path != 0
                    && (path == self.bound || self.verified_paths.contains(&path))
                {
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

    /// Sole entry into `self.rtc`: catches panics, poisons the stack, and drops payloads unread.
    /// Containment requires `panic = "unwind"` (default hook stderr may still quote peer data).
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

    fn stack_panicked(&mut self, why: &'static str) -> Failed {
        self.poisoned = true;
        self.fail(why.into());
        self.ended = true;
        why.into()
    }

    fn described_panic(&mut self) -> Failed {
        self.stack_panicked(STACK_PANICKED_ON_DESCRIPTION)
    }

    fn track(&mut self, txid: [u8; 12], path: u32) {
        if self.nominating.len() >= MAX_NOMINATING {
            self.nominating.clear();
        }
        self.nominating.insert(txid, path);
    }

    fn check_sent(&mut self, txid: [u8; 12], path: u32) {
        if self.checking.len() >= MAX_NOMINATING {
            self.checking.clear();
        }
        self.checking.insert(txid, path);
    }

    fn own_check_answered(&mut self, path: u32) {
        if !self.paths.contains_key(&path) {
            return;
        }
        self.answered.insert(path);
        if self.nominated.remove(&path) {
            self.nominate(path);
        }
    }

    /// Inbound nomination alone does not prove return routability; wait for [`Self::own_check_answered`].
    fn far_nominated(&mut self, path: u32) {
        if !self.paths.contains_key(&path) {
            return;
        }
        if self.answered.contains(&path) {
            self.nominate(path);
        } else {
            self.nominated.insert(path);
        }
    }

    /// Whether binding `path` would leave DTLS behind on a secured path that is not bound yet.
    fn strands(&self, path: u32) -> bool {
        self.secured
            .is_some_and(|secured| secured != path && secured != self.bound)
    }

    fn nominate(&mut self, path: u32) {
        if !self.verified_paths.contains(&path)
            && self.proofs.len() < MAX_QUEUED
            && self.proven.insert(path)
        {
            self.proofs.push_back(path);
        }
        let first = self.followed.insert(path);
        if self.strands(path) {
            return;
        }
        let want = if self.bound == 0 {
            Request::Bind(path)
        } else if self.bound == path {
            self.rivals.clear();
            if matches!(self.request, Some(Request::Rebind(_, _))) {
                self.request = None;
            }
            if matches!(self.asked, Some(Request::Rebind(_, _))) {
                self.asked = None;
            }
            return;
        } else if self.secured.is_some() {
            let lower_or_equal = self
                .path_priority
                .get(&self.bound)
                .zip(self.path_priority.get(&path))
                .is_some_and(|(&bound_prio, &cand_prio)| cand_prio <= bound_prio);
            if first && !lower_or_equal {
                Request::Rebind(self.bound, path)
            } else {
                // Every live nominated pair keeps being nominated, and aggressive nomination can
                // nominate a lower-priority pair while the bound pair is still active. Rebind only
                // after RIVAL_REBIND_THRESHOLD consecutive nominations with none of the bound path
                // in between.
                let count = self.rivals.entry(path).or_insert(0);
                *count = count.saturating_add(1);
                if *count < RIVAL_REBIND_THRESHOLD {
                    return;
                }
                Request::Rebind(self.bound, path)
            }
        } else {
            Request::Rebind(self.bound, path)
        };
        if self.asked != Some(want) {
            self.asked = Some(want);
            self.request = Some(want);
        }
    }

    pub fn emit(
        &mut self,
        stream: u64,
        bytes: &[u8],
        text: bool,
        now: Instant,
    ) -> Result<(), Failed> {
        self.check_crypto()?;
        self.quiet = false;
        if let Some(line) = self.media_by_stream.get(&stream).copied() {
            let live = self.verified && self.keyed && !self.failed_sids.contains(&stream);
            if bytes.is_empty() || bytes.len() > MAX_AUDIO_FRAME || !live {
                return Ok(());
            }
            return self.emit_audio(stream, line, bytes, now);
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

        let written = if !self.held.is_empty() {
            None
        } else {
            if self.keyed {
                self.advance(now)?;
            }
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
            self.hold(stream, text, bytes);
        }
        self.drain(now);
        self.check_crypto()
    }

    fn emit_audio(
        &mut self,
        stream: u64,
        mut line: Line,
        bytes: &[u8],
        now: Instant,
    ) -> Result<(), Failed> {
        self.advance(now)?;
        let late = line
            .ends
            .map_or(Duration::ZERO, |ends| now.saturating_duration_since(ends));
        let resumed = late > AUDIO_GAP;
        if resumed {
            let silent = u64::try_from(late.as_millis()).unwrap_or(u64::MAX);
            line.clock = line.clock.wrapping_add(silent.saturating_mul(48));
            line.ends = None;
        }
        let Line { mid, clock, .. } = line;
        let Some(wrote) = self.guard(|rtc| {
            let sending = rtc
                .media(mid)
                .is_some_and(|media| media.direction().is_sending());
            let writer = rtc.writer(mid)?;
            let pt: Option<Pt> = writer
                .payload_params()
                .find(|p| p.spec().codec == Codec::Opus)
                .map(|p| p.pt());
            let Some(pt) = pt else {
                return Some(None);
            };
            // The stack ends the association over a frame for a line the far end only sends on.
            if !sending {
                return None;
            }
            // With the marker bit set, these payload types read as RTCP (RFC 5761 §4).
            let marked = resumed && !(64..=95).contains(&*pt);
            Some(Some(writer.start_of_talkspurt(marked).write(
                pt,
                now,
                MediaTime::new(clock, Frequency::FORTY_EIGHT_KHZ),
                bytes,
            )))
        }) else {
            return Err(self.stack_panicked("the media stack panicked on a media frame"));
        };
        self.check_crypto()?;
        match wrote {
            // The far end takes no audio on this line: the frame is dropped.
            None => {}
            Some(None) => self.fail_stream(stream, "the media line carries no Opus"),
            // A full queue costs this frame, not the line.
            Some(Some(Ok(()) | Err(RtcError::WriteWithoutPoll))) => {
                let samples = opus_samples(bytes);
                line.clock = line.clock.wrapping_add(samples);
                line.ends = Some(line.ends.unwrap_or(now) + playtime(samples));
                self.media_by_stream.insert(stream, line);
                // The stack packs one queued frame per input.
                self.advance(now)?;
            }
            Some(Some(Err(e))) => self.fail_stream(
                stream,
                &cold::text(format_args!("the media frame was refused: {e}")),
            ),
        }
        self.drain(now);
        self.check_crypto()
    }

    /// Keeps a message until the stack has room for it; at a limit, the stream that reached it fails.
    fn hold(&mut self, stream: u64, text: bool, bytes: &[u8]) {
        let queued = self.held.get(&stream).map_or(0, Held::len);
        if queued >= MAX_HELD {
            self.fail_stream(stream, "too many messages held for the channel");
            return;
        }
        if self.held_bytes + bytes.len() > MAX_HELD_BYTES {
            self.fail_stream(stream, "too many bytes held for the association's channels");
            return;
        }
        let mut copy = SecureVec::with_capacity(bytes.len()).unwrap_or_default();
        copy.extend_from_slice(bytes);
        if !self.held.contains_key(&stream) {
            self.waiting.push_back(stream);
        }
        self.held
            .entry(stream)
            .or_default()
            .push_back((text, copy.into_vec()));
        self.held_bytes += bytes.len();
        if queued + 1 >= HIGH_WATER || self.held_bytes >= HIGH_WATER_BYTES {
            self.full.insert(stream);
        }
    }

    fn drop_held(&mut self, stream: u64) {
        if let Some(held) = self.held.remove(&stream) {
            self.held_bytes = self.held_bytes.saturating_sub(held.bytes);
        }
        self.waiting.forget(stream);
        self.full.remove(&stream);
    }

    /// Fails a single stream without ending the association or sibling streams.
    pub fn fail_stream(&mut self, stream: u64, why: &str) {
        if !self.carries(stream) || !self.failed_sids.insert(stream) {
            return;
        }
        self.live_media.remove(&stream);
        self.drop_held(stream);
        if self.channel_by_stream.contains_key(&stream) {
            self.finish_pending_channel();
            self.close_channel(stream);
        }
        self.push_failure(stream, why);
    }

    /// Fails a stream one of whose messages can never be delivered, even one that has closed since: what is still
    /// queued for it would arrive with a gap.
    pub fn fail_undeliverable(&mut self, stream: u64, why: &str) {
        self.pieces.forget(stream);
        if self.carries(stream) && !self.failed_sids.contains(&stream) {
            self.fail_stream(stream, why);
        } else {
            self.push_failure(stream, why);
        }
    }

    fn push_failure(&mut self, stream: u64, why: &str) {
        let mut bytes = SecureVec::with_capacity(why.len()).unwrap_or_default();
        bytes.extend_from_slice(why.as_bytes());
        self.push_piece(Piece::flagged(stream, bytes.into_vec(), |p| &mut p.failed));
    }

    /// Resets a channel's SCTP stream, so the far end sees it close. The next poll hands the reset over.
    fn close_channel(&mut self, stream: u64) {
        let Some(id) = self.channel_by_stream.get(&stream).copied() else {
            return;
        };
        if self.failed.is_some() {
            return;
        }
        self.quiet = false;
        self.closing = true;
        if self
            .guard(|rtc| rtc.direct_api().close_data_channel(id))
            .is_none()
        {
            self.stack_panicked("the media stack panicked on a channel close");
        }
    }

    #[must_use]
    pub fn carries(&self, stream: u64) -> bool {
        self.channel_by_stream.contains_key(&stream) || self.media_by_stream.contains_key(&stream)
    }

    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    #[must_use]
    pub fn stream_full(&self, stream: u64) -> bool {
        self.full.contains(&stream)
    }

    #[must_use]
    pub fn stream_ended(&self, stream: u64) -> bool {
        (1..self.next_channel).contains(&stream) && !self.channel_by_stream.contains_key(&stream)
    }

    #[must_use]
    pub fn stream_failed(&self, stream: u64) -> bool {
        self.failed_sids.contains(&stream)
    }

    pub fn timeout(&mut self, now: Instant) {
        if self.check_crypto().is_ok() && self.advance(now).is_ok() {
            self.drain(now);
        }
    }

    /// Moves the media stack's clock to `now`: it stamps and times what it sends by its last input.
    fn advance(&mut self, now: Instant) -> Result<(), Failed> {
        self.quiet = false;
        let result = self.guard(|rtc| rtc.handle_input(Input::Timeout(now)));
        self.check_crypto()?;
        match result {
            Some(Ok(())) => {}
            Some(Err(e)) => self.fail(cold::text(format_args!("the media stack failed: {e}"))),
            None => {
                self.stack_panicked("the media stack panicked on the clock");
            }
        }
        self.check_crypto()
    }

    pub fn finish(&mut self, now: Instant) {
        self.ended = true;
        if self.check_crypto().is_err() {
            return;
        }
        self.quiet = false;
        let _ = self.guard(|rtc| rtc.close());
        self.drain(now);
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
        self.held.clear();
        self.held_bytes = 0;
        self.waiting.clear();
        self.closing = false;
        self.opening_due = None;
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
        let line = Line {
            mid,
            clock: 0,
            ends: None,
        };
        self.media_by_stream.insert(s, line);
        self.live_media.insert(s);
        s
    }

    fn push_piece(&mut self, piece: Piece) {
        if self.failed.is_some() {
            return;
        }
        let cap = if piece.end || piece.failed || piece.writable {
            MAX_QUEUED_NOTICES
        } else {
            MAX_QUEUED
        };
        if self.pieces.len() >= cap {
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

    fn drain(&mut self, now: Instant) {
        if self.check_crypto().is_err() {
            return;
        }
        self.now = Some(now);
        self.quiet = false;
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
            if !waits {
                continue;
            }
            // Polling is what applies an acknowledgement or opens a channel: only now is the free room known.
            if std::mem::take(&mut self.retry_held) {
                let stirred = self.flush_waiting();
                if self.check_crypto().is_err() {
                    return;
                }
                if stirred {
                    continue;
                }
            }
            self.quiet = true;
            self.closing = false;
            break;
        }
        self.clock(now);
    }

    /// Fast path when str0m is [`Self::quiet`]: skips polling and updates clock/liveness checks only.
    fn idle(&mut self, now: Instant) {
        if self.check_crypto().is_err() {
            return;
        }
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

    fn clock(&mut self, now: Instant) {
        match self.guard(|rtc| rtc.is_alive()) {
            Some(false) if self.failed.is_none() => {
                if !self.ended {
                    self.aborted = true;
                }
                self.ended = true;
            }
            Some(_) => {}
            None => {
                self.stack_panicked("the media stack panicked on the liveness check");
            }
        }

        if let Some(since) = self.disconnected_since {
            let fails_at = since + ICE_FAILED_AFTER;
            if now >= fails_at {
                if !self.ended {
                    self.aborted = true;
                }
                self.ended = true;
            } else {
                self.next_timeout = Some(self.next_timeout.map_or(fails_at, |t| t.min(fails_at)));
            }
        }

        if let Some(due) = self.opening_due {
            if now >= due {
                self.finish_pending_channel();
            } else {
                self.next_timeout = Some(self.next_timeout.map_or(due, |t| t.min(due)));
            }
        }
    }

    /// Offers the free send room to the waiting channels in turn and stops at the first message it cannot take. A
    /// channel that got nothing keeps its turn, so smaller messages never pass a large one over.
    fn flush_waiting(&mut self) -> bool {
        let mut stirred = false;
        for _ in 0..self.waiting.len() {
            let Some(stream) = self.waiting.pop_front() else {
                break;
            };
            let flushed = self.flush_held(stream);
            stirred |= flushed.stirred;
            if self.held.contains_key(&stream) {
                if flushed.no_room && !flushed.stirred {
                    self.waiting.push_front(stream);
                } else {
                    self.waiting.push_back(stream);
                }
            }
            if flushed.no_room || self.failed.is_some() {
                break;
            }
        }
        stirred
    }

    fn flush_held(&mut self, stream: u64) -> Flushed {
        let mut flushed = Flushed::default();
        if self.check_crypto().is_err() {
            return flushed;
        }
        let Some(id) = self.channel_by_stream.get(&stream).copied() else {
            return flushed;
        };
        let mut refused = None;
        while let Some((text, mut bytes)) = self.held.get_mut(&stream).and_then(|q| q.pop_front()) {
            let written = self.write_held(id, text, &bytes);
            if self.check_crypto().is_err() {
                release(&mut bytes);
                return flushed;
            }
            let sent = match written {
                Some(result) => match result {
                    Ok(sent) => {
                        flushed.no_room = !sent;
                        sent
                    }
                    Err(e) => {
                        self.held_bytes = self.held_bytes.saturating_sub(bytes.len());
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
            flushed.stirred = true;
            self.held_bytes = self.held_bytes.saturating_sub(bytes.len());
            release(&mut bytes);
        }
        if let Some(why) = refused {
            self.fail_stream(stream, &why);
            flushed.stirred = true;
            return flushed;
        }
        let left = self.held.get(&stream).map_or(0, Held::len);
        if left == 0 {
            self.held.remove(&stream);
        }
        if left <= LOW_WATER && self.held_bytes <= LOW_WATER_BYTES && self.full.remove(&stream) {
            self.push_piece(Piece::flagged(stream, Vec::new(), |p| &mut p.writable));
        }
        flushed
    }

    fn write_held(
        &mut self,
        id: ChannelId,
        text: bool,
        bytes: &[u8],
    ) -> Option<Result<bool, RtcError>> {
        #[cfg(test)]
        if REFUSE_NEXT_HELD_WRITE.with(|refuse| refuse.replace(false)) {
            return Some(Err(RtcError::Io(std::io::Error::other(
                "the test seam refused the write",
            ))));
        }
        self.channel_write(id, text, bytes)
    }

    fn channel_write(
        &mut self,
        id: ChannelId,
        text: bool,
        bytes: &[u8],
    ) -> Option<Result<bool, RtcError>> {
        let written = self.guard(|rtc| rtc.channel(id).map(|mut ch| ch.write(!text, bytes)));
        if written.is_none() {
            self.stack_panicked("the media stack panicked on a channel write");
        }
        written.flatten()
    }

    fn transmit(&mut self, to: SocketAddr, bytes: Vec<u8>) {
        // Wrap in Route immediately so early returns wipe `bytes` on drop.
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
                    if !self.controlling && self.nominating.remove(&txid) == Some(path) =>
                {
                    self.far_nominated(path);
                }
                Some(Check::Request {
                    txid,
                    nominates,
                    priority,
                    role,
                }) => {
                    // Sync ICE role if str0m resolved a role conflict on its own.
                    if let Some(r) = role {
                        self.controlling = r == stun::Role::Controlling;
                    }
                    if self.controlling && nominates {
                        if let Some(prio) = priority {
                            self.path_priority.insert(path, prio);
                        }
                        self.track(txid, path);
                    } else if !self.controlling {
                        self.check_sent(txid, path);
                    }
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
                if !self.channels.contains_key(&id) && self.channels.len() >= MAX_CHANNELS {
                    self.quiet = false;
                    self.closing = true;
                    if self
                        .guard(|rtc| rtc.direct_api().close_data_channel(id))
                        .is_none()
                    {
                        self.stack_panicked("the media stack panicked on a channel close");
                    }
                    return;
                }
                let s = self.channel_stream(id);
                if self.failed_sids.contains(&s) {
                    self.finish_pending_channel();
                    self.close_channel(s);
                    return;
                }
                if label.len() > MAX_LABEL {
                    self.fail_stream(s, LABEL_TOO_LONG);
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
                // Wrap in Piece immediately so early returns wipe decrypted payload on drop.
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
                if piece.bytes().len() > MAX_MESSAGE {
                    self.fail_stream(s, MESSAGE_TOO_LARGE);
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
                    self.drop_held(s);
                    if self.failed_sids.remove(&s) {
                        return;
                    }
                    self.push_piece(Piece::flagged(s, Vec::new(), |p| &mut p.end));
                }
            }
            Event::MediaAdded(m)
                if m.kind == MediaKind::Audio && !self.medias.contains_key(&m.mid) =>
            {
                // Opus is all the stack takes: the answer refuses a line it took nothing for.
                let taken = self.guard(|rtc| {
                    rtc.media(m.mid)
                        .is_some_and(|media| !media.remote_pts().is_empty())
                });
                match taken {
                    Some(true) => {}
                    Some(false) => return,
                    None => {
                        self.stack_panicked("the media stack panicked on a media line");
                        return;
                    }
                }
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
            Event::MediaData(d) => self.media_frame(d.mid, d.data),
            Event::Closed => {
                if !self.ended {
                    self.aborted = true;
                }
                self.ended = true;
            }
            _ => {}
        }
    }

    fn media_frame(&mut self, mid: Mid, data: Arc<[u8]>) {
        // Wrap in Piece immediately so early returns wipe the decrypted frame on drop.
        let mut piece = Piece::message(0, Payload::frame(data), false);
        if !(self.verified && self.keyed) || self.pieces.len() >= MAX_QUEUED_PAYLOADS {
            return;
        }
        if let Some(s) = self
            .medias
            .get(&mid)
            .copied()
            .filter(|s| !self.failed_sids.contains(s))
        {
            piece.stream = s;
            self.push_piece(piece);
        }
    }

    #[must_use]
    pub fn address(&self, path: u32) -> Option<SocketAddr> {
        self.paths.get(&path).copied()
    }

    pub fn unpiece(&mut self, p: Piece) {
        if self.check_crypto().is_ok() {
            self.pieces.push_front(p);
        }
    }

    /// A failed channel cannot carry the opening completion. Core reads this field
    /// even on a previously announced media stream, without adding another line.
    fn finish_pending_channel(&mut self) {
        self.opening_due = None;
        if !std::mem::take(&mut self.opening_channel_pending) {
            return;
        }
        if let Some(&stream) = self.live_media.first() {
            self.head(stream, &[("opening-pending", "0")]);
        }
    }

    /// Silently drops state for a stream core already ended (no failure piece emitted).
    pub fn refuse_stream(&mut self, stream: u64) {
        // Even an already closed channel may have undelivered records under backpressure.
        let mut completion = false;
        self.pieces.remove_key(stream, |piece| {
            // The whole field line: a channel label may spell the same text, but holds no line break.
            let block = piece.bytes();
            completion |= piece.fields
                && (block == b"opening-pending: 0\r\n"
                    || block.ends_with(b"\r\nopening-pending: 0\r\n"));
        });
        if self.carries(stream) {
            self.live_media.remove(&stream);
            self.drop_held(stream);
            if self.failed_sids.insert(stream) {
                self.close_channel(stream);
            }
        }
        if completion || self.channel_by_stream.contains_key(&stream) {
            self.opening_channel_pending |= completion;
            self.finish_pending_channel();
        }
    }

    pub fn next_route(&mut self) -> Option<Route> {
        self.check_crypto().ok()?;
        self.routes.pop_front()
    }

    pub fn unroute(&mut self, r: Route) {
        if self.check_crypto().is_ok() {
            self.routes.push_front(r);
        }
    }

    pub fn next_piece(&mut self) -> Option<Piece> {
        self.check_crypto().ok()?;
        self.pieces.pop_front()
    }

    #[must_use]
    pub fn owes(&self) -> bool {
        self.failed.is_none()
            && !crate::crypto::failed()
            && (!self.routes.is_empty()
                || !self.pieces.is_empty()
                || !self.proofs.is_empty()
                || self.closing
                || self.terms.is_some())
    }

    /// Returns a bind/rebind only once its target is verified and does not strand DTLS on another path.
    pub fn take_request(&mut self) -> Option<Request> {
        self.check_crypto().ok()?;
        let ready = self
            .request
            .is_some_and(|r| self.verified_paths.contains(&target(r)));
        if !ready {
            return None;
        }
        let r = self.request.take()?;
        (!self.strands(target(r))).then_some(r)
    }

    pub fn secured_on(&mut self, path: u32) {
        if self.secured.is_none() {
            self.secured = Some(path);
            // Several nominations can be awaiting verification; restore the one core selected.
            if self.proven.contains(&path) {
                self.nominate(path);
            }
        }
    }

    pub fn unrequest(&mut self, r: Request) {
        if self.check_crypto().is_ok() && self.request.is_none() {
            self.request = Some(r);
        }
    }

    pub fn next_proof(&mut self) -> Option<u32> {
        self.check_crypto().ok()?;
        self.proofs.pop_front()
    }

    pub fn unproof(&mut self, path: u32) {
        if self.check_crypto().is_ok() {
            self.proofs.push_front(path);
        }
    }

    pub fn path_verified(&mut self, path: u32) {
        if self.paths.contains_key(&path) {
            self.verified_paths.insert(path);
        }
    }

    /// Clears verification/bind state for `path`. Core rejects a secured path only for its certificate, so losing the
    /// one that owns DTLS fails the association.
    pub fn path_rejected(&mut self, path: u32) {
        self.unverify(path);
        self.fail_if_secured(path, "the secured path was rejected");
    }

    fn unverify(&mut self, path: u32) {
        self.proven.remove(&path);
        self.verified_paths.remove(&path);
        if self.asked.is_some_and(|r| target(r) == path) {
            self.asked = None;
        }
        if self.request.is_some_and(|r| target(r) == path) {
            self.request = None;
        }
    }

    fn fail_if_secured(&mut self, path: u32, why: &'static str) {
        if self.secured == Some(path) {
            self.fail(why.into());
        }
    }

    fn forget(&mut self, path: u32) {
        self.unverify(path);
        self.routes.forget(path);
        self.answered.remove(&path);
        self.nominated.remove(&path);
        self.followed.remove(&path);
        self.path_priority.remove(&path);
        self.rivals.remove(&path);
        self.checking.forget(path);
        self.nominating.forget(path);
        self.proofs.forget(path);
    }

    fn repointed(&mut self, path: u32) {
        self.forget(path);
        self.fail_if_secured(path, "the secured path was given another address");
    }

    /// Forgets a path core dropped. Core drops the secured one only when the far end closed DTLS: the call is over.
    pub fn path_gone(&mut self, path: u32) {
        self.forget(path);
        if let Some(addr) = self.paths.remove(&path) {
            if self.addrs.get(&addr) == Some(&path) {
                self.addrs.remove(&addr);
            }
        }
        if self.secured == Some(path) {
            self.request = None;
            self.ended = true;
        }
    }

    /// Records a host-denied target; fails closed if distinct denials exceed capacity.
    pub fn target_denied(&mut self, addr: SocketAddr) {
        if let Some(path) = self.addrs.get(&addr).copied() {
            self.path_gone(path);
            self.fail_if_secured(path, "the secured path's address was denied");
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

    #[must_use]
    pub fn may_target(&self, addr: SocketAddr) -> bool {
        !self.addrs.contains_key(&addr) && !self.denied.contains(&addr)
    }

    pub fn take_terms(&mut self) -> Option<Terms> {
        self.check_crypto().ok()?;
        self.terms.take()
    }

    pub fn unterms(&mut self, t: Terms) {
        if self.check_crypto().is_ok() && self.terms.is_none() {
            self.terms = Some(t);
        }
    }

    #[must_use]
    pub fn next_timeout(&self) -> Option<Instant> {
        if self.failed.is_some() || crate::crypto::failed() {
            None
        } else {
            self.next_timeout
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn failure(&self) -> Option<&str> {
        self.failed.as_deref()
    }

    #[must_use]
    pub fn failure_owned(&self) -> Option<Failed> {
        self.failed.clone()
    }

    #[must_use]
    pub fn ended(&self) -> bool {
        self.ended
    }

    #[must_use]
    pub fn aborted(&self) -> bool {
        self.aborted
    }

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

// Test-only seam to deterministically fail the next `flush_held` write.
#[cfg(test)]
thread_local! {
    static REFUSE_NEXT_HELD_WRITE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

// Test-only seam: panics on the `n`th next `guard` call (`0` = off).
#[cfg(test)]
thread_local! {
    static PANIC_ON_STACK_CALL: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
#[path = "tests/framing_tests.rs"]
mod tests;
