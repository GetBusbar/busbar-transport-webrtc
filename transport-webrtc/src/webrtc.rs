// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `webrtc` TRANSPORT as a `kind: transport` plugin on the MIN-3 interface (IF §8.7): a datagram framer
//! over ICE, SRTP and SCTP. Core owns the UDP port (one per session), the judgement of every far address
//! and DTLS with the certificate whose fingerprint it hands `begin` (D-MEDIA-GENERIC-PATH); the media stack
//! runs its own connectivity checks. This framer parses and writes the session description, names each far
//! address it states (`PATH_TARGET`), sends the checks on the paths core made for them, proves the pair its
//! checks nominated (`PATH_PROVEN`), asks core to bind that path once verified (`PATH_BIND`/`PATH_REBIND`)
//! and to run DTLS on it (`SECURE`), and frames media and data channels with the
//! keying material core exports (`EV_KEYING`). It holds no DTLS state and no crypto of its own: SRTP runs
//! through the host's primitives.
//!
//! [`Session`] is one association and takes any record [`Writer`], so it runs without a host in the unit
//! tests; [`Webrtc`] is the instance that lowers the trait methods onto it.

use core::net::SocketAddr;
use std::time::{Duration, Instant};

use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::typed::transport::{
    close, msg, path, piece, Conn, Declare, Emit, Event, HeadBuf, HeadWrite, Methods, Role, Sides,
    Sink, Transport, Wire,
};
use busbar_plugin_sdk::typed::{Ctx, Fail, Full};
use foldhash::{HashMap, HashMapExt as _};

use crate::cold;
use crate::crypto;
use crate::framing::{
    Failed, Framing, Lane, Opening, Piece, Request, Route, Side, Terms, DESCRIPTION, MAX_MESSAGE,
    MESSAGE_TOO_LARGE,
};
use crate::lifecycle;
use crate::secure::SecureVec;

/// STREAM_RESET's code for a stream that failed alone.
const RESET_FAILED: u32 = 1;

/// A media-stack deadline more than this past now means nothing is due. With no timer pending the stack
/// states its own "never", an `Instant` a century past the first OS clock read it made: as host nanoseconds
/// that is an OS-derived value, not a deadline. Every real deadline (checks, retransmits, keepalives, the
/// ICE outage limit) is seconds away.
const NOTHING_DUE_PAST: Duration = Duration::from_secs(24 * 60 * 60);

/// WAKE_AT's far future, stated when nothing is due. Never omitted: core keeps the last deadline it was
/// given, so this is what clears a stale one.
const NO_WAKE: u64 = u64::MAX;

/// Which call an answer is for: what it may carry differs (IF §8.7).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// `begin`: no stream records yet (core mirrors the opening's streams itself).
    Begin,
    /// `emit`: no STREAM_WRITABLE (STREAM_FULL is its own).
    Emit,
    /// `timer`, `datagram`, `event`.
    Other,
    /// `emit(E_CLOSE)`: the goodbye datagrams and nothing else.
    Close,
}

/// The far end's half of what core runs DTLS on.
struct Peer {
    /// This end opens the handshake (DTLS client).
    initiates: bool,
    /// The far end's certificate digest, SHA-256, from its description.
    fingerprint: [u8; 32],
}

/// One association: the framing and what core has told it.
pub struct Session {
    f: Framing,
    base_ns: u64,
    base: Instant,
    /// A message being gathered, per stream (whether it is text is its completing call's).
    gathering: HashMap<u64, SecureVec>,
    /// The path core made the session's bound path, `0` = none.
    bound: u32,
    /// The first path core verified (it accepted this end's proof for it): SECURE goes there.
    verified: Option<u32>,
    peer: Option<Peer>,
    /// SECURE went out.
    secured: bool,
    /// CLOSE went out.
    closed: bool,
    /// Reused per-answer rollback buffers so a trailing `CLOSE`/`WAKE_AT` `Full` never drops records.
    emitted_proofs: Vec<u32>,
    emitted_routes: Vec<Route>,
    emitted_pieces: Vec<Piece>,
}

/// A framing's refusal as the failure that ends the association.
fn broke(why: Failed) -> Fail {
    Fail::failed_because(failed::F_PROTOCOL, why)
}

/// A refusal of the call's own arguments.
fn invalid(words: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, words)
}

/// Row 18 (interface move): the one TAKEN of a `timer` answer, 0 (a timer has no input; this transport has no
/// `ingest`). Written by the trait method first, so no early return leaves the answer without it and `Session`
/// writes none (a second would be a grammar fault on every read).
pub(crate) fn taken_none(w: &mut impl Sink) -> Result<(), Fail> {
    w.taken(0)?;
    Ok(())
}

impl Session {
    /// `begin`: an accepting session waits for the offer; a dialling one answers its offer now. Either
    /// way core gets this end's ICE terms first.
    /// `anchor` is the instance's time origin: the session's times are it plus the host's nanoseconds
    /// since `now_ns`, so the session reads no OS clock.
    pub fn begin(
        conn: &Conn<'_>,
        anchor: Instant,
        now_ns: u64,
        w: &mut impl Sink,
    ) -> Result<Session, Fail> {
        if conn.role() != Role::Datagram {
            return Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                "the webrtc transport frames datagram sessions only",
            ));
        }
        let side = match (conn.accepts(), conn.dials()) {
            (true, false) => Side::Accept,
            (false, true) => Side::Dial,
            _ => {
                return Err(invalid(
                    "a session is accepted or dialled, never both or neither",
                ))
            }
        };
        let fingerprint = conn.local_fingerprint();
        if fingerprint.is_empty() {
            return Err(Fail::refused_because(
                refused::R_CONFIG,
                "core presented no DTLS certificate fingerprint",
            ));
        }
        let local: SocketAddr = conn
            .local()
            .parse()
            .map_err(|_| invalid("the bound address is not an ip:port"))?;
        let opening = match side {
            Side::Dial => lifecycle::opening(conn.head())?,
            Side::Accept => Opening::default(),
        };
        let base = anchor;
        let f = Framing::begin(side, fingerprint, Some(local), &opening, base).map_err(broke)?;
        let mut s = Session {
            f,
            base_ns: now_ns,
            base,
            gathering: HashMap::new(),
            bound: 0,
            verified: None,
            peer: None,
            secured: false,
            closed: false,
            emitted_proofs: Vec::new(),
            emitted_routes: Vec::new(),
            emitted_pieces: Vec::new(),
        };
        s.answer(w, Mode::Begin, now_ns)?;
        Ok(s)
    }

    fn at(&self, ns: u64) -> Instant {
        let d = Duration::from_nanos(ns.saturating_sub(self.base_ns));
        self.base.checked_add(d).unwrap_or(self.base)
    }

    fn ns(&self, t: Instant) -> u64 {
        let d = t.saturating_duration_since(self.base);
        self.base_ns
            .saturating_add(u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .max(1)
    }

    /// Restate core's view (the bound path, the verified bit) to the framing, and run what is due.
    fn state(&mut self, now: Instant) -> Result<(), Fail> {
        self.f
            .host(self.bound, self.verified.is_some(), None, now)
            .map_err(broke)
    }

    /// `emit`: a message's pieces, gathered, its last piece sends it; `E_CLOSE` is the goodbye.
    ///
    /// Transport 2.0: `pieces` is a set. E_HEAD, E_BODY, E_TRAILERS and E_END may come together, in that
    /// order, with one entry of `parts` per piece present; E_RESET, E_REFUSE and E_CLOSE come alone. A
    /// datagram session writes with SEND_TO, which is outside the labelled output: no WIRE_PART, no
    /// WIRE_END, no credit (it states no S_MULTIPLEX), so the set only changes how the pieces arrive.
    pub fn emit(
        &mut self,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: &[&[u8]],
        now_ns: u64,
        w: &mut impl Sink,
    ) -> Result<(), Fail> {
        let now = self.at(now_ns);
        if let Some(why) = self.f.failure_owned() {
            return Err(broke(why));
        }
        if pieces & piece::TOGETHER != 0 {
            if pieces & !piece::TOGETHER != 0 {
                return Err(invalid(
                    "E_RESET, E_REFUSE, E_CLOSE and E_CONSUMED each come alone",
                ));
            }
            // A datagram session's streams are mirrored by core from the opening and carry no head, end or
            // trailers of their own: only the body piece of a set does anything. Its entry is the one
            // after the head's when a head travels with it.
            self.state(now)?;
            if pieces & piece::BODY != 0 {
                let at = usize::from(pieces & piece::HEAD != 0);
                let bytes = parts.get(at).copied().unwrap_or_default();
                self.body(stream, arg, bytes, now).map_err(broke)?;
                self.answer(w, Mode::Emit, now_ns)?;
                return self.full(stream, w);
            }
            return self.answer(w, Mode::Emit, now_ns);
        }
        let piece = pieces;
        match piece {
            piece::CLOSE => {
                self.f.finish(now);
                self.closed = true;
                self.answer(w, Mode::Close, now_ns)
            }
            piece::REFUSE | piece::RESET => {
                if piece == piece::REFUSE && !(400..=599).contains(&(arg & 0xFFFF)) {
                    return Err(invalid("a refusal's status is 400..=599"));
                }
                self.gathering.remove(&stream);
                if !self.f.carries(stream) && !self.f.stream_ended(stream) {
                    return Err(invalid("no such stream on this association"));
                }
                self.f.refuse_stream(stream);
                self.state(now)?;
                self.answer(w, Mode::Emit, now_ns)
            }
            _ => Err(Fail::unsupported()),
        }
    }

    /// STREAM_FULL when `stream` is held at its high-water mark.
    fn full(&self, stream: u64, w: &mut impl Sink) -> Result<(), Fail> {
        if self.f.stream_full(stream) {
            w.full(stream)?;
        }
        Ok(())
    }

    /// One piece of a message for `stream` (`arg` = MSG_* flags), gathered until its last.
    fn body(&mut self, stream: u64, arg: u32, bytes: &[u8], now: Instant) -> Result<(), Failed> {
        if arg & !(msg::TEXT | msg::BINARY | msg::FIN) != 0 {
            return Err("a message flag the webrtc transport does not know".into());
        }
        let text = arg & msg::TEXT != 0;
        let end = arg & msg::FIN != 0 || arg & (msg::TEXT | msg::BINARY) == 0;
        if bytes.is_empty() && !end {
            return Ok(());
        }
        if self.f.stream_failed(stream) || self.f.stream_ended(stream) {
            self.gathering.remove(&stream);
            return Ok(());
        }
        if !self.f.carries(stream) {
            self.gathering.remove(&stream);
            return Err(cold::text(format_args!(
                "no stream {stream} on this association"
            )));
        }
        let gathered = self.gathering.get(&stream).map_or(0, SecureVec::len);
        if gathered + bytes.len() > MAX_MESSAGE {
            self.gathering.remove(&stream);
            self.f.fail_stream(stream, MESSAGE_TOO_LARGE);
            return Ok(());
        }
        if !end {
            self.gathering
                .entry(stream)
                .or_default()
                .extend_from_slice(bytes);
            return Ok(());
        }
        match self.gathering.remove(&stream) {
            Some(mut message) => {
                message.extend_from_slice(bytes);
                self.f.emit(stream, &message, text, now)
            }
            None => self.f.emit(stream, bytes, text, now),
        }
    }

    /// `timer`: the deadline the framing asked for passed. Row 18: the answer's one TAKEN is the trait method's
    /// (`taken_none`), not written here.
    pub fn timer(&mut self, now_ns: u64, w: &mut impl Sink) -> Result<(), Fail> {
        let now = self.at(now_ns);
        self.state(now)?;
        self.f.timeout(now);
        self.answer(w, Mode::Other, now_ns)
    }

    /// `datagram`: one datagram on `path`, sealed by core's DTLS layer when `flags` says so.
    pub fn datagram(
        &mut self,
        path: u32,
        flags: u32,
        bytes: &[u8],
        now_ns: u64,
        w: &mut impl Sink,
    ) -> Result<(), Fail> {
        let now = self.at(now_ns);
        self.state(now)?;
        if let Some(from) = self.f.address(path) {
            let lane = if flags & path::SECURED != 0 {
                Lane::Secured
            } else {
                Lane::Clear
            };
            self.f.datagram(path, from, lane, bytes, now);
        }
        self.answer(w, Mode::Other, now_ns)
    }

    /// `event`: core's path, keying and rendezvous events, decoded.
    pub fn event(
        &mut self,
        ev: Result<Event<'_>, Fail>,
        now_ns: u64,
        w: &mut impl Sink,
    ) -> Result<(), Fail> {
        let now = self.at(now_ns);
        match ev? {
            Event::Empty => return Err(invalid("an event with no argument record")),
            Event::Path { path, flags, addr } => self.path_event(path, flags, addr, now)?,
            Event::Keying {
                profile, material, ..
            } => {
                self.f
                    .host(
                        self.bound,
                        self.verified.is_some(),
                        Some((profile, material)),
                        now,
                    )
                    .map_err(broke)?;
            }
            Event::Rendezvous(text) => {
                self.state(now)?;
                self.f.rendezvous(text, now).map_err(broke)?;
            }
            Event::Other => return Err(invalid("an event this transport does not take")),
        }
        self.answer(w, Mode::Other, now_ns)
    }

    /// EV_PATH: a path core made, verified, bound, lost, rejected or denied.
    /// PATH_DENIED answers a PATH_TARGET: that candidate is dropped (no path, never a datagram, never
    /// named again). PATH_VERIFIED answers a PATH_PROVEN: the path may be bound and secured.
    fn path_event(&mut self, id: u32, flags: u32, addr: &[u8], now: Instant) -> Result<(), Fail> {
        let address = || {
            std::str::from_utf8(addr)
                .ok()
                .and_then(|a| a.parse::<SocketAddr>().ok())
                .ok_or_else(|| invalid("a path event whose address is not an ip:port"))
        };
        if flags & path::DENIED != 0 {
            self.f.target_denied(address()?);
            return self.state(now);
        }
        if flags & (path::NEW | path::VERIFIED) != 0 {
            self.f.paths([(id, address()?)]);
        }
        if flags & path::VERIFIED != 0 {
            self.f.path_verified(id);
            if self.verified.is_none() {
                self.verified = Some(id);
            }
        }
        if flags & path::REJECTED != 0 {
            self.f.path_rejected(id);
            if !self.secured && self.verified == Some(id) {
                self.verified = None;
            }
        }
        if flags & path::BOUND != 0 {
            self.bound = id;
        }
        if flags & path::GONE != 0 {
            self.f.path_gone(id);
            if self.bound == id {
                self.bound = 0;
            }
            if !self.secured && self.verified == Some(id) {
                self.verified = None;
            }
        }
        self.state(now)
    }

    /// Write what the framing owes, in the order core needs it: the far addresses to make paths to
    /// (PATH_TARGET), the proofs of the paths the media stack's checks passed on (PATH_PROVEN), the DTLS
    /// request, the datagrams, the path request, the streams' records, then the deadline. What does not
    /// fit stays queued and the deadline is now.
    fn answer(&mut self, w: &mut impl Sink, mode: Mode, now_ns: u64) -> Result<(), Fail> {
        if let Some(why) = self.f.failure_owned() {
            return Err(broke(why));
        }
        let mut progress = 0_usize;
        let mut more = false;
        let mut emitted_terms: Option<Terms> = None;
        let mut emitted_req: Option<Request> = None;
        let mut pending_peer: Option<Peer> = None;
        let mut pending_secured: Option<u32> = None;
        let mut pending_closed = false;
        self.emitted_proofs.clear();
        self.emitted_routes.clear();
        self.emitted_pieces.clear();

        if mode != Mode::Close {
            if let Some(mut t) = self.f.take_terms() {
                match self.targets(w, &t.candidates) {
                    Ok(written) => {
                        pending_peer = Some(Peer {
                            initiates: t.initiates,
                            fingerprint: t.peer_fingerprint,
                        });
                        emitted_terms = Some(t);
                        progress += written.max(1);
                    }
                    Err((idx, written)) => {
                        progress += written;
                        if progress == 0 {
                            self.f.unterms(t);
                            return Err(Fail::failed(failed::F_LIMIT));
                        }
                        let rest = t.candidates.split_off(idx);
                        let remainder = Terms {
                            initiates: t.initiates,
                            peer_fingerprint: t.peer_fingerprint,
                            candidates: rest,
                        };
                        emitted_terms = Some(t);
                        self.f.unterms(remainder);
                        more = true;
                    }
                }
            }
            if !more {
                while let Some(path) = self.f.next_proof() {
                    if w.path_proven(path).is_err() {
                        self.f.unproof(path);
                        if progress == 0 {
                            return Err(Fail::failed(failed::F_LIMIT));
                        }
                        more = true;
                        break;
                    }
                    self.emitted_proofs.push(path);
                    progress += 1;
                }
            }
            if !more {
                if let (Some(p), Some(path), false) = (
                    pending_peer.as_ref().or(self.peer.as_ref()),
                    self.verified,
                    self.secured,
                ) {
                    let role = if p.initiates {
                        path::DTLS_CLIENT
                    } else {
                        path::DTLS_SERVER
                    };
                    if w.secure(path, role, path::FP_SHA256, &p.fingerprint)
                        .is_ok()
                    {
                        pending_secured = Some(path);
                        progress += 1;
                    } else if progress == 0 {
                        return Err(Fail::failed(failed::F_LIMIT));
                    } else {
                        more = true;
                    }
                }
            }
        }
        if !more {
            while let Some(r) = self.f.next_route() {
                let flags = match r.lane {
                    Lane::Clear => 0,
                    Lane::Secured => path::SECURED,
                };
                let sent = w.send_to(r.path, flags, r.bytes());
                if sent.is_err() {
                    if mode == Mode::Close {
                        // Core drops the session after this answer. There is no next wake.
                        return Err(Fail::failed(failed::F_LIMIT));
                    }
                    self.f.unroute(r);
                    more = true;
                    break;
                }
                self.emitted_routes.push(r);
                progress += 1;
            }
        }
        if mode == Mode::Close {
            return Ok(());
        }
        if !more {
            if let Some(req) = self.f.take_request() {
                let put = match req {
                    Request::Bind(path) => w.path_bind(path),
                    Request::Rebind(from, path) => w.path_rebind(path, from),
                };
                // A request with no room stays queued, like a route or a piece, for the next answer.
                if put.is_ok() {
                    emitted_req = Some(req);
                    progress += 1;
                } else {
                    self.f.unrequest(req);
                    more = true;
                }
            }
        }
        if !more {
            while let Some(p) = self.f.next_piece() {
                if (mode == Mode::Begin && p.stream != DESCRIPTION)
                    || (mode == Mode::Emit && p.writable)
                {
                    self.f.unpiece(p);
                    more = true;
                    break;
                }
                match put_piece(w, &p) {
                    Ok(()) => {
                        progress += 1;
                        self.emitted_pieces.push(p);
                    }
                    Err(Full)
                        if progress == 0 && (p.stream == DESCRIPTION || p.failed || p.end) =>
                    {
                        // A terminal notification cannot be replaced by another stream failure.
                        self.f.unpiece(p);
                        return Err(Fail::failed(failed::F_LIMIT));
                    }
                    Err(Full) if progress == 0 => {
                        // It can never fit this host's answer room: the stream fails alone.
                        let stream = p.stream;
                        drop(p);
                        self.f
                            .fail_stream(stream, "a message larger than the host's answer room");
                    }
                    Err(Full) => {
                        self.f.unpiece(p);
                        more = true;
                        break;
                    }
                }
            }
        }
        more |= self.f.owes();
        let mut trailer_ok = true;
        if !more && self.f.ended() && !self.closed {
            if w.close(close::GRACEFUL).is_ok() {
                pending_closed = true;
            } else {
                trailer_ok = false;
            }
        }
        if trailer_ok {
            let wake = if more {
                Some(now_ns.saturating_add(1))
            } else {
                let now = self.at(now_ns);
                self.f.next_timeout().map(|t| {
                    if t.saturating_duration_since(now) > NOTHING_DUE_PAST {
                        NO_WAKE
                    } else {
                        self.ns(t).max(now_ns.saturating_add(1))
                    }
                })
            };
            if let (Some(mono_ns), false) = (wake, self.closed || pending_closed) {
                if w.wake_at(mono_ns).is_err() {
                    trailer_ok = false;
                }
            }
        }
        if !trailer_ok {
            for p in self.emitted_pieces.drain(..).rev() {
                self.f.unpiece(p);
            }
            if let Some(req) = emitted_req {
                self.f.unrequest(req);
            }
            for r in self.emitted_routes.drain(..).rev() {
                self.f.unroute(r);
            }
            for path in self.emitted_proofs.drain(..).rev() {
                self.f.unproof(path);
            }
            if let Some(mut t) = emitted_terms {
                if let Some(rest) = self.f.take_terms() {
                    t.candidates.extend(rest.candidates);
                }
                self.f.unterms(t);
            }
            return Err(Fail::failed(failed::F_LIMIT));
        }
        if let Some(peer) = pending_peer {
            self.peer = Some(peer);
        }
        if let Some(path) = pending_secured {
            self.secured = true;
            self.f.secured_on(path);
        }
        if pending_closed {
            self.closed = true;
        }
        for p in self.emitted_pieces.drain(..) {
            // The stream's failure or end is told: no later piece of a message gathered
            // for it will come, so its part-gathered copy is released (wiped) now.
            if p.failed || p.end {
                self.gathering.remove(&p.stream);
            }
        }
        self.emitted_proofs.clear();
        self.emitted_routes.clear();
        Ok(())
    }

    /// PATH_TARGET: each far UDP address the description states, `ip:port`, once; core judges every one
    /// with egress before a path exists or a byte goes to it, and answers EV_PATH(PATH_NEW) or
    /// EV_PATH(PATH_DENIED). An address that already has a path, or that core denied, is not named again.
    fn targets(
        &self,
        w: &mut impl Sink,
        candidates: &[SocketAddr],
    ) -> Result<usize, (usize, usize)> {
        let mut written = 0;
        for (idx, addr) in candidates.iter().enumerate() {
            if !self.f.may_target(*addr) {
                continue;
            }
            let text = cold::text(format_args!("{addr}"));
            if w.path_target(&text).is_err() {
                return Err((idx, written));
            }
            written += 1;
        }
        Ok(written)
    }
}

/// One piece of the framing's as the record core reads it.
fn put_piece(w: &mut impl Sink, p: &Piece) -> Result<(), Full> {
    let stream = p.stream;
    if stream == DESCRIPTION {
        return w.rendezvous(p.bytes());
    }
    if p.end {
        return w.stream_end(stream);
    }
    if p.failed {
        return w.reset(stream, RESET_FAILED, 0);
    }
    if p.writable {
        return w.writable(stream);
    }
    if p.fields {
        let mut head = HeadBuf::new();
        for line in String::from_utf8_lossy(p.bytes()).lines() {
            if let Some((name, value)) = line.split_once(": ") {
                head.pair(name, value.as_bytes())?;
            }
        }
        return w.head(stream, false, &head);
    }
    let kind = if p.text { msg::TEXT } else { msg::BINARY };
    w.body(stream, kind | msg::FIN, p.bytes())
}

/// Empty ABI bytes mean omitted settings. Otherwise require an empty JSON object.
pub(crate) fn no_settings(config: &[u8]) -> bool {
    config.is_empty()
        || config
            .iter()
            .copied()
            .filter(|&b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            .eq(*b"{}")
}

/// The refusal of any setting.
pub(crate) fn settings_refused() -> Fail {
    Fail::refused_because(
        refused::R_CONFIG,
        "the webrtc transport takes no settings: remove every key",
    )
}

/// One opened instance (`crate::lifecycle` opens it): the context its sessions' crypto runs on, and the time
/// origin its sessions map the host's clock onto.
pub struct Webrtc {
    pub(crate) cx: Ctx<'static>,
    pub(crate) anchor: Instant,
}

impl Transport for Webrtc {
    type Session = Session;

    fn declare(d: &mut Declare<'_, '_>) {
        d.methods(
            Methods::BEGIN | Methods::EMIT | Methods::TIMER | Methods::DATAGRAM | Methods::EVENT,
        )
        .sides(Sides::DATAGRAM)
        .schema(crate::lifecycle::SCHEMA)
        .generic()
        .max_out(crate::lifecycle::MAX_OUT);
    }

    fn begin(&self, cx: Ctx<'_>, conn: &Conn<'_>, out: &mut Wire<'_, '_>) -> Result<Session, Fail> {
        let _scope = crypto::enter(self.cx.host());
        // SESSION first: a datagram session carries no multiplexed byte streams and takes no credit.
        out.session(false, 0, 0)?;
        Session::begin(conn, self.anchor, cx.services().mono_ns(), out)
    }

    fn emit(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        e: &Emit<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let _scope = crypto::enter(self.cx.host());
        // At most three pieces of a set carry bytes (E_HEAD, E_BODY, E_TRAILERS): borrowed, on the stack.
        let (lent, n) = e.lend::<3>();
        s.emit(
            e.stream,
            e.pieces,
            e.arg,
            &lent[..n],
            cx.services().mono_ns(),
            out,
        )
    }

    fn timer(&self, cx: Ctx<'_>, s: &mut Session, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        // Row 18: a timer has no input: the answer's one TAKEN, 0, stated here and nowhere else, first.
        taken_none(out)?;
        let _scope = crypto::enter(self.cx.host());
        s.timer(cx.services().mono_ns(), out)
    }

    fn datagram(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        path: u32,
        flags: u32,
        dg: &[u8],
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let _scope = crypto::enter(self.cx.host());
        s.datagram(path, flags, dg, cx.services().mono_ns(), out)
    }

    fn event(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        ev: Result<Event<'_>, Fail>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let _scope = crypto::enter(self.cx.host());
        if let Ok(Event::Path { path, flags, .. }) = &ev {
            // Core uses the bound path to send SCTP through a path-local DTLS association.
            if *flags & path::BOUND != 0
                && s.secured
                && s.verified.is_some_and(|secure_path| secure_path != *path)
            {
                cx.services().log(
                    level::WARN,
                    "WebRTC bound path differs from requested DTLS path",
                );
            }
        }
        s.event(ev, cx.services().mono_ns(), out)
    }
}

#[cfg(test)]
#[path = "tests/webrtc_tests.rs"]
mod tests;
