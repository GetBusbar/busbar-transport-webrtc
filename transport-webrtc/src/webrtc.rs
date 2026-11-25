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

use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::records::{tag as generic, Full, Out, Records, Reply, U32Rec, Writer};
use busbar_plugin_abi::transport::{self as tp, tag, ConnInfo};
use busbar_plugin_abi::types::{Bytes, Slice};
use busbar_plugin_abi::Transport;
use foldhash::{HashMap, HashMapExt as _};

use crate::cold;
use crate::crypto;
use crate::framing::{
    Failed, Framing, Lane, Opening, Piece, Request, Side, Terms, DESCRIPTION, MAX_MESSAGE,
    MESSAGE_TOO_LARGE,
};
use crate::secure::SecureVec;

/// STREAM_RESET's code for a stream that failed alone.
const RESET_FAILED: u32 = 1;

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
}

/// A framing's refusal as the failure that ends the association.
fn broke(why: Failed) -> Fail {
    Fail::failed_because(failed::F_PROTOCOL, why)
}

/// A refusal of the call's own arguments.
fn invalid(words: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, words)
}

/// The opening a dialling session offers, from `begin`'s head: `media` = <kind> then `channel` = <label>,
/// one pair each, in order.
fn opening(head: &[u8]) -> Result<Opening, Fail> {
    let mut o = Opening::default();
    for rec in Records::new(head) {
        let rec = rec.map_err(Fail::from)?;
        if rec.tag != generic::PAIR {
            continue;
        }
        let (name, value) = rec.pair().map_err(Fail::from)?;
        match (name, std::str::from_utf8(value)) {
            ("media", Ok("audio")) => o.audio = true,
            ("media", _) => {
                return Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    "the webrtc transport offers audio media lines only",
                ))
            }
            ("channel", Ok(label)) if !label.is_empty() => {
                o.channels.push(String::from(label));
            }
            ("channel", _) => {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    "a channel line whose label is empty or not text",
                ))
            }
            _ => {}
        }
    }
    if o.channels.is_empty() && !o.audio {
        return Err(Fail::refused_because(
            refused::R_CONFIG,
            "a dialling session names no media line or channel to offer",
        ));
    }
    Ok(o)
}

/// Row 18 (interface move): the one TAKEN of a `timer` answer, 0 (a timer has no input; this transport has no
/// `ingest`). Written by the trait method first, so no early return leaves the answer without it and `Session`
/// writes none (a second would be a grammar fault on every read).
pub(crate) fn taken_none(w: &mut impl Writer) -> Result<(), Fail> {
    w.put_pod(tag::TAKEN, &U32Rec { value: 0, _r: 0 })?;
    Ok(())
}

impl Session {
    /// `begin`: an accepting session waits for the offer; a dialling one answers its offer now. Either
    /// way core gets this end's ICE terms first.
    /// `anchor` is the instance's time origin: the session's times are it plus the host's nanoseconds
    /// since `now_ns`, so the session reads no OS clock.
    pub fn begin(
        conn: &ConnInfo<'_>,
        anchor: Instant,
        now_ns: u64,
        w: &mut impl Writer,
    ) -> Result<Session, Fail> {
        if conn.role != tp::ROLE_DATAGRAM {
            return Err(Fail::refused_because(
                refused::R_UNSUPPORTED,
                "the webrtc transport frames datagram sessions only",
            ));
        }
        let side = match (
            conn.flags & tp::CONN_ACCEPT != 0,
            conn.flags & tp::CONN_DIAL != 0,
        ) {
            (true, false) => Side::Accept,
            (false, true) => Side::Dial,
            _ => {
                return Err(invalid(
                    "a session is accepted or dialled, never both or neither",
                ))
            }
        };
        let fingerprint = conn.local_fingerprint.get();
        if fingerprint.is_empty() {
            return Err(Fail::refused_because(
                refused::R_CONFIG,
                "core presented no DTLS certificate fingerprint",
            ));
        }
        let local: SocketAddr = conn
            .local
            .get()
            .parse()
            .map_err(|_| invalid("the bound address is not an ip:port"))?;
        let opening = match side {
            Side::Dial => opening(conn.head.get())?,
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
        w: &mut impl Writer,
    ) -> Result<(), Fail> {
        let now = self.at(now_ns);
        if let Some(why) = self.f.failure_owned() {
            return Err(broke(why));
        }
        if pieces & tp::E_TOGETHER != 0 {
            if pieces & !tp::E_TOGETHER != 0 {
                return Err(invalid(
                    "E_RESET, E_REFUSE, E_CLOSE and E_CONSUMED each come alone",
                ));
            }
            // A datagram session's streams are mirrored by core from the opening and carry no head, end or
            // trailers of their own: only the body piece of a set does anything. Its entry is the one
            // after the head's when a head travels with it.
            self.state(now)?;
            if pieces & tp::E_BODY != 0 {
                let at = usize::from(pieces & tp::E_HEAD != 0);
                let bytes = parts.get(at).copied().unwrap_or_default();
                self.body(stream, arg, bytes, now).map_err(broke)?;
                self.answer(w, Mode::Emit, now_ns)?;
                return self.full(stream, w);
            }
            return self.answer(w, Mode::Emit, now_ns);
        }
        let piece = pieces;
        match piece {
            tp::E_CLOSE => {
                self.f.finish(now);
                self.closed = true;
                self.answer(w, Mode::Close, now_ns)
            }
            tp::E_REFUSE | tp::E_RESET => {
                if piece == tp::E_REFUSE && !(400..=599).contains(&(arg & 0xFFFF)) {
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
    fn full(&self, stream: u64, w: &mut impl Writer) -> Result<(), Fail> {
        if self.f.stream_full(stream) {
            w.put_pod(tag::STREAM_FULL, &tp::StreamFlow { stream })?;
        }
        Ok(())
    }

    /// One piece of a message for `stream` (`arg` = MSG_* flags), gathered until its last.
    fn body(&mut self, stream: u64, arg: u32, bytes: &[u8], now: Instant) -> Result<(), Failed> {
        if arg & !(tp::MSG_TEXT | tp::MSG_BINARY | tp::MSG_FIN) != 0 {
            return Err("a message flag the webrtc transport does not know".into());
        }
        let text = arg & tp::MSG_TEXT != 0;
        let end = arg & tp::MSG_FIN != 0 || arg & (tp::MSG_TEXT | tp::MSG_BINARY) == 0;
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
    pub fn timer(&mut self, now_ns: u64, w: &mut impl Writer) -> Result<(), Fail> {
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
        w: &mut impl Writer,
    ) -> Result<(), Fail> {
        let now = self.at(now_ns);
        self.state(now)?;
        if let Some(from) = self.f.address(path) {
            let lane = if flags & tp::DG_SECURED != 0 {
                Lane::Secured
            } else {
                Lane::Clear
            };
            self.f.datagram(path, from, lane, bytes, now);
        }
        self.answer(w, Mode::Other, now_ns)
    }

    /// `event`: core's path, keying and rendezvous events.
    pub fn event(
        &mut self,
        ev: u32,
        arg: &[u8],
        now_ns: u64,
        w: &mut impl Writer,
    ) -> Result<(), Fail> {
        let now = self.at(now_ns);
        let rec = match Records::new(arg).next_rec() {
            Some(Ok(rec)) => rec,
            Some(Err(e)) => return Err(Fail::from(e)),
            None => return Err(invalid("an event with no argument record")),
        };
        match ev {
            tp::EV_PATH if rec.tag == tag::EVENT_PATH => {
                let (path, addr) = rec.pod_tail::<tp::PathRec>().map_err(Fail::from)?;
                self.path_event(path, addr, now)?;
            }
            tp::EV_KEYING if rec.tag == tag::EVENT_KEYING => {
                let (keying, material) = rec.pod_tail::<tp::KeyingRec>().map_err(Fail::from)?;
                self.f
                    .host(
                        self.bound,
                        self.verified.is_some(),
                        Some((keying.profile, material)),
                        now,
                    )
                    .map_err(broke)?;
            }
            tp::EV_RENDEZVOUS if rec.tag == generic::TEXT => {
                self.state(now)?;
                self.f.rendezvous(rec.body, now).map_err(broke)?;
            }
            _ => return Err(invalid("an event this transport does not take")),
        }
        self.answer(w, Mode::Other, now_ns)
    }

    /// EV_PATH: a path core made, verified, bound, lost, rejected or denied.
    /// PATH_DENIED answers a PATH_TARGET: that candidate is dropped (no path, never a datagram, never
    /// named again). PATH_VERIFIED answers a PATH_PROVEN: the path may be bound and secured.
    fn path_event(&mut self, rec: tp::PathRec, addr: &[u8], now: Instant) -> Result<(), Fail> {
        let address = || {
            std::str::from_utf8(addr)
                .ok()
                .and_then(|a| a.parse::<SocketAddr>().ok())
                .ok_or_else(|| invalid("a path event whose address is not an ip:port"))
        };
        if rec.flags & tp::PATH_DENIED != 0 {
            self.f.target_denied(address()?);
            return self.state(now);
        }
        if rec.flags & (tp::PATH_NEW | tp::PATH_VERIFIED) != 0 {
            self.f.paths([(rec.path, address()?)]);
        }
        if rec.flags & tp::PATH_VERIFIED != 0 {
            self.f.path_verified(rec.path);
            if self.verified.is_none() {
                self.verified = Some(rec.path);
            }
        }
        if rec.flags & tp::PATH_REJECTED != 0 {
            self.f.path_rejected(rec.path);
        }
        if rec.flags & tp::PATH_BOUND != 0 {
            self.bound = rec.path;
        }
        if rec.flags & tp::PATH_GONE != 0 {
            self.f.path_gone(rec.path);
            if self.bound == rec.path {
                self.bound = 0;
            }
        }
        self.state(now)
    }

    /// Write what the framing owes, in the order core needs it: the far addresses to make paths to
    /// (PATH_TARGET), the proofs of the paths the media stack's checks passed on (PATH_PROVEN), the DTLS
    /// request, the datagrams, the path request, the streams' records, then the deadline. What does not
    /// fit stays queued and the deadline is now.
    fn answer(&mut self, w: &mut impl Writer, mode: Mode, now_ns: u64) -> Result<(), Fail> {
        if let Some(why) = self.f.failure_owned() {
            return Err(broke(why));
        }
        let mut progress = 0_usize;
        let mut more = false;
        if mode != Mode::Close {
            if let Some(t) = self.f.take_terms() {
                self.targets(w, &t)?;
                self.peer = Some(Peer {
                    initiates: t.initiates,
                    fingerprint: t.peer_fingerprint,
                });
                progress += 1;
            }
            while let Some(path) = self.f.next_proof() {
                w.put_pod(tag::PATH_PROVEN, &tp::PathReqRec { path, from: 0 })?;
                progress += 1;
            }
            if let (Some(p), Some(path), false) = (&self.peer, self.verified, self.secured) {
                let rec = tp::SecureRec {
                    path,
                    role: if p.initiates {
                        tp::DTLS_CLIENT
                    } else {
                        tp::DTLS_SERVER
                    },
                    alg: tp::FP_SHA256,
                    digest_len: 32,
                };
                w.put_pod_tail(tag::SECURE, &rec, &p.fingerprint)?;
                self.secured = true;
                progress += 1;
            }
        }
        while let Some(r) = self.f.next_route() {
            let flags = match r.lane {
                Lane::Clear => 0,
                Lane::Secured => tp::DG_SECURED,
            };
            let sent = w.put_pod_tail(
                tag::SEND_TO,
                &tp::SendTo {
                    path: r.path,
                    flags,
                },
                r.bytes(),
            );
            if sent.is_err() {
                self.f.unroute(r);
                more = true;
                break;
            }
            progress += 1;
        }
        if mode == Mode::Close {
            return Ok(());
        }
        if let Some(req) = self.f.take_request() {
            let (t, rec) = match req {
                Request::Bind(path) => (tag::PATH_BIND, tp::PathReqRec { path, from: 0 }),
                Request::Rebind(from, path) => (tag::PATH_REBIND, tp::PathReqRec { path, from }),
            };
            // A request with no room stays queued, like a route or a piece, for the next answer.
            if w.put_pod(t, &rec).is_ok() {
                progress += 1;
            } else {
                self.f.unrequest(req);
                more = true;
            }
        }
        while let Some(p) = self.f.next_piece() {
            if (mode == Mode::Begin && p.stream != DESCRIPTION)
                || (mode == Mode::Emit && p.writable)
            {
                self.f.unpiece(p);
                more = true;
                break;
            }
            match put_piece(w, &p) {
                Ok(()) => progress += 1,
                Err(Full) if progress == 0 && p.stream == DESCRIPTION => {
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
        more |= self.f.owes();
        if !more && self.f.ended() && !self.closed {
            w.put_pod(
                tag::CLOSE,
                &tp::CloseRec {
                    how: tp::CLOSE_GRACEFUL,
                    _r: 0,
                },
            )?;
            self.closed = true;
        }
        let wake = if more {
            Some(now_ns.saturating_add(1))
        } else {
            self.f
                .next_timeout()
                .map(|t| self.ns(t).max(now_ns.saturating_add(1)))
        };
        if let (Some(mono_ns), false) = (wake, self.closed) {
            w.put_pod(tag::WAKE_AT, &tp::WakeAt { mono_ns })?;
        }
        Ok(())
    }

    /// PATH_TARGET: each far UDP address the description states, `ip:port`, once; core judges every one
    /// with egress before a path exists or a byte goes to it, and answers EV_PATH(PATH_NEW) or
    /// EV_PATH(PATH_DENIED). An address that already has a path, or that core denied, is not named again.
    fn targets(&self, w: &mut impl Writer, t: &Terms) -> Result<(), Fail> {
        for (i, addr) in t.candidates.iter().enumerate() {
            // A description repeats its candidate once per media section: core is told each address once.
            if t.candidates[..i].contains(addr) || !self.f.may_target(*addr) {
                continue;
            }
            let text = cold::text(format_args!("{addr}"));
            w.put_text(tag::PATH_TARGET, &text)?;
        }
        Ok(())
    }
}

/// One piece of the framing's as the record core reads it.
fn put_piece(w: &mut impl Writer, p: &Piece) -> Result<(), Full> {
    let stream = p.stream;
    if stream == DESCRIPTION {
        return w.put(tag::RENDEZVOUS, p.bytes());
    }
    if p.end {
        return w.put_pod(tag::STREAM_END, &tp::StreamFlow { stream });
    }
    if p.failed {
        let reset = tp::StreamReset {
            stream,
            code: RESET_FAILED,
            flags: 0,
        };
        return w.put_pod(tag::STREAM_RESET, &reset);
    }
    if p.writable {
        return w.put_pod(tag::STREAM_WRITABLE, &tp::StreamFlow { stream });
    }
    if p.fields {
        let mut head = Reply::new();
        for line in String::from_utf8_lossy(p.bytes()).lines() {
            if let Some((name, value)) = line.split_once(": ") {
                head.put_pair(generic::PAIR, name, value.as_bytes())?;
            }
        }
        let rec = tp::StreamHead {
            stream,
            flags: 0,
            _r: 0,
        };
        return w.put_pod_tail(tag::STREAM_HEAD, &rec, head.as_bytes());
    }
    let kind = if p.text { tp::MSG_TEXT } else { tp::MSG_BINARY };
    let rec = tp::StreamBody {
        stream,
        flags: kind | tp::MSG_FIN,
        _r: 0,
    };
    w.put_pod_tail(tag::STREAM_BODY, &rec, p.bytes())
}

/// Whether `config` is the empty settings this transport reads: nothing, `{}` or `null`.
pub(crate) fn no_settings(config: &[u8]) -> bool {
    let bare = config.iter().copied().filter(|b| !b.is_ascii_whitespace());
    bare.clone().next().is_none() || bare.clone().eq(*b"{}") || bare.eq(*b"null")
}

/// The refusal of any setting.
pub(crate) fn settings_refused() -> Fail {
    Fail::refused_because(
        refused::R_CONFIG,
        "the webrtc transport takes no settings: remove every key",
    )
}

/// One opened instance (`crate::lifecycle` opens it): the host its sessions' crypto runs on, and the time
/// origin its sessions map the host's clock onto.
pub struct Webrtc {
    pub(crate) host: &'static Host,
    pub(crate) anchor: Instant,
}

impl Transport for Webrtc {
    type Session = Session;

    fn begin(&self, h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail> {
        let _scope = crypto::enter(self.host);
        // SESSION first: a datagram session carries no multiplexed byte streams and takes no credit.
        out.put_pod(
            tag::SESSION,
            &tp::SessionRec {
                flags: 0,
                stream_window: 0,
                conn_window: 0,
                _r: 0,
            },
        )?;
        Session::begin(conn, self.anchor, h.mono_ns(), out)
    }

    fn emit(
        &self,
        h: &Host,
        s: &mut Session,
        stream: u64,
        pieces: u32,
        arg: u32,
        _credit: u64,
        parts: Slice<'_, Bytes<'_>>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let _scope = crypto::enter(self.host);
        // At most three pieces of a set carry bytes (E_HEAD, E_BODY, E_TRAILERS): borrowed, on the stack.
        let mut lent: [&[u8]; 3] = [&[]; 3];
        let n = parts.get().len().min(lent.len());
        for (slot, part) in lent.iter_mut().zip(parts.get()) {
            *slot = part.get();
        }
        s.emit(stream, pieces, arg, &lent[..n], h.mono_ns(), out)
    }

    fn timer(&self, h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
        // Row 18: a timer has no input: the answer's one TAKEN, 0, stated here and nowhere else, first.
        taken_none(out)?;
        let _scope = crypto::enter(self.host);
        s.timer(h.mono_ns(), out)
    }

    fn datagram(
        &self,
        h: &Host,
        s: &mut Session,
        path: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let _scope = crypto::enter(self.host);
        s.datagram(path, flags, bytes.get(), h.mono_ns(), out)
    }

    fn event(
        &self,
        h: &Host,
        s: &mut Session,
        ev: u32,
        arg: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let _scope = crypto::enter(self.host);
        s.event(ev, arg.get(), h.mono_ns(), out)
    }
}

#[cfg(test)]
#[path = "tests/webrtc_tests.rs"]
mod tests;
