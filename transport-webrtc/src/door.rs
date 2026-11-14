// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `webrtc` DOOR: this transport as a DATAGRAM FRAMER on the transport kind's table
//! (`busbar_contract::abi::transport`, its datagram lane `abi::transport::datagram`). Every slot is
//! a [`SafeSlot`] over the SDK's generic lifecycle: no `unsafe` here.

use core::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use busbar_contract::abi::mechanism::call::{AbiStr, OutHead, Outcome};
use busbar_contract::abi::mechanism::door::Statement;
use busbar_contract::abi::sdk::door::statement;
use busbar_contract::abi::sdk::life::{Held, Life, Refreshed, Refusal};
use busbar_contract::abi::sdk::transport::settings_reading;
use busbar_contract::abi::sdk::{Instance, Lent, Out, Safe, SafeSlot};
use busbar_contract::abi::transport::check::check_keying;
use busbar_contract::abi::transport::{
    AcceptIn, AcceptOut, AdoptIn, ArrivalIn, ArrivalOut, BeginIn, ConnFacts, ConnIn, ConnOut,
    DatagramLane, DatagramRoute, DatagramYield, DialIn, EmitIn, EncodeIn, FinishIn, FramePiece,
    FrameSpan, FramerOut, FramerSink, FramingIn, IngestIn, IoOut, ListenIn, ListenOut, LocateIn,
    LocateOut, Ops, ReadIn, RefuseIn, RendezvousTerms, ShutIn, WriteIn, CANCEL_NOTHING_MOVED,
    EMIT_TEXT, HANDSHAKE_ANSWERS, HANDSHAKE_INITIATES, LANE_CLEAR, LANE_RENDEZVOUS, LANE_SECURED,
    PATH_REQUEST_BIND, PATH_REQUEST_REBIND, PIECE_CONTINUED, PIECE_END, PIECE_END_OF_FRAME,
    PIECE_FIELDS, PIECE_STREAM_FAILED, PIECE_TEXT, PIECE_WRITABLE, SIDE_ACCEPT, SIDE_DIAL,
    YIELD_ENDED, YIELD_HAS_DEADLINE, YIELD_MORE, YIELD_STREAM_FULL,
};
use foldhash::{HashMap, HashMapExt as _};

use crate::claims::CLAIM_NAMES;
use crate::cold;
use crate::framing::{Framing, Lane, Opening, Piece, Request, Side, DESCRIPTION, MAX_MESSAGE};
pub use crate::meta::KEY;
use crate::meta::TAIL;

/// THE AUTH POINTS THIS DOOR OFFERS: none. An association has no head and the door makes no auth
/// call, so the record is stated EMPTY (ruling R2): with no record the host would read
/// `{Head, HeadBody}` and admit a guest line whose auth needs a point no association honours.
const OFFERED_POINTS: [u8; 4] = 0_u32.to_le_bytes();

busbar_contract::statement_extensions!(
    /// The Statement's extensions: this plugin's whole `declares` document, and the auth points it
    /// offers (none).
    EXTENSIONS: [
        (
            busbar_contract::abi::mechanism::extensions::EXT_DECLARES,
            include_bytes!("../declares.json")
        ),
        (
            busbar_contract::abi::transport::EXT_OFFERED_POINTS,
            &OFFERED_POINTS
        ),
    ]
);

/// The published lifecycle settings schema.
const SETTINGS_SCHEMA: &[u8] = include_bytes!("../settings.schema.json");

/// The door's Statement: the `webrtc` datagram framer.
pub const STATEMENT: Statement = {
    let mut s = statement(KEY, env!("CARGO_PKG_VERSION"), 64)
        .with_kind_tail(&TAIL)
        .with_claims(CLAIM_NAMES);
    s.settings_schema = busbar_contract::abi::mechanism::call::Blob::json(SETTINGS_SCHEMA);
    s.extensions = EXTENSIONS;
    s
};

/// One association's framing and the host clock it is read against.
struct Held1 {
    f: Framing,
    base_ns: u64,
    base: Instant,
    /// A message being gathered, per stream (whether it is text is its completing call's).
    gathering: HashMap<u64, Vec<u8>>,
    /// A piece split across calls, whether its rest continues a field line an earlier piece
    /// began, and how many of its bytes are already written (an offset, so a large piece is
    /// never shifted down once per answer).
    partial: Option<(Piece, bool, usize)>,
}

impl Held1 {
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
}

/// One association behind its own lock, so one association's crypto never waits on another's.
type Slot = Arc<Mutex<Option<Held1>>>;

/// The framings one instance holds.
pub struct Framings {
    framings: Mutex<HashMap<u64, Slot>>,
    next: AtomicU64,
}

type State = Held<Framings>;

/// This framer reads no setting: a JSON object (or empty), every key refused.
fn no_settings(settings: &[u8]) -> Result<(), Refusal> {
    settings_reading(settings, &[]).map(drop)
}

impl Life for Framings {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    /// No framer op pends, so a cancel finds nothing in flight.
    const CANCEL: u32 = CANCEL_NOTHING_MOVED;

    fn validate(settings: &[u8]) -> Result<(), Refusal> {
        no_settings(settings)
    }

    fn open(settings: &[u8], _: &[&[u8]], _: u64) -> Result<Self, Refusal> {
        no_settings(settings)?;
        Ok(Self {
            framings: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
        })
    }

    fn refresh(&self, settings: &[u8], _: &[&[u8]], _: u64) -> Result<Refreshed, Refusal> {
        no_settings(settings)?;
        Ok(Refreshed::default())
    }
}

impl Framings {
    fn lock(&self) -> MutexGuard<'_, HashMap<u64, Slot>> {
        self.framings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn slot(&self, token: u64) -> Option<Slot> {
        self.lock().get(&token).cloned()
    }
}

/// Lock the association, forgetting torn state after a panic and reporting whether it was poisoned.
fn hold_torn(slot: &Mutex<Option<Held1>>) -> (MutexGuard<'_, Option<Held1>>, bool) {
    match slot.lock() {
        Ok(held) => (held, false),
        Err(torn) => {
            let mut held = torn.into_inner();
            *held = None;
            slot.clear_poison();
            (held, true)
        }
    }
}

/// One framer op's fixed texts, each opening with the op's name (`<op>: `).
struct OpTexts {
    /// What a framing error forwarded from this op opens with.
    prefix: &'static str,
    no_instance: &'static str,
    no_framing: &'static str,
    torn: &'static str,
}

macro_rules! op_texts {
    ($op:literal) => {
        OpTexts {
            prefix: concat!($op, ": "),
            no_instance: concat!($op, ": no open instance"),
            no_framing: concat!($op, ": no such framing"),
            torn: concat!(
                $op,
                ": the association's state was torn by a panic: it is forgotten"
            ),
        }
    };
}

const BEGIN: OpTexts = op_texts!("begin");
const INGEST: OpTexts = op_texts!("ingest");
const EMIT: OpTexts = op_texts!("emit");
const TIMER: OpTexts = op_texts!("timer");
const FINISH: OpTexts = op_texts!("finish");

/// The room one candidate line takes: a scoped IPv6 address, its port and the newline.
const CANDIDATE_LINE: usize = 96;

/// `addr` as one `ip:port` line in `line`, its length answered.
fn candidate_line(addr: &SocketAddr, line: &mut [u8; CANDIDATE_LINE]) -> usize {
    let mut rest = &mut line[..];
    let _ = std::io::Write::write_fmt(&mut rest, format_args!("{addr}\n"));
    CANDIDATE_LINE - rest.len()
}

/// `why`, a framing's own words, as op `t`'s refusal.
fn refused(t: &OpTexts, why: &str) -> Refusal {
    let text = cold::text(format_args!("{}{why}", t.prefix));
    Refusal::failed(text)
}

fn framings<'a>(
    i: &Instance<'a, State, busbar_contract::plugin::markers::TransportKind>,
    t: &OpTexts,
) -> Result<&'a Framings, Refusal> {
    i.get()
        .map(Held::life)
        .ok_or_else(|| Refusal::failed(t.no_instance))
}

fn addr(s: Lent<'_, AbiStr>) -> Option<SocketAddr> {
    s.as_str().ok()?.parse().ok()
}

/// Read the lane's host state into the framing: new paths, the bound path, the verified bit and
/// the keying-material item. (The host port's address is read once, at `begin`.)
fn host_state(h: &mut Held1, lane: Lent<'_, DatagramLane>, now: Instant) -> Result<(), String> {
    for p in lane.paths().iter() {
        let address = addr(p.field(|x| &x.addr)).ok_or_else(|| {
            cold::text(format_args!("the host's path {} names no address", p.path))
        })?;
        h.f.paths([(p.path, address)]);
    }
    let keying = match lane.keying() {
        Some(k) => {
            check_keying(&k).map_err(|f| {
                cold::text(format_args!(
                    "the keying-material item is malformed: {}",
                    f.field
                ))
            })?;
            Some((k.profile, k.bytes()))
        }
        None => None,
    };
    h.f.host(lane.bound, lane.verified == 1, keying, now)
}

/// Answer into the sink and the lane what the framing owes: routes (bytes in `wire`), pieces (bytes
/// in `frame`), the rendezvous terms, one path request, the deadline, and the flags.
fn answer(
    h: &mut Held1,
    sink: Lent<'_, FramerSink>,
    lane: Option<Lent<'_, DatagramLane>>,
    now_ns: u64,
    o: &mut Out<'_, FramerOut>,
) -> Result<(), String> {
    let mut wire = sink.wire();
    let mut frame = sink.frame();
    let mut pieces = sink.pieces();
    let mut d = DatagramYield::default();
    let mut more = false;

    if let Some(lane) = lane {
        let mut routes = lane.routes();
        while let Some(r) = h.f.next_route() {
            if r.bytes.len() > wire.cap() {
                return Err(
                    "a datagram the media stack sends does not fit the host's wire buffer".into(),
                );
            }
            let room = wire.cap().saturating_sub(wire.asked());
            if routes.asked() >= routes.cap() || room < r.bytes.len() {
                h.f.unroute(r);
                more = true;
                break;
            }
            let at = wire.extend(&r.bytes);
            routes.push(DatagramRoute {
                offset: at as u64,
                len: r.bytes.len() as u64,
                path: r.path,
                lane: match r.lane {
                    Lane::Clear => LANE_CLEAR,
                    Lane::Secured => LANE_SECURED,
                },
            });
        }
        d.routes_len = u32::try_from(routes.asked()).unwrap_or(u32::MAX);
        if let Some(req) = h.f.take_request() {
            (d.request, d.request_from, d.request_to) = match req {
                Request::Bind(p) => (PATH_REQUEST_BIND, 0, p),
                Request::Rebind(a, b) => (PATH_REQUEST_REBIND, a, b),
            };
        }
    }

    if let Some(t) = h.f.take_terms() {
        let parts: [&[u8]; 6] = [
            t.local_user.as_bytes(),
            t.local_secret.as_bytes(),
            t.remote_user.as_bytes(),
            t.remote_secret.as_bytes(),
            &t.peer_fingerprint,
            &[],
        ];
        // Each candidate is one `ip:port` line, written straight into the frame (none is longer
        // than a line buffer: a scoped IPv6 address and its port).
        let mut line = [0_u8; CANDIDATE_LINE];
        let candidates: usize = t
            .candidates
            .iter()
            .map(|c| candidate_line(c, &mut line))
            .sum();
        let total: usize = parts.iter().map(|p| p.len()).sum::<usize>() + candidates;
        // The terms are the first bytes of the frame: they fit it whole, or never will.
        if frame.cap() >= total {
            let mut span = |b: &[u8]| FrameSpan {
                offset: frame.extend(b) as u64,
                len: b.len() as u64,
            };
            d.terms = RendezvousTerms {
                role: if t.initiates {
                    HANDSHAKE_INITIATES
                } else {
                    HANDSHAKE_ANSWERS
                },
                _reserved: 0,
                local_user: span(parts[0]),
                local_secret: span(parts[1]),
                remote_user: span(parts[2]),
                remote_secret: span(parts[3]),
                peer_fingerprint: span(parts[4]),
                candidates: FrameSpan::default(),
            };
            let mut first = None;
            for c in t.candidates.iter() {
                let n = candidate_line(c, &mut line);
                let at = frame.extend(&line[..n]);
                first.get_or_insert(at);
            }
            if let Some(at) = first {
                d.terms.candidates = FrameSpan {
                    offset: at as u64,
                    len: candidates as u64,
                };
            }
        } else {
            return Err("the rendezvous terms do not fit the host's frame buffer".into());
        }
    }

    while let Some((mut p, continued, from)) = h
        .partial
        .take()
        .or_else(|| h.f.next_piece().map(|p| (p, false, 0)))
    {
        let room = frame.cap().saturating_sub(frame.asked());
        if p.failed && p.bytes.len() > room && frame.asked() == 0 {
            p.bytes.truncate(room);
        }
        let left = p.bytes.len().saturating_sub(from);
        if pieces.asked() >= pieces.cap() || (room == 0 && left != 0) {
            h.partial = Some((p, continued, from));
            more = true;
            break;
        }
        let whole = left <= room;
        if !whole && (p.fields || p.failed) && frame.asked() != 0 {
            h.partial = Some((p, continued, from));
            more = true;
            break;
        }
        let n = left.min(room);
        let at = frame.extend(&p.bytes[from..from + n]);
        let flags = piece_flags(&p, continued, whole);
        pieces.push(FramePiece {
            stream: p.stream,
            offset: at as u64,
            len: n as u64,
            code: 0,
            status_class: 0,
            fault: 0,
            flags,
            retry_after_secs: 0,
            declared_len: 0,
        });
        if !whole {
            let continues = p.fields;
            h.partial = Some((p, continues, from + n));
            more = true;
            break;
        }
        if p.stream != DESCRIPTION {
            h.f.recycle(std::mem::take(&mut p.bytes));
        }
    }
    o.set(|o| &o.yielded.wire_len, wire.asked() as u64);
    o.set(|o| &o.yielded.frame_len, frame.asked() as u64);
    o.set(
        |o| &o.yielded.pieces_len,
        u32::try_from(pieces.asked()).unwrap_or(u32::MAX),
    );
    o.set(|o| &o.datagram, d);
    let mut flags = 0;
    more |= h.f.owes() || h.partial.is_some();
    if more {
        flags |= YIELD_MORE;
    } else if h.f.ended() {
        flags |= YIELD_ENDED;
    }
    if let Some(t) = h.f.next_timeout() {
        let ns = h.ns(t).max(now_ns.saturating_add(1));
        flags |= YIELD_HAS_DEADLINE;
        o.set(|o| &o.yielded.next_deadline_ns, ns);
    }
    o.set(|o| &o.yielded.flags, flags);
    Ok(())
}

/// Run `op` on the framing `token` names, then answer what it owes, with the yield flags `op`
/// returns OR-ed into the answer's own. A failed framing, or an `op` or answer that errs, forgets
/// the association and fails the call.
fn with(
    inst: &Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
    t: &OpTexts,
    token: u64,
    sink: Lent<'_, FramerSink>,
    lane: Option<Lent<'_, DatagramLane>>,
    o: &mut Out<'_, FramerOut>,
    op: impl FnOnce(&mut Held1, Instant) -> Result<u32, String>,
) -> Outcome {
    let s = match framings(inst, t) {
        Ok(s) => s,
        Err(r) => return o.fail(r),
    };
    let Some(slot) = s.slot(token) else {
        return o.fail(Refusal::failed(t.no_framing));
    };
    let (mut held, torn) = hold_torn(&slot);
    let Some(h) = held.as_mut() else {
        if torn {
            s.lock().remove(&token);
            return o.fail(Refusal::failed(t.torn));
        }
        return o.fail(Refusal::failed(t.no_framing));
    };
    let now_ns = sink.now_monotonic_ns;
    let now = h.at(now_ns);
    let run = match h.f.failure() {
        Some(why) => Err(cold::copied(why)),
        None => match lane {
            Some(l) => host_state(h, l, now).and_then(|()| op(h, now)),
            None => op(h, now),
        },
    }
    .and_then(|extra| match h.f.failure() {
        Some(why) => Err(cold::copied(why)),
        None => answer(h, sink, lane, now_ns, o).map(|()| extra),
    });
    match run {
        Ok(extra) => {
            if extra != 0 {
                let flags = o.get().yielded.flags;
                o.set(|o| &o.yielded.flags, flags | extra);
            }
            Outcome::Ready
        }
        Err(why) => {
            *held = None;
            s.lock().remove(&token);
            o.fail(refused(t, &why))
        }
    }
}

busbar_contract::not_served! {
    state: State, role: "webrtc framer";
    /// `listen`: the port is the host's.
    NoListen(ListenIn => ListenOut) "listen";
    /// `accept`: the port is the host's.
    NoAccept(AcceptIn => AcceptOut) "accept";
    /// `dial`: the port is the host's.
    NoDial(DialIn => ConnOut) "dial";
    /// `read`: the port is the host's.
    NoRead(ReadIn => IoOut) "read";
    /// `write`: the port is the host's.
    NoWrite(WriteIn => IoOut) "write";
    /// `flush`: the port is the host's.
    NoFlush(ConnIn => OutHead) "flush";
    /// `shut`: the port is the host's.
    NoShut(ShutIn => OutHead) "shut";
    /// `arrival`: the port is the host's.
    NoArrival(ArrivalIn => ArrivalOut) "arrival";
    /// `locate`: an association's far end comes from its description, judged by the host.
    NoLocate(LocateIn => LocateOut) "locate";
    /// `encode`: an association carries no envelope.
    NoEncode(EncodeIn => FramerOut) "encode";
    /// `refuse`: an association's refusal is the signalling unit's.
    NoRefuse(RefuseIn => FramerOut) "refuse";
    /// `detach`: an association is never handed to another framer.
    NoDetach(FramingIn => FramerOut) "detach";
    /// `adopt`: an association is begun at its rendezvous, never adopted.
    NoAdopt(AdoptIn => FramerOut) "adopt";
}

/// What a dialling framing's opening fields offer.
fn opening(i: &Lent<'_, BeginIn>) -> Result<Opening, &'static str> {
    let mut o = Opening::default();
    for f in i.fields().iter() {
        let Ok(name) = f.field(|x| &x.name).as_str() else {
            continue;
        };
        let value = f.field(|x| &x.value).as_str();
        match (name, value) {
            ("channel", Ok(label)) if !label.is_empty() => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "boot: the channel labels are copied once per association, as it opens"
                )]
                o.channels.push(label.to_owned());
            }
            ("channel", _) => {
                return Err("begin: a channel field whose label is empty or not text");
            }
            ("media", Ok("audio")) => o.audio = true,
            _ => {}
        }
    }
    Ok(o)
}

/// The host's public certificate, from the facts.
fn certificate<'a>(i: &Lent<'a, BeginIn>) -> Option<&'a [u8]> {
    let facts: Lent<'a, ConnFacts> = i.facts()?;
    if (facts.size as usize) < std::mem::size_of::<ConnFacts>() {
        return None;
    }
    let der = facts.field(|f| &f.local_certificate).bytes();
    (!der.is_empty()).then_some(der)
}

/// `begin`: an accepting framing waits for the offer; a dialling one yields its offer now.
pub(crate) struct Begin;
impl SafeSlot for Begin {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = BeginIn;
    type Out = FramerOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, BeginIn>,
        mut o: Out<'_, FramerOut>,
    ) -> Outcome {
        let s = match framings(&inst, &BEGIN) {
            Ok(s) => s,
            Err(r) => return o.fail(r),
        };
        let side = match i.side {
            SIDE_ACCEPT => Side::Accept,
            SIDE_DIAL => Side::Dial,
            _ => {
                return o.fail(Refusal::failed(
                    "begin: an association is accepted or dialled, never one stream",
                ))
            }
        };
        let Some(lane) = i.lane() else {
            return o.fail(Refusal::failed("begin: a datagram framer reads its lane"));
        };
        let Some(cert) = certificate(&i) else {
            return o.fail(Refusal::failed("begin: the host presented no certificate"));
        };
        let sink = i.field(|x| &x.sink);
        let now_ns = sink.now_monotonic_ns;
        let base = busbar_contract::mono_instant::instant_at(now_ns);

        let Some(local) = addr(lane.field(|l| &l.local_addr)) else {
            return o.fail(Refusal::failed(
                "begin: the lane names no address of the host's port",
            ));
        };
        let opening = match opening(&i) {
            Ok(offered) => offered,
            Err(why) => return o.fail(Refusal::failed(why)),
        };
        let f = match Framing::begin(side, cert, Some(local), &opening, base) {
            Ok(f) => f,
            Err(why) => return o.fail(refused(&BEGIN, &why)),
        };
        let mut h = Held1 {
            f,
            base_ns: now_ns,
            base,
            gathering: HashMap::new(),
            partial: None,
        };
        if let Err(why) = host_state(&mut h, lane, base) {
            return o.fail(refused(&BEGIN, &why));
        }
        if let Err(why) = answer(&mut h, sink, Some(lane), now_ns, &mut o) {
            return o.fail(refused(&BEGIN, &why));
        }
        let token = s.next.fetch_add(1, Ordering::Relaxed);
        s.lock().insert(token, Arc::new(Mutex::new(Some(h))));
        o.set(|o| &o.framing, token);
        Outcome::Ready
    }
}

/// `ingest`: one datagram, or the far end's description.
pub(crate) struct Ingest;
impl SafeSlot for Ingest {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = IngestIn;
    type Out = FramerOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, IngestIn>,
        mut o: Out<'_, FramerOut>,
    ) -> Outcome {
        let Some(lane) = i.lane() else {
            return o.fail(Refusal::failed("ingest: a datagram framer reads its lane"));
        };
        let bytes = i.bytes();
        let ended = i.end != 0;
        with(
            &inst,
            &INGEST,
            i.framing,
            i.field(|x| &x.sink),
            Some(lane),
            &mut o,
            |h, now| {
                if !bytes.is_empty() {
                    match lane.lane {
                        LANE_RENDEZVOUS => h.f.rendezvous(bytes, now)?,
                        LANE_CLEAR | LANE_SECURED => {
                            let from = addr(lane.field(|l| &l.path_addr))
                                .ok_or("a datagram with no address")?;
                            let l = if lane.lane == LANE_CLEAR {
                                Lane::Clear
                            } else {
                                Lane::Secured
                            };
                            h.f.datagram(lane.path, from, l, bytes, now);
                        }
                        _ => return Err("bytes on no lane".into()),
                    }
                }
                if ended {
                    h.f.finish(now);
                }
                Ok(0)
            },
        )
    }
}

/// `emit`: a message's pieces, gathered; its last piece sends it.
pub(crate) struct Emit;
impl SafeSlot for Emit {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = EmitIn;
    type Out = FramerOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, EmitIn>,
        mut o: Out<'_, FramerOut>,
    ) -> Outcome {
        if i.flags & !EMIT_TEXT != 0 {
            return o.fail(Refusal::refused(
                "emit: the webrtc framer does not support these flags",
            ));
        }
        let bytes = i.bytes();
        let end = i.end_of_frame != 0;
        let text = i.flags & EMIT_TEXT != 0;
        let stream = i.stream;
        with(
            &inst,
            &EMIT,
            i.framing,
            i.field(|x| &x.sink),
            i.lane(),
            &mut o,
            |h, now| emit(h, stream, bytes, end, text, now),
        )
    }
}

/// One piece of a message for `stream` from the host (`end`: it completes the message), gathered
/// until its last; the yield flags the call answers besides.
fn emit(
    h: &mut Held1,
    stream: u64,
    bytes: &[u8],
    end: bool,
    text: bool,
    now: Instant,
) -> Result<u32, String> {
    let full = |h: &Held1| {
        if h.f.stream_full(stream) {
            YIELD_STREAM_FULL
        } else {
            0
        }
    };

    if bytes.is_empty() && !end {
        return Ok(full(h));
    }

    if h.f.stream_failed(stream) || h.f.stream_ended(stream) {
        h.gathering.remove(&stream);
        return Ok(full(h));
    }

    if !h.f.carries(stream) {
        h.gathering.remove(&stream);
        return Err(cold::text(format_args!(
            "no stream {stream} on this association"
        )));
    }
    let gathered = h.gathering.get(&stream).map_or(0, Vec::len);
    if gathered + bytes.len() > MAX_MESSAGE {
        h.gathering.remove(&stream);
        h.f.fail_stream(stream, "a message larger than the channel can ever send");
        return Ok(0);
    }
    if !end {
        h.gathering
            .entry(stream)
            .or_default()
            .extend_from_slice(bytes);
        return Ok(full(h));
    }

    match h.gathering.remove(&stream) {
        Some(mut message) => {
            message.extend_from_slice(bytes);
            h.f.emit(stream, &message, text, now)?;
        }

        None => h.f.emit(stream, bytes, text, now)?,
    }
    Ok(full(h))
}

/// `timer`: the deadline the framing asked for passed.
pub(crate) struct Timer;
impl SafeSlot for Timer {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = FramingIn;
    type Out = FramerOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, FramingIn>,
        mut o: Out<'_, FramerOut>,
    ) -> Outcome {
        with(
            &inst,
            &TIMER,
            i.framing,
            i.field(|x| &x.sink),
            i.lane(),
            &mut o,
            |h, now| {
                h.f.timeout(now);
                Ok(0)
            },
        )
    }
}

/// `finish`: close and drain the association, retaining its token until all output is answered.
pub(crate) struct Finish;
impl SafeSlot for Finish {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = FinishIn;
    type Out = FramerOut;
    type State = State;
    fn call(
        inst: Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
        i: Lent<'_, FinishIn>,
        mut o: Out<'_, FramerOut>,
    ) -> Outcome {
        let s = match framings(&inst, &FINISH) {
            Ok(s) => s,
            Err(r) => return o.fail(r),
        };

        let Some(slot) = s.slot(i.framing) else {
            return o.fail(Refusal::failed(FINISH.no_framing));
        };
        let (mut held, torn) = hold_torn(&slot);
        let Some(h) = held.as_mut() else {
            if torn {
                s.lock().remove(&i.framing);
                return o.fail(Refusal::failed(FINISH.torn));
            }
            return o.fail(Refusal::failed(FINISH.no_framing));
        };
        let sink = i.field(|x| &x.sink);
        let now_ns = sink.now_monotonic_ns;
        let now = h.at(now_ns);
        if !h.f.ended() {
            h.f.finish(now);
        }
        if let Err(why) = answer(h, sink, i.lane(), now_ns, &mut o) {
            *held = None;
            s.lock().remove(&i.framing);
            return o.fail(refused(&FINISH, &why));
        }
        let mut flags = o.get().yielded.flags & !YIELD_HAS_DEADLINE;
        o.set(|o| &o.yielded.next_deadline_ns, 0);
        if flags & YIELD_MORE == 0 {
            *held = None;
            s.lock().remove(&i.framing);
            flags |= YIELD_ENDED;
        }
        o.set(|o| &o.yielded.flags, flags);
        Outcome::Ready
    }
}

busbar_contract::plugin_door! {
    ops: Ops,
    statement: STATEMENT,
    lifecycle: life(Framings),
    kind_ops: {
        listen: Safe<NoListen>,
        accept: Safe<NoAccept>,
        dial: Safe<NoDial>,
        read: Safe<NoRead>,
        write: Safe<NoWrite>,
        flush: Safe<NoFlush>,
        shut: Safe<NoShut>,
        arrival: Safe<NoArrival>,
        locate: Safe<NoLocate>,
        begin: Safe<Begin>,
        ingest: Safe<Ingest>,
        emit: Safe<Emit>,
        encode: Safe<NoEncode>,
        refuse: Safe<NoRefuse>,
        finish: Safe<Finish>,
        detach: Safe<NoDetach>,
        adopt: Safe<NoAdopt>,
        timer: Safe<Timer>,
    },
}

/// The `PIECE_*` bits of one piece of the framing's `p`: `whole` when it carries the last of its
/// bytes, `continued` when a split field block's earlier piece came first. A closed data
/// channel is the stream's END: its own empty piece with [`PIECE_END`] and [`PIECE_END_OF_FRAME`]
/// (the transport contract's "streams end by flag"); an empty piece without it is an empty message.
fn piece_flags(p: &Piece, continued: bool, whole: bool) -> u16 {
    if p.end {
        return PIECE_END | PIECE_END_OF_FRAME;
    }
    if p.failed {
        return PIECE_STREAM_FAILED | PIECE_END_OF_FRAME;
    }
    if p.writable {
        return PIECE_WRITABLE;
    }
    let mut flags = 0_u16;
    if p.fields {
        flags |= PIECE_FIELDS;
        if continued {
            flags |= PIECE_CONTINUED;
        }
    }

    if p.text && !p.fields {
        flags |= PIECE_TEXT;
    }
    if whole {
        flags |= PIECE_END_OF_FRAME;
    }
    flags
}

#[cfg(test)]
#[path = "tests/door_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/settings_schema_tests.rs"]
mod settings_schema_tests;
