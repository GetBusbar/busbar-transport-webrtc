// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! HOT-PATH BENCHMARKS THROUGH THE REAL DOOR: a dialling and an accepting framing of the linked
//! door, each behind its own allocation-free simulated host, wired back to back. One iteration of
//! a channel case is a message each way (emit, every route carried to the far end's `ingest`
//! until both ends are quiet); one iteration of the media case is one Opus frame (SRTP seal and
//! open). The session case is a whole association: both begins, the rendezvous, ICE, keying, the
//! channel open, and both finishes.
//!
//! Reported per iteration: allocations, bytes allocated, and thread CPU (the least of seven
//! runs). `BUSBAR_BENCH_SITES=1` prints one backtrace per allocation of one iteration;
//! `BUSBAR_BENCH_SCALE=n` multiplies the iteration counts (for a profiler); `BUSBAR_BENCH_ONLY=x`
//! runs the cases whose name contains `x`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicIsize, AtomicU64, Ordering};

use busbar_contract::abi::mechanism::call::{AbiStr, Field, Outcome};
use busbar_contract::abi::transport::{
    slot, BeginIn, ConnFacts, DatagramLane, DatagramPath, DatagramRoute, EmitIn, FinishIn,
    FramePiece, FramerOut, FramerSink, FramingIn, IngestIn, KeyingMaterial, EMIT_TEXT, LANE_CLEAR,
    LANE_RENDEZVOUS, PIECE_END_OF_FRAME, PIECE_FIELDS, SIDE_ACCEPT, SIDE_DIAL, YIELD_HAS_DEADLINE,
    YIELD_MORE,
};
use busbar_plugin_loader::dispatch::kinds::transport::Transport;
use busbar_plugin_loader::dispatch::{
    load_linked, DispatchConfig, Dispatcher, Frame, InFrame, LinkedRow, Plugin,
};

/// The plugin's ABI test helpers the benchmarks drive the door with (as
/// `transport-webrtc-plugin/tests/support/abi.rs` has them).
mod conf {
    use busbar_contract::abi::mechanism::call::{Blob, InHead, OutHead, BLOB_JSON};
    use busbar_contract::abi::mechanism::lifecycle::{slot as life, OpenIn, OpenOut};
    use busbar_plugin_loader::dispatch::kinds::transport::Transport;
    use busbar_plugin_loader::dispatch::{
        in_head, out_head, Bind, Called, ConnTable, Dispatcher, Frame, InFrame, NoSink, OutFrame,
        Plugin,
    };
    use std::sync::Arc;

    pub fn input<T: InFrame>() -> T {
        // SAFETY: ABI inputs consist of plain C fields with a valid zero representation.
        let mut value: T = unsafe { std::mem::MaybeUninit::zeroed().assume_init() };
        // SAFETY: InFrame requires the common header at offset zero.
        unsafe {
            std::ptr::addr_of_mut!(value)
                .cast::<InHead>()
                .write(in_head())
        };
        value
    }
    pub fn output<T: OutFrame>() -> T {
        // SAFETY: ABI outputs consist of plain C fields with a valid zero representation.
        let mut value: T = unsafe { std::mem::MaybeUninit::zeroed().assume_init() };
        // SAFETY: OutFrame requires the common header at offset zero.
        unsafe {
            std::ptr::addr_of_mut!(value)
                .cast::<OutHead>()
                .write(out_head())
        };
        value
    }
    pub fn called(call: &Called) -> String {
        let text = call
            .error
            .as_deref()
            .map(String::from_utf8_lossy)
            .unwrap_or_default();
        format!("{:?} lease={} {text}", call.outcome, call.lease != 0)
    }
    pub fn bind(dispatcher: &Dispatcher, instance: &str) -> Bind {
        Bind {
            instance: Arc::from(instance),
            max_inflight_cap: 1024,
            sink: Arc::new(NoSink),
            dispatcher: dispatcher.adopter(),
            conns: ConnTable::NoNeeds,
        }
    }
    pub fn open(plugin: &Plugin<Transport>) -> Called {
        let mut frame: Frame<OpenIn, OpenOut> = Frame::new(input(), output());
        frame.input.settings = Blob {
            ptr: b"{}".as_ptr(),
            len: 2,
            fmt: BLOB_JSON,
            flags: 0,
        };
        frame.input.generation = 1;
        plugin.call(life::OPEN, &mut frame)
    }
}

// ---------------------------------------------------------------- counting allocator

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicIsize = AtomicIsize::new(0);

std::thread_local! {
    static SITES: Cell<bool> = const { Cell::new(false) };
    static IN_SITE: Cell<bool> = const { Cell::new(false) };
}

fn site(size: usize) {
    let on = SITES.try_with(Cell::get).unwrap_or(false);
    if !on || IN_SITE.try_with(|c| c.replace(true)).unwrap_or(true) {
        return;
    }
    let bt = std::backtrace::Backtrace::force_capture().to_string();
    let frames: Vec<&str> = bt
        .lines()
        .map(str::trim)
        .filter(|l| {
            !l.starts_with("at ")
                && !l.contains("std::backtrace")
                && !l.contains("hot_paths::site")
                && !l.contains("<hot_paths::Counting")
                && !l.contains("alloc::")
                && !l.contains("__rust")
                && !l.contains("core::")
        })
        .take(6)
        .collect();
    eprintln!("ALLOC {size:>7} B  {}", frames.join("  <  "));
    let _ = IN_SITE.try_with(|c| c.set(false));
}

// SAFETY: every method forwards to the system allocator unchanged; the counters are atomics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(l.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(l.size() as isize, Ordering::Relaxed);
        site(l.size());
        // SAFETY: forwarded as is.
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(l.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(l.size() as isize, Ordering::Relaxed);
        site(l.size());
        // SAFETY: forwarded as is.
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        // SAFETY: forwarded as is.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(n as u64, Ordering::Relaxed);
        LIVE.fetch_add(n as isize - l.size() as isize, Ordering::Relaxed);
        site(n);
        // SAFETY: forwarded as is.
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn thread_cpu_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` is a valid timespec the call writes.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

// ---------------------------------------------------------------- the simulated host

const CERT: &[u8] = b"the host's public certificate, DER";
const PROFILE: u32 = 0x0007;
const KEYING_LEN: usize = 56;
const MEDIA_BASE: u64 = 0x1_0000_0000;
const DIAL: &str = "198.51.100.1:40000";
const ACCEPT: &str = "203.0.113.9:3478";

fn door() -> Plugin<Transport> {
    let d = Dispatcher::new(
        DispatchConfig::default(),
        busbar_contract::services::test_caller_binding(),
    );
    let row = LinkedRow::of(busbar_transport_webrtc::linked::door).expect("real door statement");
    let p = load_linked::<Transport>(&row, conf::bind(&d, "webrtc")).expect("loads");
    assert_eq!(conf::open(&p).outcome, Outcome::Ready);
    p
}

/// One end's host: its buffers, reused across calls, and what it has heard.
struct End {
    addr: &'static str,
    side: u32,
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
    routes: Vec<DatagramRoute>,
    path_addrs: Vec<Vec<u8>>,
    paths: Vec<DatagramPath>,
    bound: u32,
    verified: bool,
    keying: Option<Vec<u8>>,
    token: u64,
    now_ns: u64,
    deadline: u64,
    /// The description it yielded (stream 0).
    desc: Vec<u8>,
    /// The first channel stream it was told the label of.
    channel: u64,
    /// Whole data messages heard, and their bytes.
    messages: u64,
    heard_bytes: u64,
    /// Routes owed to the far end: `(lane, offset, len)` into `out`.
    out: Vec<u8>,
    out_routes: Vec<(u32, usize, usize)>,
    more: bool,
}

impl End {
    fn new(addr: &'static str, side: u32) -> Self {
        Self {
            addr,
            side,
            wire: vec![0; 64 * 1024],
            frame: vec![0; 64 * 1024],
            pieces: vec![
                FramePiece {
                    stream: 0,
                    offset: 0,
                    len: 0,
                    code: 0,
                    status_class: 0,
                    fault: 0,
                    flags: 0,
                    retry_after_secs: 0,
                    declared_len: 0,
                };
                64
            ],
            routes: vec![DatagramRoute::default(); 64],
            path_addrs: Vec::with_capacity(4),
            paths: Vec::with_capacity(4),
            bound: 0,
            verified: false,
            keying: None,
            token: 0,
            now_ns: 1_000_000,
            deadline: 0,
            desc: Vec::new(),
            channel: 0,
            messages: 0,
            heard_bytes: 0,
            out: Vec::with_capacity(1 << 20),
            out_routes: Vec::with_capacity(4096),
            more: false,
        }
    }

    fn path_of(&mut self, addr: &str) -> u32 {
        if let Some(i) = self.path_addrs.iter().position(|a| a == addr.as_bytes()) {
            return i as u32 + 1;
        }
        self.path_addrs.push(addr.as_bytes().to_vec());
        self.paths.clear();
        for (i, a) in self.path_addrs.iter().enumerate() {
            self.paths.push(DatagramPath {
                path: i as u32 + 1,
                _reserved: 0,
                addr: AbiStr::over(a),
            });
        }
        self.path_addrs.len() as u32
    }

    fn sink(&mut self) -> FramerSink {
        FramerSink {
            wire: self.wire.as_mut_ptr(),
            wire_cap: self.wire.len(),
            frame: self.frame.as_mut_ptr(),
            frame_cap: self.frame.len(),
            pieces: self.pieces.as_mut_ptr(),
            pieces_cap: self.pieces.len(),
            now_monotonic_ns: self.now_ns,
            now_unix_ns: self.now_ns,
            heads: std::ptr::null_mut(),
            heads_cap: 0,
        }
    }

    fn lane(&self, lane: u32, from: u32, keying: *const KeyingMaterial) -> DatagramLane {
        let path_addr = if from == 0 {
            AbiStr::ABSENT
        } else {
            AbiStr::over(&self.path_addrs[from as usize - 1])
        };
        DatagramLane {
            size: std::mem::size_of::<DatagramLane>() as u32,
            lane,
            path: from,
            bound: self.bound,
            path_addr,
            local_addr: AbiStr::of_bytes(self.addr.as_bytes()),
            verified: u32::from(self.verified),
            _reserved: 0,
            keying,
            routes: self.routes.as_ptr() as *mut DatagramRoute,
            routes_cap: self.routes.len(),
            paths: if self.paths.is_empty() {
                std::ptr::null()
            } else {
                self.paths.as_ptr()
            },
            paths_len: self.paths.len(),
        }
    }

    fn take(&mut self, outcome: Outcome, o: &FramerOut) {
        assert_eq!(outcome, Outcome::Ready, "a call failed");
        let y = &o.yielded;
        for p in &self.pieces[..(y.pieces_len as usize).min(self.pieces.len())] {
            let b = &self.frame[p.offset as usize..(p.offset + p.len) as usize];
            if p.stream == 0 {
                self.desc.extend_from_slice(b);
            } else if p.flags & PIECE_FIELDS != 0 {
                if self.channel == 0 && b.starts_with(b"label: ") {
                    self.channel = p.stream;
                }
            } else {
                self.heard_bytes += p.len;
                if p.flags & PIECE_END_OF_FRAME != 0 {
                    self.messages += 1;
                }
            }
        }
        let d = &o.datagram;
        for r in &self.routes[..d.routes_len as usize] {
            let at = self.out.len();
            self.out
                .extend_from_slice(&self.wire[r.offset as usize..(r.offset + r.len) as usize]);
            self.out_routes.push((r.lane, at, r.len as usize));
        }
        if d.request != 0 {
            self.bound = d.request_to;
        }
        self.more = y.flags & YIELD_MORE != 0;
        self.deadline = if y.flags & YIELD_HAS_DEADLINE != 0 {
            y.next_deadline_ns
        } else {
            0
        };
    }
}

fn go<I: InFrame>(p: &Plugin<Transport>, s: u32, i: I) -> (Outcome, FramerOut) {
    let mut f = Frame::new(i, conf::output::<FramerOut>());
    let c = p.call(s, &mut f);
    if c.outcome != Outcome::Ready {
        panic!("{}", conf::called(&c));
    }
    (c.outcome, f.out)
}

fn begin(p: &Plugin<Transport>, e: &mut End, fields: &[(&[u8], &[u8])]) {
    let facts = ConnFacts {
        size: std::mem::size_of::<ConnFacts>() as u32,
        _reserved: 0,
        offered_name: AbiStr::ABSENT,
        agreed_protocol: AbiStr::ABSENT,
        peer_subject: AbiStr::ABSENT,
        peer_issuer: AbiStr::ABSENT,
        peer_fingerprint: AbiStr::ABSENT,
        claim: AbiStr::ABSENT,
        local_certificate: AbiStr::over(CERT),
    };
    let fields: Vec<Field> = fields
        .iter()
        .map(|(n, v)| Field {
            name: AbiStr::over(n),
            value: AbiStr::over(v),
        })
        .collect();
    let l = e.lane(0, 0, std::ptr::null());
    let mut i: BeginIn = conf::input();
    i.side = e.side;
    i.scheme = busbar_contract::abi::host::service::SCHEME_SECURE;
    i.facts = &facts;
    i.sink = e.sink();
    (i.fields, i.fields_len) = (fields.as_ptr(), fields.len());
    i.lane = &l;
    let (outcome, o) = go(p, slot::BEGIN, i);
    e.take(outcome, &o);
    e.token = o.framing;
}

fn ingest(p: &Plugin<Transport>, e: &mut End, lane: u32, from: u32, bytes: &[u8]) {
    let material = e.keying.take();
    let item = material.as_ref().map(|m| KeyingMaterial {
        size: std::mem::size_of::<KeyingMaterial>() as u32,
        profile: PROFILE,
        bytes: m.as_ptr(),
        len: m.len(),
    });
    let k = item.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
    let l = e.lane(lane, from, k);
    let mut i: IngestIn = conf::input();
    (i.framing, i.bytes, i.len, i.sink, i.lane) =
        (e.token, bytes.as_ptr(), bytes.len(), e.sink(), &l);
    let (outcome, o) = go(p, slot::INGEST, i);
    e.take(outcome, &o);
}

fn timer(p: &Plugin<Transport>, e: &mut End) {
    let l = e.lane(0, 0, std::ptr::null());
    let mut i: FramingIn = conf::input();
    (i.framing, i.sink, i.lane) = (e.token, e.sink(), &l);
    let (outcome, o) = go(p, slot::TIMER, i);
    e.take(outcome, &o);
}

fn emit(p: &Plugin<Transport>, e: &mut End, stream: u64, bytes: &[u8], end: bool, text: bool) {
    let l = e.lane(0, 0, std::ptr::null());
    let mut i: EmitIn = conf::input();
    (i.framing, i.stream, i.bytes, i.len) = (e.token, stream, bytes.as_ptr(), bytes.len());
    i.end_of_frame = u32::from(end);
    i.flags = if text { EMIT_TEXT } else { 0 };
    (i.sink, i.lane) = (e.sink(), &l);
    let (outcome, o) = go(p, slot::EMIT, i);
    e.take(outcome, &o);
}

fn finish(p: &Plugin<Transport>, e: &mut End) -> bool {
    let l = e.lane(0, 0, std::ptr::null());
    let mut i: FinishIn = conf::input();
    (i.framing, i.sink, i.lane) = (e.token, e.sink(), &l);
    let (outcome, o) = go(p, slot::FINISH, i);
    e.take(outcome, &o);
    o.yielded.flags & YIELD_MORE == 0
}

/// Carry every route `from` owes to `to`; whether anything moved.
fn carry(p: &Plugin<Transport>, from: &mut End, to: &mut End) -> bool {
    if from.out_routes.is_empty() {
        return false;
    }
    let path = to.path_of(from.addr);
    for k in 0..from.out_routes.len() {
        let (lane, at, len) = from.out_routes[k];
        ingest(p, to, lane, path, &from.out[at..at + len]);
    }
    from.out_routes.clear();
    from.out.clear();
    true
}

/// Carry both ways until both ends are quiet; ask an end with more to answer again.
fn pump(p: &Plugin<Transport>, a: &mut End, b: &mut End) {
    loop {
        let mut moved = carry(p, a, b) | carry(p, b, a);
        for e in [&mut *a, &mut *b] {
            if e.more {
                moved = true;
                timer(p, e);
            }
        }
        if !moved {
            return;
        }
    }
}

/// Advance both clocks by `ms`, running a timer that is due, then pump.
fn tick(p: &Plugin<Transport>, a: &mut End, b: &mut End, ms: u64) {
    for e in [&mut *a, &mut *b] {
        e.now_ns += ms * 1_000_000;
        if e.deadline != 0 && e.deadline <= e.now_ns {
            timer(p, e);
        }
    }
    pump(p, a, b);
}

/// A whole association through the table, keyed and with its channel open.
fn associate(p: &Plugin<Transport>) -> (End, End) {
    let (mut dial, mut accept) = (End::new(DIAL, SIDE_DIAL), End::new(ACCEPT, SIDE_ACCEPT));
    associate_into(p, &mut dial, &mut accept);
    (dial, accept)
}

/// [`associate`] over two hosts the caller made.
fn associate_into(p: &Plugin<Transport>, dial: &mut End, accept: &mut End) {
    let (dial, accept) = (&mut *dial, &mut *accept);
    begin(p, dial, &[(b"channel", b"events"), (b"media", b"audio")]);
    begin(p, accept, &[]);
    let offer = std::mem::take(&mut dial.desc);
    ingest(p, accept, LANE_RENDEZVOUS, 0, &offer);
    let answer = std::mem::take(&mut accept.desc);
    ingest(p, dial, LANE_RENDEZVOUS, 0, &answer);
    dial.path_of(ACCEPT);
    for _ in 0..400 {
        timer(p, dial);
        timer(p, accept);
        tick(p, dial, accept, 10);
        if dial.bound != 0 && accept.bound != 0 {
            break;
        }
    }
    assert!(dial.bound != 0 && accept.bound != 0, "ICE bound both ends");
    let material: Vec<u8> = (0..KEYING_LEN as u8).collect();
    for e in [&mut *dial, &mut *accept] {
        e.verified = true;
        e.keying = Some(material.clone());
        ingest(p, e, LANE_CLEAR, 0, &[]);
    }
    for _ in 0..400 {
        tick(p, dial, accept, 10);
        if accept.channel != 0 {
            break;
        }
    }
    assert_ne!(accept.channel, 0, "the channel opened");
    dial.channel = 1;
    // Settle anything the open left in flight.
    for _ in 0..50 {
        tick(p, dial, accept, 10);
    }
}

fn end_both(p: &Plugin<Transport>, dial: &mut End, accept: &mut End) {
    for e in [&mut *dial, &mut *accept] {
        for _ in 0..16 {
            if finish(p, e) {
                break;
            }
        }
    }
}

// ---------------------------------------------------------------- measurement

fn scale() -> u64 {
    std::env::var("BUSBAR_BENCH_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
}

struct Report {
    allocs: f64,
    bytes: f64,
    cpu_ns: f64,
}

fn measure(iters: u64, mut once: impl FnMut()) -> Report {
    for _ in 0..(iters / 4).max(2) {
        once();
    }
    if std::env::var_os("BUSBAR_BENCH_SITES").is_some() {
        SITES.with(|s| s.set(true));
        once();
        SITES.with(|s| s.set(false));
    }
    let mut best = u64::MAX;
    let (mut allocs, mut bytes) = (0, 0);
    for run in 0..7 {
        let (a0, b0) = (
            ALLOCS.load(Ordering::Relaxed),
            BYTES.load(Ordering::Relaxed),
        );
        let t0 = thread_cpu_ns();
        for _ in 0..iters {
            once();
        }
        let t = thread_cpu_ns() - t0;
        if run == 0 {
            allocs = ALLOCS.load(Ordering::Relaxed) - a0;
            bytes = BYTES.load(Ordering::Relaxed) - b0;
        }
        best = best.min(t);
    }
    Report {
        allocs: allocs as f64 / iters as f64,
        bytes: bytes as f64 / iters as f64,
        cpu_ns: best as f64 / iters as f64,
    }
}

fn print(name: &str, r: &Report) {
    println!(
        "{name:<34} {:>9.1} allocs {:>11.0} B {:>10.2} us",
        r.allocs,
        r.bytes,
        r.cpu_ns / 1000.0
    );
}

fn want(name: &str) -> bool {
    std::env::var("BUSBAR_BENCH_ONLY").map_or(true, |o| name.contains(&o))
}

/// A message each way on the channel: `ask` bytes from the dialling end, `reply` back.
fn channel_case(
    p: &Plugin<Transport>,
    name: &str,
    ask: usize,
    reply: usize,
    piece: usize,
    text: bool,
    iters: u64,
) {
    if !want(name) {
        return;
    }
    let (mut dial, mut accept) = associate(p);
    let fill = if text { b'a' } else { 0x5a };
    let ask = vec![fill; ask];
    let reply = vec![fill; reply];
    let live0 = LIVE.load(Ordering::Relaxed);
    let mut sent = 0_u64;
    let r = measure(iters * scale(), || {
        let (dc, ac) = (dial.channel, accept.channel);
        for (k, chunk) in ask.chunks(piece).enumerate() {
            let last = (k + 1) * piece >= ask.len();
            emit(p, &mut dial, dc, chunk, last, text);
        }
        pump(p, &mut dial, &mut accept);
        for (k, chunk) in reply.chunks(piece).enumerate() {
            let last = (k + 1) * piece >= reply.len();
            emit(p, &mut accept, ac, chunk, last, text);
        }
        tick(p, &mut dial, &mut accept, 1);
        sent += 1;
    });
    assert!(
        accept.messages + 2 >= sent && dial.messages + 2 >= sent,
        "{name}: messages were lost ({} / {} of {sent})",
        accept.messages,
        dial.messages
    );
    print(name, &r);
    println!(
        "{:<34} held by the pair after the calls: {} B more than when keyed",
        "",
        LIVE.load(Ordering::Relaxed) - live0
    );
    end_both(p, &mut dial, &mut accept);
}

fn main() {
    if std::env::args().any(|a| a == "--list") {
        return;
    }
    let p = door();

    channel_case(
        &p,
        "channel text 256 B / 1 KiB",
        256,
        1024,
        1 << 20,
        true,
        400,
    );
    channel_case(
        &p,
        "channel binary 256 B / 1 KiB",
        256,
        1024,
        1 << 20,
        false,
        400,
    );
    channel_case(
        &p,
        "channel binary 16 KiB / 16 KiB",
        16 << 10,
        16 << 10,
        1 << 20,
        false,
        100,
    );
    channel_case(
        &p,
        "channel binary 64 KiB in 16 KiB emits",
        64 << 10,
        256,
        16 << 10,
        false,
        40,
    );

    if want("media") {
        let (mut dial, mut accept) = associate(&p);
        let mut frame = vec![0x11_u8; 160];
        frame[0] = 0xF8;
        let before = accept.heard_bytes;
        let mut n = 0_u64;
        let r = measure(1000 * scale(), || {
            emit(&p, &mut dial, MEDIA_BASE, &frame, true, false);
            tick(&p, &mut dial, &mut accept, 20);
            n += 1;
        });
        assert!(accept.heard_bytes - before >= (n - 4) * 160, "media lost");
        print("media opus 160 B frame", &r);
        end_both(&p, &mut dial, &mut accept);
    }

    if want("session") {
        let r = measure(10 * scale(), || {
            let (mut dial, mut accept) = associate(&p);
            end_both(&p, &mut dial, &mut accept);
        });
        print("session (associate + finish)", &r);
    }

    if want("idle") {
        let (mut dial, mut accept) = (End::new(DIAL, SIDE_DIAL), End::new(ACCEPT, SIDE_ACCEPT));
        let live0 = LIVE.load(Ordering::Relaxed);
        associate_into(&p, &mut dial, &mut accept);
        let open = LIVE.load(Ordering::Relaxed) - live0;
        end_both(&p, &mut dial, &mut accept);
        println!(
            "{:<34} held by an open keyed pair: {open} B; after both finish: {} B",
            "idle",
            LIVE.load(Ordering::Relaxed) - live0
        );
    }
}
