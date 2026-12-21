// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Drives the linked plugin on a deterministic clock and records `<label> <status> <hex>` lines.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{Instance, OpenAnswer, OutLease, Session};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::host_side::watch::{ENTRY_DESCRIBE, ENTRY_OPEN};
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use busbar_plugin_sdk::transport as tp;
use busbar_plugin_sdk::types::{Bytes, Call, Slice, Status, Str};
/// Deterministic FNV-1a stand-in crypto so golden transcripts are reproducible across runs.
struct NoCrypto;

fn mix(alg: u32, key: &[u8], parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    for (lane, chunk) in out.chunks_mut(8).enumerate() {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ lane as u64;
        let head = alg.to_le_bytes();
        for byte in head
            .iter()
            .chain(key)
            .chain(parts.iter().copied().flatten())
        {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        chunk.copy_from_slice(&hash.to_le_bytes()[..chunk.len()]);
    }
    out
}

fn out_len(alg: u32) -> usize {
    use busbar_plugin_sdk::host::alg as a;
    match alg {
        a::SHA1 | a::HMAC_SHA1 => 20,
        a::SHA384 | a::HMAC_SHA384 => 48,
        a::SHA512 | a::HMAC_SHA512 => 64,
        _ => 32,
    }
}

struct MixStream {
    alg: u32,
    bytes: Vec<u8>,
}

impl StreamDigest for MixStream {
    fn update(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
    }
    fn finish(self: Box<Self>) -> CryptoOut {
        let m = mix(self.alg, &[], &[&self.bytes], out_len(self.alg));
        CryptoOut::written(m.len(), |out| {
            out.copy_from_slice(&m);
            Ok(())
        })
    }
}

const TAG: usize = 16;

fn keystream_xor(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let stream = mix(
        busbar_plugin_sdk::host::alg::AES_CTR,
        key,
        &[iv],
        data.len(),
    );
    data.iter().zip(stream).map(|(d, s)| d ^ s).collect()
}

fn aead_tag(key: &[u8], nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Vec<u8> {
    use busbar_plugin_sdk::host::alg;
    mix(alg::AEAD_SEAL_EXPLICIT, key, &[nonce, aad, sealed], TAG)
}

fn answered(bytes: &[u8]) -> CryptoOut {
    CryptoOut::written(bytes.len(), |out| {
        out.copy_from_slice(bytes);
        Ok(())
    })
}

impl HostCrypto for NoCrypto {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        use busbar_plugin_sdk::host::{alg, crypto_status};
        match r.alg {
            alg::AES_CTR => answered(&keystream_xor(r.key, r.aux, r.data)),
            alg::AEAD_SEAL_EXPLICIT => {
                let mut sealed = keystream_xor(r.key, r.aux, r.data);
                let tag = aead_tag(r.key, r.aux, r.aad, &sealed);
                sealed.extend_from_slice(&tag);
                answered(&sealed)
            }
            alg::AEAD_OPEN => {
                let Some(at) = r.data.len().checked_sub(TAG) else {
                    return CryptoOut::status(crypto_status::BAD);
                };
                let (sealed, tag) = r.data.split_at(at);
                if aead_tag(r.key, r.aux, r.aad, sealed) != tag {
                    return CryptoOut::status(crypto_status::BAD);
                }
                answered(&keystream_xor(r.key, r.aux, sealed))
            }
            _ => answered(&mix(r.alg, r.key, &[r.data], out_len(r.alg))),
        }
    }
    fn random(out: &mut [u8]) -> Result<(), u32> {
        static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        out.copy_from_slice(&mix(0, &call.to_le_bytes(), &[], out.len()));
        Ok(())
    }
    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        let m = mix(busbar_plugin_sdk::host::alg::HMAC_SHA256, key, parts, 32);
        Ok(m.try_into().expect("32 bytes"))
    }
    fn digest_stream(alg: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Ok(Box::new(MixStream {
            alg,
            bytes: Vec::new(),
        }))
    }
}

const MAX_OUT: usize = 16 << 20;

/// Instance slot passed to `entry::guard_fixed` so host `random`/`crypto` serve each crossing.
const SLOT: u32 = 1;

fn method(slot: usize) -> u8 {
    u8::try_from(slot).expect("a method slot below 56")
}

fn cross(
    log: &mut String,
    label: &str,
    entry_index: u8,
    f: impl FnOnce(&mut OutLease) -> Status,
) -> Vec<u8> {
    let mut block = vec![0; MAX_OUT];
    let (status, bytes) = entry::guard_fixed(SLOT, entry_index, &mut block, |lease| {
        let status = f(lease);
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("the entry guard ran");
    let _ = write!(log, "{label} {} ", status.0);
    for b in &recorded(label, &bytes) {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}

/// Zeroes heap-pointer `INSTANCE` handles in `open` answers for deterministic transcripts.
fn recorded(label: &str, answer: &[u8]) -> Vec<u8> {
    let mut bytes = answer.to_vec();
    let mut at = 0;
    while let Some((rec_tag, len)) = record_head(&bytes, at) {
        let body = at + 8;
        if rec_tag == busbar_plugin_sdk::records::tag::INSTANCE
            && len == 8
            && (label == "open" || label.starts_with("open."))
        {
            if let Some(inst) = bytes.get_mut(body..body + 8) {
                inst.fill(0);
            }
        }
        at = body + len.next_multiple_of(8);
    }
    bytes
}

fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}

const START_NS: u64 = 1_000_000_000;

/// Monotonic transcript clock advanced only by [`Act::Settle`].
static CLOCK: AtomicU64 = AtomicU64::new(START_NS);

fn now() -> u64 {
    CLOCK.load(Ordering::Relaxed)
}

extern "C" fn fixed_clock(_: busbar_plugin_sdk::ffi::Ctx<'_>) -> u64 {
    now()
}

static FIXED: Host = {
    let base = host::<NoCrypto>();
    Host::new(
        0,
        busbar_plugin_sdk::ffi::HostFns {
            now: Some(fixed_clock),
            mono: Some(fixed_clock),
            ..*base.fns()
        },
    )
};

pub enum Step<'a> {
    Begin(tp::ConnInfo<'a>),
    Emit {
        stream: u64,
        pieces: u32,
        arg: u32,
        credit: u64,
        parts: &'a [&'a [u8]],
    },
    Timer,
    Datagram {
        path: u32,
        flags: u32,
        bytes: &'a [u8],
    },
    Event {
        ev: u32,
        arg: &'a [u8],
    },
    Drop,
    Pair {
        opening: &'a [u8],
        fingerprint: &'a str,
        dial: &'a str,
        accept: &'a str,
        acts: &'a [Act<'a>],
    },
}

pub fn transport(plugin: &'static LinkedPlugin, settings: &[u8], steps: &[Step<'_>]) -> String {
    CLOCK.store(START_NS, Ordering::Relaxed);
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", ENTRY_DESCRIBE, |lease| {
        image.describe(&FIXED, lease)
    });
    let open =
        |flags, lease: &mut OutLease, inst: &mut Option<Instance<tp::Marker>>| match image
            .open::<tp::Marker>(&FIXED, settings.to_vec(), flags, lease)
        {
            OpenAnswer::Done(status, opened) => {
                *inst = opened;
                status
            }
            OpenAnswer::Chain(_) => Status::FAULT,
        };
    cross(&mut log, "check", ENTRY_OPEN, |lease| {
        open(OPEN_DRY_RUN, lease, &mut None)
    });
    let mut inst = None;
    cross(&mut log, "open", ENTRY_OPEN, |lease| {
        open(0, lease, &mut inst)
    });
    let Some(inst) = inst.map(Arc::new) else {
        return log;
    };
    let mut session: Option<Session<tp::Marker>> = None;
    for (n, step) in steps.iter().enumerate() {
        let on = |session: &mut Option<Session<tp::Marker>>,
                  slot: usize,
                  lease: &mut OutLease,
                  call: &Call<'_>| match session.as_mut() {
            Some(s) => s.call(slot, call, lease),
            None => Status::FAULT,
        };
        match step {
            Step::Begin(conn) => cross(
                &mut log,
                &format!("{n}.begin"),
                method(tp::slot::begin),
                |lease| {
                    let (status, opened) = tp::pack::begin(now(), conn, |c| {
                        inst.open_session(tp::slot::begin, c, lease)
                    });
                    session = opened;
                    status
                },
            ),
            Step::Emit {
                stream,
                pieces,
                arg,
                credit,
                parts,
            } => cross(
                &mut log,
                &format!("{n}.emit"),
                method(tp::slot::emit),
                |lease| {
                    let blobs: Vec<Bytes<'_>> = parts.iter().map(|p| Bytes::new(p)).collect();
                    tp::pack::emit(
                        now(),
                        *stream,
                        *pieces,
                        *arg,
                        *credit,
                        Slice::new(&blobs),
                        |c| on(&mut session, tp::slot::emit, lease, c),
                    )
                },
            ),
            Step::Timer => cross(
                &mut log,
                &format!("{n}.timer"),
                method(tp::slot::timer),
                |lease| tp::pack::timer(now(), |c| on(&mut session, tp::slot::timer, lease, c)),
            ),
            Step::Datagram { path, flags, bytes } => cross(
                &mut log,
                &format!("{n}.datagram"),
                method(tp::slot::datagram),
                |lease| {
                    tp::pack::datagram(now(), *path, *flags, Bytes::new(bytes), |c| {
                        on(&mut session, tp::slot::datagram, lease, c)
                    })
                },
            ),
            Step::Event { ev, arg } => cross(
                &mut log,
                &format!("{n}.event"),
                method(tp::slot::event),
                |lease| {
                    tp::pack::event(now(), *ev, Bytes::new(arg), |c| {
                        on(&mut session, tp::slot::event, lease, c)
                    })
                },
            ),
            Step::Drop => {
                session = None;
                let _ = writeln!(log, "{n}.drop");
                Vec::new()
            }
            Step::Pair {
                opening,
                fingerprint,
                dial,
                accept,
                acts,
            } => {
                let ends = [
                    (dial, tp::CONN_DIAL, *opening),
                    (accept, tp::CONN_ACCEPT, &[][..]),
                ];
                let mut pair = Pair::new(&mut log, n, ends.map(|(at, _, _)| *at));
                for (end, (at, flags, head)) in ends.into_iter().enumerate() {
                    let conn = tp::ConnInfo {
                        role: tp::ROLE_DATAGRAM,
                        flags,
                        alpn: Str::new(""),
                        sni: Str::new(""),
                        peer: Str::new(""),
                        local: Str::new(at),
                        tls_peer_cert: Bytes::EMPTY,
                        leftover: Bytes::EMPTY,
                        head: Bytes::new(head),
                        local_fingerprint: Str::new(fingerprint),
                        mono_ns: now(),
                    };
                    pair.begin(&inst, end, &conn);
                }
                pair.run(acts);
                Vec::new()
            }
        };
    }
    log
}

pub enum Act<'a> {
    Emit {
        end: usize,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: &'a [&'a [u8]],
    },
    /// Moves the dialling peer's apparent source address (NAT remap).
    Remap(&'a str),
    /// Delivers queued events and due timers over `ms` milliseconds.
    Settle(u64),
}

pub const DIAL: usize = 0;
pub const ACCEPT: usize = 1;

/// RFC 7714 §14.2 `SRTP_AEAD_AES_128_GCM` and its keying material length (2x16 key + 2x12 salt).
const PROFILE_AEAD_AES_128_GCM: u32 = 0x0007;
const KEYING_LEN: u8 = 2 * 16 + 2 * 12;

const MAX_CROSSINGS: usize = 100_000;

enum Input {
    Event(u32, Vec<u8>),
    Datagram {
        path: u32,
        flags: u32,
        bytes: Vec<u8>,
    },
    Timer,
}

struct Leg {
    name: &'static str,
    session: Option<Session<tp::Marker>>,
    from: String,
    /// Path IDs are 1-based (`index + 1`).
    paths: Vec<String>,
    wake: Option<u64>,
    secure: Option<u32>,
}

impl Leg {
    fn path_to(&mut self, addr: &str) -> (u32, bool) {
        if let Some(i) = self.paths.iter().position(|a| a == addr) {
            return (path_id(i), false);
        }
        self.paths.push(addr.to_owned());
        (path_id(self.paths.len() - 1), true)
    }

    fn addr(&self, path: u32) -> String {
        usize::try_from(path)
            .ok()
            .and_then(|p| p.checked_sub(1))
            .and_then(|i| self.paths.get(i))
            .cloned()
            .unwrap_or_default()
    }
}

fn path_id(i: usize) -> u32 {
    u32::try_from(i + 1).expect("a path id")
}

fn path_event(path: u32, flags: u32, addr: &str) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod_tail(
        tp::tag::EVENT_PATH,
        &tp::PathRec { path, flags },
        addr.as_bytes(),
    )
    .expect("an EV_PATH record");
    w.as_bytes().to_vec()
}

fn rendezvous_event(description: &[u8]) -> Vec<u8> {
    let mut w = Reply::new();
    let text = std::str::from_utf8(description).expect("a description is text");
    w.put_text(busbar_plugin_sdk::records::tag::TEXT, text)
        .expect("an EV_RENDEZVOUS record");
    w.as_bytes().to_vec()
}

fn keying_event(path: u32) -> Vec<u8> {
    let material: Vec<u8> = (0..KEYING_LEN).collect();
    let mut w = Reply::new();
    w.put_pod_tail(
        tp::tag::EVENT_KEYING,
        &tp::KeyingRec {
            path,
            profile: PROFILE_AEAD_AES_128_GCM,
        },
        &material,
    )
    .expect("an EV_KEYING record");
    w.as_bytes().to_vec()
}

/// Simulated core wiring a dialling and an accepting session together on [`CLOCK`].
pub struct Pair<'l> {
    log: &'l mut String,
    step: usize,
    crossings: usize,
    legs: [Leg; 2],
    queue: VecDeque<(usize, Input)>,
    keyed: bool,
}

impl<'l> Pair<'l> {
    fn new(log: &'l mut String, step: usize, at: [&str; 2]) -> Self {
        let leg = |name, from: &str| Leg {
            name,
            session: None,
            from: from.to_owned(),
            paths: Vec::new(),
            wake: None,
            secure: None,
        };
        Pair {
            log,
            step,
            crossings: 0,
            legs: [leg("d", at[DIAL]), leg("a", at[ACCEPT])],
            queue: VecDeque::new(),
            keyed: false,
        }
    }

    fn label(&mut self, end: usize, call: &str) -> String {
        self.crossings += 1;
        format!(
            "{}.{}.{}.{call}",
            self.step, self.crossings, self.legs[end].name
        )
    }

    fn begin(&mut self, inst: &Arc<Instance<tp::Marker>>, end: usize, conn: &tp::ConnInfo<'_>) {
        let label = self.label(end, "begin");
        let mut opened = None;
        let answer = cross(self.log, &label, method(tp::slot::begin), |lease| {
            let (status, session) = tp::pack::begin(now(), conn, |c| {
                inst.open_session(tp::slot::begin, c, lease)
            });
            opened = session;
            status
        });
        self.legs[end].session = opened;
        self.serve(end, &answer);
    }

    fn run(&mut self, acts: &[Act<'_>]) {
        for act in acts {
            match act {
                Act::Emit {
                    end,
                    stream,
                    pieces,
                    arg,
                    parts,
                } => {
                    self.emit(*end, *stream, *pieces, *arg, parts);
                    if *pieces == tp::E_CLOSE {
                        self.drop_session(*end);
                    }
                }
                Act::Remap(addr) => (*addr).clone_into(&mut self.legs[DIAL].from),
                Act::Settle(ms) => self.settle(*ms),
            }
        }
        for end in [DIAL, ACCEPT] {
            self.drop_session(end);
        }
    }

    fn drop_session(&mut self, end: usize) {
        if self.legs[end].session.take().is_some() {
            let label = self.label(end, "drop");
            let _ = writeln!(self.log, "{label}");
        }
    }

    fn emit(&mut self, end: usize, stream: u64, pieces: u32, arg: u32, parts: &[&[u8]]) {
        let label = self.label(end, "emit");
        let Some(session) = self.legs[end].session.as_mut() else {
            return;
        };
        let answer = cross(self.log, &label, method(tp::slot::emit), |lease| {
            let blobs: Vec<Bytes<'_>> = parts.iter().map(|p| Bytes::new(p)).collect();
            tp::pack::emit(now(), stream, pieces, arg, 0, Slice::new(&blobs), |c| {
                session.call(tp::slot::emit, c, lease)
            })
        });
        self.serve(end, &answer);
    }

    fn deliver(&mut self, end: usize, input: Input) {
        if self.legs[end].session.is_none() {
            return;
        }
        let call = match input {
            Input::Event(..) => "event",
            Input::Datagram { .. } => "datagram",
            Input::Timer => "timer",
        };
        let label = self.label(end, call);
        let Some(session) = self.legs[end].session.as_mut() else {
            return;
        };
        let answer = match input {
            Input::Event(ev, arg) => cross(self.log, &label, method(tp::slot::event), |lease| {
                tp::pack::event(now(), ev, Bytes::new(&arg), |c| {
                    session.call(tp::slot::event, c, lease)
                })
            }),
            Input::Datagram { path, flags, bytes } => {
                cross(self.log, &label, method(tp::slot::datagram), |lease| {
                    tp::pack::datagram(now(), path, flags, Bytes::new(&bytes), |c| {
                        session.call(tp::slot::datagram, c, lease)
                    })
                })
            }
            Input::Timer => cross(self.log, &label, method(tp::slot::timer), |lease| {
                tp::pack::timer(now(), |c| session.call(tp::slot::timer, c, lease))
            }),
        };
        self.serve(end, &answer);
    }

    fn serve(&mut self, end: usize, answer: &[u8]) {
        let other = 1 - end;
        for rec in Records::new(answer) {
            let Ok(rec) = rec else {
                return;
            };
            match rec.tag {
                tp::tag::RENDEZVOUS => self.queue.push_back((
                    other,
                    Input::Event(tp::EV_RENDEZVOUS, rendezvous_event(rec.body)),
                )),
                tp::tag::PATH_TARGET => {
                    let addr = rec.text().expect("a PATH_TARGET address");
                    let (path, made) = self.legs[end].path_to(addr);
                    if made {
                        self.queue.push_back((
                            end,
                            Input::Event(tp::EV_PATH, path_event(path, tp::PATH_NEW, addr)),
                        ));
                    }
                }
                tp::tag::SEND_TO => {
                    let (to, bytes) = rec.pod_tail::<tp::SendTo>().expect("a SEND_TO");
                    let from = self.legs[end].from.clone();
                    let (path, made) = self.legs[other].path_to(&from);
                    if made {
                        self.queue.push_back((
                            other,
                            Input::Event(tp::EV_PATH, path_event(path, tp::PATH_NEW, &from)),
                        ));
                    }
                    self.queue.push_back((
                        other,
                        Input::Datagram {
                            path,
                            flags: to.flags & tp::DG_SECURED,
                            bytes: bytes.to_vec(),
                        },
                    ));
                }
                tp::tag::PATH_PROVEN => {
                    let r = rec.pod::<tp::PathReqRec>().expect("a PATH_PROVEN");
                    let addr = self.legs[end].addr(r.path);
                    self.queue.push_back((
                        end,
                        Input::Event(tp::EV_PATH, path_event(r.path, tp::PATH_VERIFIED, &addr)),
                    ));
                }
                tp::tag::PATH_BIND | tp::tag::PATH_REBIND => {
                    let r = rec.pod::<tp::PathReqRec>().expect("a PATH_BIND");
                    let addr = self.legs[end].addr(r.path);
                    self.queue.push_back((
                        end,
                        Input::Event(tp::EV_PATH, path_event(r.path, tp::PATH_BOUND, &addr)),
                    ));
                }
                tp::tag::SECURE => {
                    let (s, _) = rec.pod_tail::<tp::SecureRec>().expect("a SECURE");
                    self.legs[end].secure = Some(s.path);
                    if let (false, Some(d), Some(a)) =
                        (self.keyed, self.legs[DIAL].secure, self.legs[ACCEPT].secure)
                    {
                        self.keyed = true;
                        for (leg, path) in [(DIAL, d), (ACCEPT, a)] {
                            self.queue
                                .push_back((leg, Input::Event(tp::EV_KEYING, keying_event(path))));
                        }
                    }
                }
                tp::tag::WAKE_AT => {
                    let wake = rec.pod::<tp::WakeAt>().expect("a WAKE_AT");
                    self.legs[end].wake = Some(wake.mono_ns);
                }
                tp::tag::CLOSE => self.drop_session(end),
                _ => {}
            }
        }
    }

    fn settle(&mut self, ms: u64) {
        let until = now().saturating_add(ms.saturating_mul(1_000_000));
        for _ in 0..MAX_CROSSINGS {
            if let Some((end, input)) = self.queue.pop_front() {
                self.deliver(end, input);
                continue;
            }
            let due = self
                .legs
                .iter()
                .filter(|l| l.session.is_some())
                .filter_map(|l| l.wake)
                .filter(|w| *w <= until)
                .min();
            let Some(due) = due else {
                CLOCK.store(until, Ordering::Relaxed);
                return;
            };
            if due > now() {
                CLOCK.store(due, Ordering::Relaxed);
            }
            for end in [DIAL, ACCEPT] {
                let leg = &mut self.legs[end];
                if leg.session.is_some() && leg.wake.is_some_and(|w| w <= now()) {
                    leg.wake = None;
                    self.deliver(end, Input::Timer);
                }
            }
        }
        panic!("a pair that never went quiet in {MAX_CROSSINGS} crossings");
    }
}
