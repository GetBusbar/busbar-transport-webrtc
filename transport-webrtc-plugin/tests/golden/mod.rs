// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire golden recorder (test code; the engine's busbar-plugin-test `golden::transport`, which this repository
//! does not link): drives this plugin's linked image through its real entries, the crossings core makes, on a fixed
//! clock, and records every answer byte for byte, one line per crossing: `<label> <status> <hex>`. Equal
//! transcripts are identical wire bytes.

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
/// Deterministic stand-in crypto: every answer is a mix (FNV-1a lanes) of the algorithm, the key and the data, as long
/// as that algorithm's real output, and `random` is a counter mix; so a transcript is the same on every run and a
/// handshake that digests or draws random bytes still completes.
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

/// An AEAD tag's length.
const TAG: usize = 16;

/// `data` XORed with a keystream mixed from the key and the counter block or nonce: as long as its input and its own
/// inverse, as AES-CTR is.
fn keystream_xor(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let stream = mix(
        busbar_plugin_sdk::host::alg::AES_CTR,
        key,
        &[iv],
        data.len(),
    );
    data.iter().zip(stream).map(|(d, s)| d ^ s).collect()
}

/// A stand-in AEAD tag over the nonce, the AAD and the ciphertext under the key.
fn aead_tag(key: &[u8], nonce: &[u8], aad: &[u8], sealed: &[u8]) -> Vec<u8> {
    use busbar_plugin_sdk::host::alg;
    mix(alg::AEAD_SEAL_EXPLICIT, key, &[nonce, aad, sealed], TAG)
}

/// `bytes` as a crypto answer.
fn answered(bytes: &[u8]) -> CryptoOut {
    CryptoOut::written(bytes.len(), |out| {
        out.copy_from_slice(bytes);
        Ok(())
    })
}

impl HostCrypto for NoCrypto {
    /// Every answer is as long as the real algorithm's (the SDK takes an answer of exactly that length): AES-CTR a
    /// keystream XOR of its input; an explicit-nonce seal that XOR then a tag, which open checks (BAD on a mismatch)
    /// before it XORs back, so a sealed media packet opens at the far end; anything else a mix of its length.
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

/// The answer block every crossing writes into (16 MiB, the reply cap).
const MAX_OUT: usize = 16 << 20;

/// The instance slot every crossing runs as. Core runs each entry under the SDK's entry guard
/// (`entry::guard_fixed`, IF §10.7): the slot is the thread's entry owner for the call, so host `random` and
/// `crypto` serve it (outside an entry they answer RNG) and their arena is reclaimed at the entry's exit.
const SLOT: u32 = 1;

/// A method's entry index (its slot), as core's guard records it.
fn method(slot: usize) -> u8 {
    u8::try_from(slot).expect("a method slot below 56")
}

/// One crossing, recorded as a line: `f` runs as entry
/// `entry_index` of [`SLOT`] inside the entry guard. Returns its answer bytes.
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

/// The answer as recorded. An `open` answer's INSTANCE record body is the boxed instance's heap address (a per-run
/// handle), so it is written as a fixed zero placeholder. The records are parsed and every other byte is kept.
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

/// The record head at `at` (tag u16, reserved u16, body length u32; native-endian): its tag and body length.
fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}

/// Where a transcript's clock starts: host monotonic nanoseconds.
const START_NS: u64 = 1_000_000_000;

/// The host's clock in a transport transcript, both the one the host table answers and the `mono_ns` every call
/// carries: fixed at [`START_NS`], moved only by a pair's [`Act::Settle`] (to each wake that falls due, then to
/// the settle's end), so WAKE_AT and every clock-derived byte is the same on every run.
static CLOCK: AtomicU64 = AtomicU64::new(START_NS);

/// The transcript clock now.
fn now() -> u64 {
    CLOCK.load(Ordering::Relaxed)
}

/// The host table's clocks: [`CLOCK`].
extern "C" fn fixed_clock(_: busbar_plugin_sdk::ffi::Ctx<'_>) -> u64 {
    now()
}

/// The host a transport transcript runs on: `HOST`'s table with both clocks fixed.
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

/// One crossing of a transport transcript (the session ones go to the session the last `Begin` opened).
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
    /// Drop the session (core's cancel), recorded as its own line.
    Drop,
    /// Two sessions of the instance, one dialling and one accepting, wired to each other by a core the
    /// recorder plays: see [`Pair`].
    Pair {
        /// The dialling session's opening (`begin`'s head: PAIR* of `media` and `channel`).
        opening: &'a [u8],
        /// The certificate fingerprint core presents on both ends.
        fingerprint: &'a str,
        /// The dialling session's bound address.
        dial: &'a str,
        /// The accepting session's bound address.
        accept: &'a str,
        acts: &'a [Act<'a>],
    },
}

/// A transport image's transcript: describe; check, then open, with `settings`; then every step, one line each,
/// on the transcript clock ([`CLOCK`], from [`START_NS`]: `mono_ns` in every call and from the host).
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

/// One act of a pair's script ([`Step::Pair`]).
pub enum Act<'a> {
    /// `emit` on one session of the pair ([`DIAL`] or [`ACCEPT`]).
    Emit {
        end: usize,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: &'a [&'a [u8]],
    },
    /// From now on the far end hears the dialling session from this address (its NAT mapping moved).
    Remap(&'a str),
    /// Core carries everything owed both ways, moving the clock to each wake as it falls due, for this many
    /// milliseconds; the clock ends there.
    Settle(u64),
}

/// The dialling session of a pair.
pub const DIAL: usize = 0;
/// The accepting session of a pair.
pub const ACCEPT: usize = 1;

/// The SRTP protection profile core's DTLS negotiates, `SRTP_AEAD_AES_128_GCM` (RFC 7714 §14.2), the one the
/// plugin admits; and its keying material's length (two 16-byte master keys, two 12-byte master salts).
const PROFILE_AEAD_AES_128_GCM: u32 = 0x0007;
const KEYING_LEN: u8 = 2 * 16 + 2 * 12;

/// The most crossings one settle may take: a pair that never goes quiet is a recorder fault, not a transcript.
const MAX_CROSSINGS: usize = 100_000;

/// What core hands one session of a pair.
enum Input {
    Event(u32, Vec<u8>),
    Datagram {
        path: u32,
        flags: u32,
        bytes: Vec<u8>,
    },
    Timer,
}

/// Core's side of one session of a pair.
struct Leg {
    /// The line label's session name.
    name: &'static str,
    session: Option<Session<tp::Marker>>,
    /// The address the other session hears this one from.
    from: String,
    /// The far addresses core made paths for, path id = index + 1.
    paths: Vec<String>,
    /// The session's last WAKE_AT.
    wake: Option<u64>,
    /// The path the session asked DTLS on (SECURE).
    secure: Option<u32>,
}

impl Leg {
    /// The path to `addr`, made when there is none: its id and whether core just made it.
    fn path_to(&mut self, addr: &str) -> (u32, bool) {
        if let Some(i) = self.paths.iter().position(|a| a == addr) {
            return (path_id(i), false);
        }
        self.paths.push(addr.to_owned());
        (path_id(self.paths.len() - 1), true)
    }

    /// The far address of `path`.
    fn addr(&self, path: u32) -> String {
        usize::try_from(path)
            .ok()
            .and_then(|p| p.checked_sub(1))
            .and_then(|i| self.paths.get(i))
            .cloned()
            .unwrap_or_default()
    }
}

/// The id of the path at index `i`.
fn path_id(i: usize) -> u32 {
    u32::try_from(i + 1).expect("a path id")
}

/// An EV_PATH argument.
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

/// An EV_RENDEZVOUS argument.
fn rendezvous_event(description: &[u8]) -> Vec<u8> {
    let mut w = Reply::new();
    let text = std::str::from_utf8(description).expect("a description is text");
    w.put_text(busbar_plugin_sdk::records::tag::TEXT, text)
        .expect("an EV_RENDEZVOUS record");
    w.as_bytes().to_vec()
}

/// An EV_KEYING argument: the material core's DTLS exported, under the GCM profile. Both ends get the same
/// material (as both ends of one DTLS association export it); each takes its own half by its role.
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

/// A dialling and an accepting session of one instance, wired to each other by a core the recorder plays:
/// it forwards each end's description to the other (EV_RENDEZVOUS), makes a path for every address a session
/// names (PATH_TARGET) or hears from (EV_PATH PATH_NEW), carries every SEND_TO to the other session as a
/// datagram from the sender's address (DG_SECURED kept: core's DTLS layer is the identity here), verifies every
/// proven path (PATH_VERIFIED), binds what a session asks (PATH_BOUND), keys both once both asked for DTLS
/// (EV_KEYING), fires each timer as the clock reaches its WAKE_AT, and drops a session that closed. So the
/// handshake, the checks and the data channels' SCTP association are the plugin's own, end to end, on the
/// transcript clock. Every crossing is one line, `<step>.<n>.<d|a>.<call> <status> <hex>`.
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

    /// The next line's label for `end`'s `call`.
    fn label(&mut self, end: usize, call: &str) -> String {
        self.crossings += 1;
        format!(
            "{}.{}.{}.{call}",
            self.step, self.crossings, self.legs[end].name
        )
    }

    /// `begin` of `end`'s session.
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

    /// The script, then every session still open dropped (core's cancel).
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
                    // E_CLOSE is the session's goodbye: core ends it after.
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

    /// Hand `end`'s session one input, as core does.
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

    /// Act on `end`'s answer as core does: what it owes the other session or itself is queued, in order.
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

    /// Carry everything owed, firing each due timer, until the clock reaches `ms` milliseconds on.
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
