// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire golden recorder (test code; the engine's busbar-plugin-test `golden::transport`, which this repository
//! does not link): drives this plugin's linked image through its real entries, the crossings core makes, on a fixed
//! clock, and records every answer byte for byte, one line per crossing: `<label> <status> <hex>`. Equal
//! transcripts are identical wire bytes.

use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{Instance, OpenAnswer, OutLease, Session};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::host_side::watch::{ENTRY_DESCRIBE, ENTRY_OPEN};
use busbar_plugin_sdk::transport as tp;
use busbar_plugin_sdk::types::{Bytes, Call, Slice, Status};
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

/// The clock a transport transcript reads: fixed, so WAKE_AT and clock-derived bytes never vary between runs.
extern "C" fn fixed_clock(_: busbar_plugin_sdk::ffi::Ctx<'_>) -> u64 {
    1_000_000_000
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
}

/// A transport image's transcript: describe; check, then open, with `settings`; then every step, one line each,
/// on a fixed clock (`mono_ns` 1e9 in every call and from the host).
pub fn transport(plugin: &'static LinkedPlugin, settings: &[u8], steps: &[Step<'_>]) -> String {
    const NOW: u64 = 1_000_000_000;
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
    let Some(inst) = inst.map(std::sync::Arc::new) else {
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
                    let (status, opened) = tp::pack::begin(NOW, conn, |c| {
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
                        NOW,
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
                |lease| tp::pack::timer(NOW, |c| on(&mut session, tp::slot::timer, lease, c)),
            ),
            Step::Datagram { path, flags, bytes } => cross(
                &mut log,
                &format!("{n}.datagram"),
                method(tp::slot::datagram),
                |lease| {
                    tp::pack::datagram(NOW, *path, *flags, Bytes::new(bytes), |c| {
                        on(&mut session, tp::slot::datagram, lease, c)
                    })
                },
            ),
            Step::Event { ev, arg } => cross(
                &mut log,
                &format!("{n}.event"),
                method(tp::slot::event),
                |lease| {
                    tp::pack::event(NOW, *ev, Bytes::new(arg), |c| {
                        on(&mut session, tp::slot::event, lease, c)
                    })
                },
            ),
            Step::Drop => {
                session = None;
                let _ = writeln!(log, "{n}.drop");
                Vec::new()
            }
        };
    }
    log
}
