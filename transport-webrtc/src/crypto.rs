// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-backed crypto provider for str0m (`aead_*`, `aes_ctr`, `hmac`, `digest`, `random`).
//! Thread-local [`enter`] scopes bind the active host per call; calls outside a scope fail closed.

use std::cell::{Cell, RefCell};
use std::fmt;

use busbar_plugin_sdk::host::{Digest, Hash, HostExt};
use foldhash::{HashMap, HashMapExt as _};
use str0m::crypto::{
    AeadAes128GcmCipher, AeadAes256GcmCipher, Aes128CmSha1_80Cipher, CryptoError, CryptoProvider,
    Sha1HmacProvider, Sha256Provider, SrtpProvider, SupportedAeadAes128Gcm, SupportedAeadAes256Gcm,
    SupportedAes128CmSha1_80,
};

use crate::cold;
use crate::secure::SecureVec;

const AES_128_KEY_LEN: usize = 16;
const AES_256_KEY_LEN: usize = 32;
const GCM_TAG_LEN: usize = 16;

/// Host crypto backend; unit tests substitute a pure-`std` reference implementation.
pub trait Backend: Sync {
    /// Returns false on DRBG failure (leaving `buf` zeroed and unusable).
    fn random_into(&self, buf: &mut [u8]) -> bool;
    fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Option<[u8; 20]>;
    fn sha256(&self, data: &[u8]) -> Option<[u8; 32]>;
    fn aes_block(&self, key: &[u8], block: &[u8; 16], out: &mut [u8; 16]) -> bool;
    /// Explicit-nonce AEAD seal; appends ciphertext and tag to `out`.
    fn seal(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plain: &[u8],
        out: &mut Vec<u8>,
    ) -> bool;
    /// AEAD open; appends plaintext to `out` or returns false on auth failure.
    fn open(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        sealed: &[u8],
        out: &mut Vec<u8>,
    ) -> bool;
}

impl<H: HostExt + Sync> Backend for H {
    fn random_into(&self, buf: &mut [u8]) -> bool {
        HostExt::random_into(self, buf).is_ok()
    }

    fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Option<[u8; 20]> {
        let mut tag = Digest::empty();
        self.hmac_into(Hash::Sha1, key, data, &mut tag).ok()?;
        <[u8; 20]>::try_from(tag.as_slice()).ok()
    }

    fn sha256(&self, data: &[u8]) -> Option<[u8; 32]> {
        let mut digest = Digest::empty();
        self.digest_into(Hash::Sha256, data, &mut digest).ok()?;
        <[u8; 32]>::try_from(digest.as_slice()).ok()
    }

    fn aes_block(&self, key: &[u8], block: &[u8; 16], out: &mut [u8; 16]) -> bool {
        // AES-CTR over sixteen zero bytes with the block as the counter is that block's encryption.
        let mut keystream = cold::block_buffer();
        let done = self
            .aes_ctr_into(key, block, &[0_u8; 16], &mut keystream)
            .is_ok()
            && keystream.len() == 16;
        if done {
            out.copy_from_slice(&keystream);
        }
        wipe_all(&mut keystream);
        done
    }

    fn seal(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plain: &[u8],
        out: &mut Vec<u8>,
    ) -> bool {
        self.aead_seal_explicit_into(key, nonce, aad, plain, out)
            .is_ok()
    }

    fn open(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        sealed: &[u8],
        out: &mut Vec<u8>,
    ) -> bool {
        self.aead_open_into(key, nonce, aad, sealed, out).is_ok()
    }
}

thread_local! {
    static CURRENT: Cell<Option<&'static dyn Backend>> = const { Cell::new(None) };
    /// Latched when an infallible provider callback fails; only a nested scope resets it.
    static FAILED: Cell<bool> = const { Cell::new(false) };
    /// Real SRTP master keys/salts paired with stand-ins for the duration of a keying call.
    static MASTERS: RefCell<Option<Masters>> = const { RefCell::new(None) };
}

/// Restores the outer crypto scope and wipes any stand-in master keys on drop.
pub struct Scope(Option<&'static dyn Backend>, bool, Option<Masters>);

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.with(|c| c.set(self.0));
        FAILED.with(|f| f.set(self.1));
        let outer = self.2.take();
        drop(MASTERS.with(|m| m.replace(outer)));
    }
}

#[must_use]
pub fn enter(backend: &'static dyn Backend) -> Scope {
    Scope(
        CURRENT.with(|c| c.replace(Some(backend))),
        FAILED.with(|f| f.replace(false)),
        MASTERS.with(RefCell::take),
    )
}

/// RFC 7714 §12 AEAD-AES-GCM master salt length.
const MASTER_SALT_LEN: usize = 12;

/// Real and stand-in SRTP keying material in RFC 5764 §4.2 layout, wiped on drop.
pub(crate) struct Masters {
    real: SecureVec,
    handed: SecureVec,
    key_len: usize,
}

impl Masters {
    /// Substitutes the real master key and XORs real/stand-in salt delta into the RFC 3711 §4.3.1 derivation block.
    fn resolve(
        &self,
        key: &[u8],
        input: &[u8],
        real_key: &mut [u8; AES_256_KEY_LEN],
        block: &mut [u8; 16],
    ) -> bool {
        let kl = self.key_len;
        if key.len() != kl || input.len() < 16 {
            return false;
        }
        let Some(side) = (0..2).find(|&s| self.handed.get(s * kl..(s + 1) * kl) == Some(key))
        else {
            return false;
        };
        let salt = 2 * kl + side * MASTER_SALT_LEN;
        let (Some(stand_in), Some(real), Some(master)) = (
            self.handed.get(salt..salt + MASTER_SALT_LEN),
            self.real.get(salt..salt + MASTER_SALT_LEN),
            self.real.get(side * kl..(side + 1) * kl),
        ) else {
            return false;
        };
        real_key[..kl].copy_from_slice(master);
        block.copy_from_slice(&input[..16]);
        for ((b, s), r) in block.iter_mut().zip(stand_in).zip(real) {
            *b ^= s ^ r;
        }
        true
    }
}

const STAND_IN_LABEL: &[u8] = b"busbar transport-webrtc SRTP master stand-in";

/// Derives one-way SHA-256 stand-ins for `material` so str0m never copies real master keys into unwiped memory.
/// [`ecb_round`] resolves them to real keys only within this [`Scope`]; failure latches [`FAILED`].
pub(crate) fn stand_in(material: &[u8]) -> SecureVec {
    let mut handed = SecureVec::zeroed(material.len());
    let key_len = material.len().saturating_sub(2 * MASTER_SALT_LEN) / 2;
    let made = matches!(key_len, AES_128_KEY_LEN | AES_256_KEY_LEN)
        && backend().is_some_and(|b| digest_stand_ins(b, material, key_len, &mut handed));
    if !made {
        wipe(&mut handed);
        FAILED.with(|f| f.set(true));
        return handed;
    }
    let masters = Masters {
        real: SecureVec::from(material),
        handed: SecureVec::from(&handed[..]),
        key_len,
    };
    drop(MASTERS.with(|m| m.replace(Some(masters))));
    handed
}

fn digest_stand_ins(b: &dyn Backend, material: &[u8], key_len: usize, handed: &mut [u8]) -> bool {
    let salts = 2 * key_len;
    let segments = [
        (0, key_len),
        (key_len, key_len),
        (salts, MASTER_SALT_LEN),
        (salts + MASTER_SALT_LEN, MASTER_SALT_LEN),
    ];
    let lead = STAND_IN_LABEL.len() + 1;
    let mut input = [0_u8; STAND_IN_LABEL.len() + 1 + AES_256_KEY_LEN];
    input[..STAND_IN_LABEL.len()].copy_from_slice(STAND_IN_LABEL);
    let mut done = true;
    for (index, (at, len)) in (0_u8..).zip(segments) {
        input[lead - 1] = index;
        input[lead..lead + len].copy_from_slice(&material[at..at + len]);
        match b.sha256(&input[..lead + len]) {
            Some(mut digest) => {
                handed[at..at + len].copy_from_slice(&digest[..len]);
                wipe(&mut digest);
            }
            None => {
                done = false;
                break;
            }
        }
    }
    wipe(&mut input);
    done
}

/// Whether an infallible callback refused in this call. Framing must check before using outputs.
pub(crate) fn failed() -> bool {
    FAILED.with(Cell::get)
}

fn callback_result<const N: usize>(result: Option<[u8; N]>) -> [u8; N] {
    result.unwrap_or_else(|| {
        FAILED.with(|f| f.set(true));
        [0; N]
    })
}

fn backend() -> Option<&'static dyn Backend> {
    #[cfg(test)]
    {
        Some(CURRENT.with(Cell::get).unwrap_or(&test_backend::Ring))
    }
    #[cfg(not(test))]
    {
        CURRENT.with(Cell::get)
    }
}

const NO_BACKEND: &str = "no crypto module is in scope";

/// Zeroes `bytes` in place without dead-store elimination.
pub(crate) fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// Zeroes the full allocation of `bytes` (including spare capacity) while keeping it for reuse.
pub(crate) fn wipe_all(bytes: &mut Vec<u8>) {
    bytes.clear();
    bytes.resize(bytes.capacity(), 0);
    std::hint::black_box(&mut bytes[..]);
    bytes.clear();
}

/// Stateless str0m crypto provider delegating to the active thread-local [`Backend`].
#[derive(Debug)]
pub struct Ring;

#[must_use]
pub fn provider() -> CryptoProvider {
    crate::shim::provider(&Ring)
}

const RTP_VERSION_MASK: u8 = 0xc0;
const RTP_VERSION_2: u8 = 0x80;
/// RFC 5761 §4 RTCP demux range over the full unmasked second byte so unmarked RTP is not misclassified.
const RTCP_PACKET_TYPE_MIN: u8 = 192;
const RTCP_PACKET_TYPE_MAX: u8 = 223;

const SRTCP_HEADER_LEN: usize = 8;
const SRTCP_INDEX_LEN: usize = 4;
const SRTCP_AAD_LEN: usize = SRTCP_HEADER_LEN + SRTCP_INDEX_LEN;
const SRTCP_ENCRYPTED_FLAG: u32 = 0x8000_0000;
const SRTCP_ENCRYPTED_BYTE_FLAG: u8 = (SRTCP_ENCRYPTED_FLAG >> 24) as u8;
const SRTCP_INDEX_MASK: u32 = !SRTCP_ENCRYPTED_FLAG;
const SSRC_FIELD: std::ops::Range<usize> = 4..SRTCP_HEADER_LEN;
const SRTCP_SOURCE_LIMIT: usize = crate::framing::MAX_QUEUED;
const SRTCP_LAYOUT_REFUSED: &str = "SRTCP authentication layout refused";
const SRTCP_SENDER_EXHAUSTED: &str = "SRTCP sender index exhausted or reused";
const SRTCP_REPLAY_REFUSED: &str = "SRTCP replay or source capacity exceeded";

fn refused(why: &str) -> CryptoError {
    CryptoError::Other(why.into())
}

pub const AES_CM_REFUSED: &str = "SRTP AES_CM is refused: AEAD-AES-GCM only";

impl SrtpProvider for Ring {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        &Ring
    }

    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        &Ring
    }

    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        &Ring
    }

    fn srtp_aes_128_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        ecb_round(key, input, output);
    }

    fn srtp_aes_256_ecb_round(&self, key: &[u8], input: &[u8], output: &mut [u8]) {
        ecb_round(key, input, output);
    }
}

/// Runs one AES-ECB derivation block, resolving [`stand_in`] keys in scope; failures zero `output` and latch [`FAILED`].
fn ecb_round(key: &[u8], input: &[u8], output: &mut [u8]) {
    let mut real_key = [0_u8; AES_256_KEY_LEN];
    let mut block = [0_u8; 16];
    let resolved = MASTERS.with(|m| {
        m.borrow()
            .as_ref()
            .is_some_and(|m| m.resolve(key, input, &mut real_key, &mut block))
    });
    if resolved {
        aes_round(&real_key[..key.len()], &block, output);
    } else {
        aes_round(key, input, output);
    }
    wipe(&mut real_key);
    wipe(&mut block);
}

fn aes_round(key: &[u8], input: &[u8], output: &mut [u8]) {
    output.fill(0);
    let (Some(b), Some(Ok(block)), true) = (
        backend(),
        input.get(..16).map(<&[u8; 16]>::try_from),
        output.len() >= 16,
    ) else {
        FAILED.with(|f| f.set(true));
        return;
    };
    let mut out = [0_u8; 16];
    if b.aes_block(key, block, &mut out) {
        output[..16].copy_from_slice(&out);
    } else {
        FAILED.with(|f| f.set(true));
    }
    wipe(&mut out);
}

impl SupportedAes128CmSha1_80 for Ring {
    fn create_cipher(&self, mut key: [u8; 16], _encrypt: bool) -> Box<dyn Aes128CmSha1_80Cipher> {
        wipe(&mut key);
        Box::new(AesCmRefused)
    }
}

#[derive(Debug)]
pub(crate) struct AesCmRefused;

impl Aes128CmSha1_80Cipher for AesCmRefused {
    fn encrypt(&mut self, _: &[u8; 16], _: &[u8], _: &mut [u8]) -> Result<(), CryptoError> {
        Err(refused(AES_CM_REFUSED))
    }

    fn decrypt(&mut self, _: &[u8; 16], _: &[u8], _: &mut [u8]) -> Result<(), CryptoError> {
        Err(refused(AES_CM_REFUSED))
    }
}

/// Host-backed AEAD-AES-GCM cipher with per-SSRC SRTCP replay tracking and wiped key/scratch buffers.
pub struct Gcm {
    key: SecureVec,
    srtcp: HashMap<u32, ReplayWindow>,
    last_sent_srtcp: Option<u32>,
    aad_spill: Vec<u8>,
    scratch: Vec<u8>,
}

#[derive(Debug)]
struct ReplayWindow {
    highest: u32,
    seen: u64,
}

impl ReplayWindow {
    fn accept(&mut self, index: u32) -> bool {
        if index > self.highest {
            let shift = index - self.highest;
            self.seen = self.seen.checked_shl(shift).unwrap_or(0) | 1;
            self.highest = index;
            return true;
        }
        let Some(bit) = 1_u64.checked_shl(self.highest - index) else {
            return false;
        };
        if self.seen & bit != 0 {
            return false;
        }
        self.seen |= bit;
        true
    }
}

/// str0m 0.24.1 gives RTP one AAD slice and SRTCP two: [header+index, empty]
/// for encryption, or [whole report, index] for authentication only. Keep the
/// two modes in the same SSRC/index space. A 12-byte RTP header is not SRTCP.
fn srtcp_index(aads: &[&[u8]]) -> Result<Option<(u32, u32)>, CryptoError> {
    let [head, tail] = aads else {
        return Ok(None);
    };
    let (header, index) = if head.len() == SRTCP_AAD_LEN
        && tail.is_empty()
        && head[SRTCP_HEADER_LEN] & SRTCP_ENCRYPTED_BYTE_FLAG != 0
    {
        (&head[..SRTCP_HEADER_LEN], &head[SRTCP_HEADER_LEN..])
    } else if head.len() >= SRTCP_HEADER_LEN
        && tail.len() == SRTCP_INDEX_LEN
        && tail[0] & SRTCP_ENCRYPTED_BYTE_FLAG == 0
    {
        (&head[..SRTCP_HEADER_LEN], *tail)
    } else {
        return Err(refused(SRTCP_LAYOUT_REFUSED));
    };
    let ssrc = u32::from_be_bytes(
        header[SSRC_FIELD]
            .try_into()
            .map_err(|_| refused(SRTCP_LAYOUT_REFUSED))?,
    );
    let index = u32::from_be_bytes([index[0], index[1], index[2], index[3]]) & SRTCP_INDEX_MASK;
    Ok(Some((ssrc, index)))
}

impl fmt::Debug for Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gcm").finish_non_exhaustive()
    }
}

impl Gcm {
    fn new(key_len: usize, key: &[u8]) -> Option<Self> {
        if key.len() != key_len || !matches!(key_len, AES_128_KEY_LEN | AES_256_KEY_LEN) {
            return None;
        }
        let mut held = SecureVec::with_capacity(key_len).ok()?;
        held.extend(key).ok()?;
        Some(Gcm {
            key: held,
            srtcp: HashMap::new(),
            last_sent_srtcp: None,
            aad_spill: Vec::new(),
            scratch: Vec::new(),
        })
    }

    fn accept_srtcp(&mut self, ssrc: u32, index: u32) -> bool {
        if let Some(window) = self.srtcp.get_mut(&ssrc) {
            return window.accept(index);
        }

        if self.srtcp.len() >= SRTCP_SOURCE_LIMIT {
            return false;
        }
        self.srtcp.insert(
            ssrc,
            ReplayWindow {
                highest: index,
                seen: 1,
            },
        );
        true
    }

    fn seal(
        &mut self,
        iv: &[u8; 12],
        aad: &[u8],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), CryptoError> {
        #[cfg(test)]
        sender_tests::before_seal(self, iv, aad, input);
        let Some(needed) = input.len().checked_add(GCM_TAG_LEN) else {
            return Err(refused("SRTP seal: output too short"));
        };
        if output.len() < needed {
            return Err(refused("SRTP seal: output too short"));
        }

        if aad.len() == SRTCP_AAD_LEN
            && aad[0] & RTP_VERSION_MASK == RTP_VERSION_2
            && (RTCP_PACKET_TYPE_MIN..=RTCP_PACKET_TYPE_MAX).contains(&aad[1])
            && aad[SRTCP_HEADER_LEN] & SRTCP_ENCRYPTED_BYTE_FLAG != 0
        {
            let index = u32::from_be_bytes(
                aad[SRTCP_HEADER_LEN..]
                    .try_into()
                    .map_err(|_| refused(SRTCP_LAYOUT_REFUSED))?,
            ) & SRTCP_INDEX_MASK;
            if self.last_sent_srtcp.is_some_and(|last| index <= last) {
                wipe(output);
                return Err(refused(SRTCP_SENDER_EXHAUSTED));
            }

            self.last_sent_srtcp = Some(index);
        }
        let Some(b) = backend() else {
            wipe(output);
            return Err(refused(NO_BACKEND));
        };
        self.scratch.clear();
        if !b.seal(&self.key, iv, aad, input, &mut self.scratch) || self.scratch.len() != needed {
            wipe_all(&mut self.scratch);
            wipe(output);
            // Host seal failure is terminal; latch the fault barrier so framing ends the association.
            FAILED.with(|f| f.set(true));
            return Err(refused("SRTP seal failed"));
        }
        output[..needed].copy_from_slice(&self.scratch);
        self.scratch.clear();
        Ok(())
    }

    fn open(
        &mut self,
        iv: &[u8; 12],
        aads: &[&[u8]],
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let Some(n) = input.len().checked_sub(GCM_TAG_LEN) else {
            return Err(refused("SRTP open: shorter than its tag"));
        };
        if output.len() < n {
            return Err(refused("SRTP open: output too short"));
        }
        let Some(b) = backend() else {
            return Err(refused(NO_BACKEND));
        };
        // Avoid copying single-slice RTP AAD; only gather multi-slice SRTCP AAD.
        let aad: &[u8] = match aads {
            [one] => one,
            _ => {
                self.aad_spill.clear();
                for a in aads {
                    self.aad_spill.extend_from_slice(a);
                }
                &self.aad_spill
            }
        };
        let out = &mut output[..n];
        self.scratch.clear();
        if self.scratch.capacity() < n {
            wipe_all(&mut self.scratch);
            self.scratch.reserve(n);
        }
        let opened = b.open(&self.key, iv, aad, input, &mut self.scratch);
        if !opened || self.scratch.len() != n {
            wipe_all(&mut self.scratch);
            wipe(out);
            return Err(refused("SRTP authentication failed"));
        }

        match srtcp_index(aads) {
            Ok(Some((ssrc, index))) if !self.accept_srtcp(ssrc, index) => {
                wipe_all(&mut self.scratch);
                wipe(out);
                return Err(refused(SRTCP_REPLAY_REFUSED));
            }
            Err(error) => {
                wipe_all(&mut self.scratch);
                wipe(out);
                return Err(error);
            }
            _ => {}
        }
        out.copy_from_slice(&self.scratch);
        wipe(&mut self.scratch);
        self.scratch.clear();
        Ok(n)
    }
}

impl Drop for Gcm {
    fn drop(&mut self) {
        wipe_all(&mut self.scratch);
    }
}

/// Fallback cipher when key allocation fails; refuses every packet.
#[derive(Debug)]
struct Unkeyed;

macro_rules! gcm_ciphers {
    ($($cipher:ident),+) => {$(
        impl $cipher for Gcm {
            fn encrypt(
                &mut self,
                iv: &[u8; 12],
                aad: &[u8],
                input: &[u8],
                output: &mut [u8],
            ) -> Result<(), CryptoError> {
                self.seal(iv, aad, input, output)
            }

            fn decrypt(
                &mut self,
                iv: &[u8; 12],
                aads: &[&[u8]],
                input: &[u8],
                output: &mut [u8],
            ) -> Result<usize, CryptoError> {
                self.open(iv, aads, input, output)
            }
        }

        impl $cipher for Unkeyed {
            fn encrypt(
                &mut self,
                _: &[u8; 12],
                _: &[u8],
                _: &[u8],
                _: &mut [u8],
            ) -> Result<(), CryptoError> {
                Err(refused("SRTP key refused"))
            }

            fn decrypt(
                &mut self,
                _: &[u8; 12],
                _: &[&[u8]],
                _: &[u8],
                _: &mut [u8],
            ) -> Result<usize, CryptoError> {
                Err(refused("SRTP key refused"))
            }
        }
    )+};
}

gcm_ciphers!(AeadAes128GcmCipher, AeadAes256GcmCipher);

impl SupportedAeadAes128Gcm for Ring {
    fn create_cipher(&self, mut key: [u8; 16], _encrypt: bool) -> Box<dyn AeadAes128GcmCipher> {
        let cipher: Box<dyn AeadAes128GcmCipher> = match Gcm::new(AES_128_KEY_LEN, &key) {
            Some(c) => Box::new(c),
            None => Box::new(Unkeyed),
        };
        wipe(&mut key);
        cipher
    }
}

impl SupportedAeadAes256Gcm for Ring {
    fn create_cipher(&self, mut key: [u8; 32], _encrypt: bool) -> Box<dyn AeadAes256GcmCipher> {
        let cipher: Box<dyn AeadAes256GcmCipher> = match Gcm::new(AES_256_KEY_LEN, &key) {
            Some(c) => Box::new(c),
            None => Box::new(Unkeyed),
        };
        wipe(&mut key);
        cipher
    }
}

/// Peak capacity retained on the thread-local multi-piece HMAC join buffer.
const JOINED_KEEP_CAP: usize = 64 * 1024;

thread_local! {
    static JOINED: RefCell<SecureVec> = RefCell::new(SecureVec::new());
}

/// Wipes and bounds [`JOINED`] on normal return or unwind.
struct WipeJoinedOnExit<'a>(std::cell::RefMut<'a, SecureVec>);

impl Drop for WipeJoinedOnExit<'_> {
    fn drop(&mut self) {
        self.0.clear();
        self.0.shrink_when_empty(JOINED_KEEP_CAP);
    }
}

/// Stack gather ceiling for small multi-slice HMAC inputs (e.g. STUN messages).
const STACK_HMAC_MAX: usize = 512;

/// Wipes a stack gather slice on normal return or unwind.
struct WipeSliceOnExit<'a>(&'a mut [u8]);

impl WipeSliceOnExit<'_> {
    fn as_slice(&self) -> &[u8] {
        self.0
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0
    }
}

impl Drop for WipeSliceOnExit<'_> {
    fn drop(&mut self) {
        wipe(self.0);
    }
}

/// Joins multi-piece payloads for the single-slice host HMAC; refusal latches [`FAILED`].
impl Sha1HmacProvider for Ring {
    fn sha1_hmac(&self, key: &[u8], payloads: &[&[u8]]) -> [u8; 20] {
        let Some(b) = backend() else {
            return callback_result(None);
        };
        let mut total = 0_usize;
        let mut non_empty = 0_usize;
        let mut single: &[u8] = &[];
        for &part in payloads {
            if part.is_empty() {
                continue;
            }
            let Some(next) = total.checked_add(part.len()) else {
                return callback_result(None);
            };
            total = next;
            non_empty += 1;
            single = part;
        }
        if non_empty <= 1 {
            return callback_result(b.hmac_sha1(key, single));
        }
        if total <= STACK_HMAC_MAX {
            let mut buf = [0_u8; STACK_HMAC_MAX];
            let mut guard = WipeSliceOnExit(&mut buf[..total]);
            let mut at = 0;
            for &part in payloads {
                if part.is_empty() {
                    continue;
                }
                guard.as_mut_slice()[at..at + part.len()].copy_from_slice(part);
                at += part.len();
            }
            return callback_result(b.hmac_sha1(key, guard.as_slice()));
        }
        let tag = JOINED.with(|cell| {
            let mut guard = WipeJoinedOnExit(cell.try_borrow_mut().ok()?);
            guard.0.clear();
            if guard.0.capacity() < total {
                *guard.0 = SecureVec::with_capacity(total).ok()?;
            }
            for &part in payloads {
                if !part.is_empty() {
                    guard.0.extend(part).ok()?;
                }
            }
            b.hmac_sha1(key, guard.0.as_slice())
        });
        callback_result(tag)
    }
}

impl Sha256Provider for Ring {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        callback_result(backend().and_then(|b| b.sha256(data)))
    }
}

/// Host HMAC-SHA1; latches [`FAILED`] on refusal so a missing backend fails closed rather than as forgery.
pub(crate) fn hmac_sha1(key: &[u8], data: &[u8]) -> Option<[u8; 20]> {
    let tag = backend().and_then(|b| b.hmac_sha1(key, data));
    if tag.is_none() {
        FAILED.with(|f| f.set(true));
    }
    tag
}

#[must_use]
pub fn random<const N: usize>() -> Option<[u8; N]> {
    let mut out = [0_u8; N];
    backend()?.random_into(&mut out).then_some(out)
}

pub(crate) const REFILL: usize = 4096;

/// Per-thread host RNG refill buffer; bytes are wiped as they are consumed.
struct Refill {
    bytes: Vec<u8>,
    at: usize,
}

impl Refill {
    /// Refills from the active host; panics (caught as FAULT by the plugin shim) on missing/failed RNG.
    fn refill(&mut self) {
        let Some(b) = backend() else {
            panic!("the media stack drew random bytes outside a call: no host is in scope");
        };
        if self.bytes.len() != REFILL {
            self.bytes.resize(REFILL, 0);
        }
        // Mark empty until the draw succeeds so a failed draw cannot be read.
        self.at = self.bytes.len();
        if !b.random_into(&mut self.bytes) {
            wipe(&mut self.bytes);
            panic!("the host's random source failed");
        }
        self.at = 0;
    }
}

impl Drop for Refill {
    fn drop(&mut self) {
        wipe_all(&mut self.bytes);
    }
}

thread_local! {
    static REFILLED: RefCell<Refill> = const {
        RefCell::new(Refill {
            bytes: Vec::new(),
            at: 0,
        })
    };
}

/// Host-backed random fill installed into `str0m_proto` and `sctp_proto`.
pub(crate) fn fill(buf: &mut [u8]) {
    REFILLED.with(|cell| {
        let mut r = cell.borrow_mut();
        let mut done = 0;
        while done < buf.len() {
            if r.at >= r.bytes.len() {
                r.refill();
            }
            let at = r.at;
            let n = (r.bytes.len() - at).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&r.bytes[at..at + n]);
            wipe(&mut r.bytes[at..at + n]);
            r.at = at + n;
            done += n;
        }
    });
}

/// Registers [`fill`] process-wide with `str0m_proto` and `sctp_proto` (idempotent after first install).
pub fn install_fill() {
    let _ = str0m_proto::set_fill(fill);
    let _ = sctp_proto::set_fill(fill);
}

#[cfg(test)]
pub(crate) mod test_backend {
    //! Pure-`std` `#[cfg(test)]` reference crypto backend (zero external crypto crates).
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::Backend;

    pub struct Ring;

    pub(crate) struct GcmAlg(usize);

    impl GcmAlg {
        pub(crate) const fn key_len(&self) -> usize {
            self.0
        }
    }

    pub(crate) const AES_128_GCM: GcmAlg = GcmAlg(16);
    pub(crate) const AES_256_GCM: GcmAlg = GcmAlg(32);

    static RNG_STATE: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);

    fn next_u64() -> u64 {
        let mut z = RNG_STATE.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(crate) fn sha256_ref(data: &[u8]) -> [u8; 32] {
        const K: [u32; 64] = [
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174,
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967,
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070,
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let mut msg = data.to_vec();
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0_u32; 64];
            for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
                w[i] = u32::from_be_bytes(word);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *slot = slot.wrapping_add(delta);
            }
        }
        let mut out = [0_u8; 32];
        for (i, word) in h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn sha1_ref(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [
            0x6745_2301,
            0xefcd_ab89,
            0x98ba_dcfe,
            0x1032_5476,
            0xc3d2_e1f0,
        ];
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let mut msg = data.to_vec();
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0_u32; 80];
            for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
                w[i] = u32::from_be_bytes(word);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                    20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                    _ => (b ^ c ^ d, 0xca62_c1d6),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            for (slot, delta) in h.iter_mut().zip([a, b, c, d, e]) {
                *slot = slot.wrapping_add(delta);
            }
        }
        let mut out = [0_u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub(crate) fn hmac_sha1_ref(key: &[u8], data: &[u8]) -> [u8; 20] {
        let mut k = [0_u8; 64];
        if key.len() > 64 {
            k[..20].copy_from_slice(&sha1_ref(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36_u8; 64];
        let mut opad = [0x5c_u8; 64];
        for i in 0..64 {
            ipad[i] ^= k[i];
            opad[i] ^= k[i];
        }
        let mut inner = Vec::with_capacity(64 + data.len());
        inner.extend_from_slice(&ipad);
        inner.extend_from_slice(data);
        let inner_hash = sha1_ref(&inner);
        let mut outer = [0_u8; 84];
        outer[..64].copy_from_slice(&opad);
        outer[64..].copy_from_slice(&inner_hash);
        sha1_ref(&outer)
    }

    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
        0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
        0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
        0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
        0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
        0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
        0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
        0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
        0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
        0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
        0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
        0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
        0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
        0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
        0x16,
    ];

    fn xtime(b: u8) -> u8 {
        (b << 1) ^ if (b & 0x80) != 0 { 0x1b } else { 0 }
    }

    fn aes_encrypt_block(key: &[u8], block: &[u8; 16]) -> Option<[u8; 16]> {
        let (nk, nr) = match key.len() {
            16 => (4_usize, 10_usize),
            32 => (8_usize, 14_usize),
            _ => return None,
        };
        let mut w = [[0_u8; 4]; 60];
        for i in 0..nk {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        let mut rcon = 1_u8;
        for i in nk..4 * (nr + 1) {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [
                    SBOX[usize::from(t[1])] ^ rcon,
                    SBOX[usize::from(t[2])],
                    SBOX[usize::from(t[3])],
                    SBOX[usize::from(t[0])],
                ];
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = [
                    SBOX[usize::from(t[0])],
                    SBOX[usize::from(t[1])],
                    SBOX[usize::from(t[2])],
                    SBOX[usize::from(t[3])],
                ];
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ t[j];
            }
        }
        let mut s = *block;
        for c in 0..4 {
            for r in 0..4 {
                s[4 * c + r] ^= w[c][r];
            }
        }
        for round in 1..=nr {
            for byte in &mut s {
                *byte = SBOX[usize::from(*byte)];
            }
            let t = s;
            for c in 0..4 {
                s[4 * c] = t[4 * c];
                s[4 * c + 1] = t[4 * ((c + 1) % 4) + 1];
                s[4 * c + 2] = t[4 * ((c + 2) % 4) + 2];
                s[4 * c + 3] = t[4 * ((c + 3) % 4) + 3];
            }
            if round < nr {
                for c in 0..4 {
                    let i = 4 * c;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let all = a0 ^ a1 ^ a2 ^ a3;
                    s[i] = a0 ^ all ^ xtime(a0 ^ a1);
                    s[i + 1] = a1 ^ all ^ xtime(a1 ^ a2);
                    s[i + 2] = a2 ^ all ^ xtime(a2 ^ a3);
                    s[i + 3] = a3 ^ all ^ xtime(a3 ^ a0);
                }
            }
            for c in 0..4 {
                for r in 0..4 {
                    s[4 * c + r] ^= w[4 * round + c][r];
                }
            }
        }
        Some(s)
    }

    fn gf128_mul(x: u128, y: u128) -> u128 {
        let mut z = 0_u128;
        let mut v = y;
        for i in 0..128 {
            if ((x >> (127 - i)) & 1) != 0 {
                z ^= v;
            }
            let lsb = (v & 1) != 0;
            v >>= 1;
            if lsb {
                v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000;
            }
        }
        z
    }

    fn ghash(h: u128, aad: &[u8], cipher: &[u8]) -> [u8; 16] {
        let mut y = 0_u128;
        for slice in [aad, cipher] {
            for chunk in slice.chunks(16) {
                let mut blk = [0_u8; 16];
                blk[..chunk.len()].copy_from_slice(chunk);
                y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
            }
        }
        let mut lens = [0_u8; 16];
        lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lens[8..].copy_from_slice(&((cipher.len() as u64) * 8).to_be_bytes());
        y = gf128_mul(y ^ u128::from_be_bytes(lens), h);
        y.to_be_bytes()
    }

    fn gcm_crypt_ctr(key: &[u8], nonce: &[u8; 12], input: &[u8], out: &mut [u8]) -> Option<()> {
        let mut ctr = [0_u8; 16];
        ctr[..12].copy_from_slice(nonce);
        let mut counter = 2_u32;
        for (in_chunk, out_chunk) in input.chunks(16).zip(out.chunks_mut(16)) {
            ctr[12..].copy_from_slice(&counter.to_be_bytes());
            counter = counter.wrapping_add(1);
            let ks = aes_encrypt_block(key, &ctr)?;
            for (o, (b, k)) in out_chunk.iter_mut().zip(in_chunk.iter().zip(ks.iter())) {
                *o = b ^ k;
            }
        }
        Some(())
    }

    fn gcm_tag(key: &[u8], nonce: &[u8; 12], aad: &[u8], cipher: &[u8]) -> Option<[u8; 16]> {
        let h = u128::from_be_bytes(aes_encrypt_block(key, &[0_u8; 16])?);
        let mut j0 = [0_u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        let s = ghash(h, aad, cipher);
        let e0 = aes_encrypt_block(key, &j0)?;
        let mut tag = [0_u8; 16];
        for i in 0..16 {
            tag[i] = s[i] ^ e0[i];
        }
        Some(tag)
    }

    impl Backend for Ring {
        fn random_into(&self, buf: &mut [u8]) -> bool {
            for chunk in buf.chunks_mut(8) {
                let bytes = next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            true
        }

        fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Option<[u8; 20]> {
            Some(hmac_sha1_ref(key, data))
        }

        fn sha256(&self, data: &[u8]) -> Option<[u8; 32]> {
            Some(sha256_ref(data))
        }

        fn aes_block(&self, key: &[u8], block: &[u8; 16], out: &mut [u8; 16]) -> bool {
            match aes_encrypt_block(key, block) {
                Some(enc) => {
                    out.copy_from_slice(&enc);
                    true
                }
                None => false,
            }
        }

        fn seal(
            &self,
            raw: &[u8],
            nonce: &[u8; 12],
            aad: &[u8],
            plain: &[u8],
            out: &mut Vec<u8>,
        ) -> bool {
            let mut ct = vec![0_u8; plain.len()];
            if gcm_crypt_ctr(raw, nonce, plain, &mut ct).is_none() {
                return false;
            }
            let Some(tag) = gcm_tag(raw, nonce, aad, &ct) else {
                return false;
            };
            out.extend_from_slice(&ct);
            out.extend_from_slice(&tag);
            true
        }

        fn open(
            &self,
            raw: &[u8],
            nonce: &[u8; 12],
            aad: &[u8],
            sealed: &[u8],
            out: &mut Vec<u8>,
        ) -> bool {
            if sealed.len() < 16 {
                return false;
            }
            let (ct, tag) = sealed.split_at(sealed.len() - 16);
            let Some(expected) = gcm_tag(raw, nonce, aad, ct) else {
                return false;
            };
            let mut diff = 0_u8;
            for (a, b) in expected.iter().zip(tag.iter()) {
                diff |= a ^ b;
            }
            if diff != 0 {
                return false;
            }
            let mut pt = vec![0_u8; ct.len()];
            if gcm_crypt_ctr(raw, nonce, ct, &mut pt).is_none() {
                return false;
            }
            out.extend_from_slice(&pt);
            true
        }
    }

    macro_rules! delegate_backend {
        ($ty:ident: $($forward:ident),+; $($own:tt)*) => {
            impl $crate::crypto::Backend for $ty {
                $($crate::crypto::test_backend::delegate_backend!(@$forward);)+
                $($own)*
            }
        };
        (@random_into) => {
            fn random_into(&self, buf: &mut [u8]) -> bool {
                $crate::crypto::Backend::random_into(&$crate::crypto::test_backend::Ring, buf)
            }
        };
        (@hmac_sha1) => {
            fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Option<[u8; 20]> {
                $crate::crypto::Backend::hmac_sha1(&$crate::crypto::test_backend::Ring, key, data)
            }
        };
        (@sha256) => {
            fn sha256(&self, data: &[u8]) -> Option<[u8; 32]> {
                $crate::crypto::Backend::sha256(&$crate::crypto::test_backend::Ring, data)
            }
        };
        (@aes_block) => {
            fn aes_block(&self, key: &[u8], block: &[u8; 16], out: &mut [u8; 16]) -> bool {
                let ring = &$crate::crypto::test_backend::Ring;
                $crate::crypto::Backend::aes_block(ring, key, block, out)
            }
        };
        (@seal) => {
            fn seal(&self, k: &[u8], n: &[u8; 12], a: &[u8], p: &[u8], out: &mut Vec<u8>) -> bool {
                let ring = &$crate::crypto::test_backend::Ring;
                $crate::crypto::Backend::seal(ring, k, n, a, p, out)
            }
        };
        (@open) => {
            fn open(&self, k: &[u8], n: &[u8; 12], a: &[u8], s: &[u8], out: &mut Vec<u8>) -> bool {
                let ring = &$crate::crypto::test_backend::Ring;
                $crate::crypto::Backend::open(ring, k, n, a, s, out)
            }
        };
    }
    pub(crate) use delegate_backend;
}

#[cfg(test)]
#[path = "tests/crypto_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/srtcp_sender_tests.rs"]
pub(crate) mod sender_tests;
