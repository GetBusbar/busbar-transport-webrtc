// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host shim: what the media stack sees in place of its own DTLS (DTLS runs in the host's
//! secure layer; the framer holds no DTLS state).

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use str0m::crypto::dtls::{
    DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, DtlsVersion, KeyingMaterial,
    ProtocolVersion, SrtpProfile,
};
use str0m::crypto::{CryptoError, CryptoProvider};
use str0m::RtcConfig;
use zeroize::Zeroizing;

use crate::framing::{PROFILE_AEAD_AES_128_GCM, PROFILE_AEAD_AES_256_GCM};

/// The DTLS factory of [`crate::crypto::provider`]: a fresh [`Shim`] for each association the media
/// stack builds, owned by that association's stack; never a DTLS engine. It holds nothing.
#[derive(Debug)]
pub struct Host;

impl DtlsProvider for Host {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        None
    }

    fn new_dtls(
        &self,
        _cert: &DtlsCert,
        _now: Instant,
        _version: DtlsVersion,
        _mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        Ok(Box::new(Shim::default()))
    }
}

/// The media stack's crypto provider: every primitive on `ring` ([`crate::crypto::Ring`]), the
/// DTLS factory the host shim's.
#[must_use]
pub fn provider(ring: &'static crate::crypto::Ring) -> CryptoProvider {
    CryptoProvider {
        srtp_provider: ring,
        sha1_hmac_provider: ring,
        sha256_provider: ring,
        dtls_provider: &Host,
    }
}

/// `config` presenting the host's PUBLIC certificate (its fingerprint is what this end's description
/// states; there is no private key, nothing here signs), with the media stack's own fingerprint
/// check off: the host's secure layer verified the far end's certificate, and the media stack never
/// sees one.
#[must_use]
pub fn present(config: RtcConfig, certificate: &[u8]) -> RtcConfig {
    #[expect(
        clippy::disallowed_methods,
        reason = "boot: the host's certificate is copied once per association, as it begins"
    )]
    let cert = DtlsCert {
        certificate: certificate.to_vec(),
        private_key: Vec::new(),
    };
    config
        .set_dtls_cert(cert)
        .set_fingerprint_verification(false)
}

/// Framer to shim: `[KEYING, profile code, material...]`.
const KEYING: u8 = 20;
/// Framer to shim: the host verified the far end and keyed.
const CONNECTED: u8 = 21;
/// Framer to shim: `[OPENED, plaintext...]`, plaintext the host's secure layer opened.
const OPENED: u8 = 22;
/// Shim to framer: `[SEAL, plaintext...]`, application data for the host to seal.
const SEAL: u8 = 23;

/// The keying material's length under each admitted profile (RFC 7714 §12: two master keys and two
/// 12-byte master salts).
const KEYING_LEN_128: usize = 2 * 16 + 2 * 12;
/// `SRTP_AEAD_AES_256_GCM`'s.
const KEYING_LEN_256: usize = 2 * 32 + 2 * 12;

/// The refusal a keying-material item whose length is not its profile's meets.
pub const KEYING_LENGTH_REFUSED: &str =
    "the keying material's length is not its protection profile's";

/// The datagram that tells the shim the host verified the far end and keyed.
pub const CONNECTED_FRAME: [u8; 1] = [CONNECTED];

/// Whether `datagram` lies in the RFC 7983 range the media stack hands its handshake slot. A far
/// end's datagram in it never reaches the stack: the host's secure layer keeps every such record,
/// and that range is the framer's own line to its shim.
#[must_use]
pub fn is_relay_range(datagram: &[u8]) -> bool {
    matches!(datagram.first(), Some(20..=63))
}

/// The refusal keying material under a profile that is neither AEAD-AES-GCM nor AES_CM meets.
pub const PROFILE_REFUSED: &str = "the keying material's protection profile is not AEAD-AES-GCM";

/// THE ONE TABLE of admitted protection profiles: the profile whose registry code is `code`, and
/// its keying material's length, for `material` of that length.
fn admitted(code: u32, material: &[u8]) -> Result<(SrtpProfile, usize), &'static str> {
    /// `SRTP_AES128_CM_HMAC_SHA1_80` and `_32` (RFC 5764 §4.1.2).
    const AES_CM: [u32; 2] = [0x0001, 0x0002];
    let (profile, len) = match code {
        PROFILE_AEAD_AES_128_GCM => (SrtpProfile::AEAD_AES_128_GCM, KEYING_LEN_128),
        PROFILE_AEAD_AES_256_GCM => (SrtpProfile::AEAD_AES_256_GCM, KEYING_LEN_256),
        c if AES_CM.contains(&c) => return Err(crate::crypto::AES_CM_REFUSED),
        _ => return Err(PROFILE_REFUSED),
    };
    if material.len() != len {
        return Err(KEYING_LENGTH_REFUSED);
    }
    Ok((profile, len))
}

/// The datagram that hands the shim `material`, exported under the protection profile whose
/// registry code is `profile`. AEAD-AES-GCM only, at its profile's length; it is zeroed on drop.
pub fn keying_frame(material: &[u8], profile: u32) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let (_, len) = admitted(profile, material)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(2 + len));
    busbar_contract::secure::append(&mut frame, &[KEYING]);
    busbar_contract::secure::append(&mut frame, &[u8::try_from(profile).unwrap_or_default()]);
    busbar_contract::secure::append(&mut frame, material);
    #[cfg(test)]
    crate::zeroise_tests::owned(&frame);
    Ok(frame)
}

/// Whether `frame` is a keying datagram not yet handed to the shim.
#[must_use]
#[cfg(test)]
pub fn is_keying(frame: &[u8]) -> bool {
    frame.first() == Some(&KEYING)
}

/// Write into `frame` (a buffer the framer reuses, zeroed between uses) the datagram that hands
/// the shim `plaintext`.
pub fn opened_frame(frame: &mut Zeroizing<Vec<u8>>, plaintext: &[u8]) {
    wipe(frame);
    busbar_contract::secure::append(frame, &[OPENED]);
    busbar_contract::secure::append(frame, plaintext);
}

/// Zero `buf`'s bytes and empty it, keeping its allocation for reuse.
///
/// Every buffer the relay reuses grows only by appending to an empty (wiped) buffer, and is wiped
/// here before its next use, so the bytes past its length are already zero (or were never this
/// buffer's): zeroing its length clears everything it ever held. One `memset` the optimiser may not
/// remove ([`zeroize::optimization_barrier`]) replaces `Vec::zeroize`'s volatile store per byte of
/// the whole capacity (the relay's buffers keep a datagram's capacity, whatever this one's size).
/// A buffer the relay drops still wipes its whole capacity (`Zeroizing`).
pub fn wipe(buf: &mut Vec<u8>) {
    buf.fill(0);
    zeroize::optimization_barrier(buf.as_slice());
    buf.clear();
}

/// The plaintext to seal, when `datagram` (one the media stack transmits) is the shim's; the
/// datagram back otherwise.
pub fn sealed(mut datagram: Vec<u8>) -> Result<Vec<u8>, Vec<u8>> {
    if datagram.first() == Some(&SEAL) {
        datagram.drain(..1);
        Ok(datagram)
    } else {
        Err(datagram)
    }
}

/// The most spent buffers a shim keeps for reuse, each way.
const SPARE: usize = 8;

/// How far ahead the shim's timer lies: it has nothing to time.
const IDLE: Duration = Duration::from_secs(3600);

/// A key's length in `Debug`, as a quoted `<redacted N bytes>` and nothing of the key.
struct RedactedLen(usize);

impl std::fmt::Debug for RedactedLen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "\"<redacted {} bytes>\"", self.0)
    }
}

/// The relay's state. Its `Debug` prints the SRTP keying material and every queued plaintext as
/// `<redacted>` (with lengths and counts only): `Zeroizing`'s own `Debug` prints the bytes.
#[derive(Default)]
pub(crate) struct Relay {
    active: Option<bool>,
    keying: Option<(Zeroizing<Vec<u8>>, SrtpProfile)>,
    connected: bool,
    connected_owed: bool,
    opened: VecDeque<Zeroizing<Vec<u8>>>,
    spare_opened: Vec<Zeroizing<Vec<u8>>>,
    to_seal: VecDeque<Zeroizing<Vec<u8>>>,
    spare_seal: Vec<Zeroizing<Vec<u8>>>,
    closed: bool,
    now: Option<Instant>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            active,
            keying,
            connected,
            connected_owed,
            opened,
            spare_opened,
            to_seal,
            spare_seal,
            closed,
            now,
        } = self;
        f.debug_struct("Relay")
            .field("active", active)
            .field(
                "keying",
                &keying.as_ref().map(|(k, p)| (RedactedLen(k.len()), p)),
            )
            .field("connected", connected)
            .field("connected_owed", connected_owed)
            .field(
                "opened",
                &format_args!("<redacted {} frames>", opened.len()),
            )
            .field("spare_opened", &spare_opened.len())
            .field(
                "to_seal",
                &format_args!("<redacted {} frames>", to_seal.len()),
            )
            .field("spare_seal", &spare_seal.len())
            .field("closed", closed)
            .field("now", now)
            .finish()
    }
}

/// One association's shim: the media stack's handshake slot, owned by that association's stack.
#[derive(Debug, Default)]
pub struct Shim(Mutex<Relay>);

impl Shim {
    fn lock(&self) -> MutexGuard<'_, Relay> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The host's secure layer exported `material` under the protection profile whose registry code
    /// is `profile`. AEAD-AES-GCM only, at its profile's length: anything else is refused and
    /// nothing of the material is held.
    pub fn keyed(&self, material: &[u8], profile: u32) -> Result<(), &'static str> {
        let (profile, _) = admitted(profile, material)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "boot: the keying material is copied once per association, as it is handed over"
        )]
        let material = Zeroizing::new(material.to_vec());
        #[cfg(test)]
        crate::zeroise_tests::owned(&material);
        self.lock().keying = Some((material, profile));
        Ok(())
    }

    /// The host verified the far end: the handshake is, for the media stack, connected.
    pub fn connected(&self) {
        let mut r = self.lock();
        if !r.connected {
            r.connected = true;
            r.connected_owed = true;
        }
    }

    /// Plaintext the host's secure layer opened (dropped before "connected").
    pub fn opened(&self, plaintext: &[u8]) {
        let mut r = self.lock();
        if !r.connected {
            return;
        }
        let mut b = r.spare_opened.pop().unwrap_or_default();
        b.extend_from_slice(plaintext);
        #[cfg(test)]
        crate::zeroise_tests::owned(&b);
        r.opened.push_back(b);
    }

    /// Whether material is still held (not yet handed to the media stack).
    #[must_use]
    #[cfg(test)]
    pub fn holds_keying(&self) -> bool {
        self.lock().keying.is_some()
    }
}

impl DtlsInstance for Shim {
    fn set_active(&mut self, active: bool) {
        self.lock().active = Some(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        match packet.split_first() {
            Some((&KEYING, rest)) => {
                if let Some((&code, material)) = rest.split_first() {
                    let _ = self.keyed(material, u32::from(code));
                }
            }
            Some((&CONNECTED, _)) => self.connected(),
            Some((&OPENED, plaintext)) => self.opened(plaintext),
            _ => {}
        }
        Ok(())
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        let mut r = self.lock();
        if let Some((material, profile)) = r.keying.take() {
            let keying = KeyingMaterial::new(&material);
            #[cfg(test)]
            crate::zeroise_tests::upstream(&keying);
            return DtlsOutput::KeyingMaterial(keying, profile);
        }
        if r.connected_owed {
            r.connected_owed = false;
            return DtlsOutput::Connected;
        }
        while let Some(mut data) = r.opened.pop_front() {
            let n = data.len();
            let fits = buf.len() >= n;
            if fits {
                buf[..n].copy_from_slice(&data);
            }

            wipe(&mut data);
            if r.spare_opened.len() < SPARE {
                r.spare_opened.push(data);
            }
            if fits {
                drop(r);
                return DtlsOutput::ApplicationData(&buf[..n]);
            }
        }
        while let Some(mut data) = r.to_seal.pop_front() {
            let n = data.len() + 1;
            let fits = buf.len() >= n;
            if fits {
                buf[0] = SEAL;
                buf[1..n].copy_from_slice(&data);
            }

            wipe(&mut data);
            if r.spare_seal.len() < SPARE {
                r.spare_seal.push(data);
            }
            if fits {
                drop(r);
                return DtlsOutput::Packet(&buf[..n]);
            }
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "boot: the clock is read only before the media stack has handed the shim any time"
        )]
        let at = r.now.unwrap_or_else(Instant::now) + IDLE;
        DtlsOutput::Timeout(at)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.lock().now = Some(now);
        Ok(())
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<(), DtlsImplError> {
        let mut r = self.lock();

        if r.closed {
            return Err(DtlsImplError::ConnectionClosed);
        }
        if !r.connected {
            return Err(DtlsImplError::HandshakePending);
        }
        let mut b = r.spare_seal.pop().unwrap_or_default();
        b.extend_from_slice(data);
        #[cfg(test)]
        crate::zeroise_tests::owned(&b);
        r.to_seal.push_back(b);
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.lock().active.unwrap_or(false)
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        None
    }

    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.lock().closed = true;
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/shim_tests.rs"]
mod tests;
