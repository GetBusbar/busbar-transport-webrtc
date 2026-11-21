// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host shim: what the media stack sees in place of its own DTLS (DTLS runs in the host's
//! secure layer; the framer holds no DTLS state).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::secure::SecureVec;
use str0m::crypto::dtls::{
    DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, DtlsVersion, KeyingMaterial,
    ProtocolVersion, SrtpProfile,
};
use str0m::crypto::{CryptoError, CryptoProvider};
use str0m::RtcConfig;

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
        now: Instant,
        _version: DtlsVersion,
        _mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        Ok(Box::new(Shim::at(now)))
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

/// What the media stack is told its certificate is. The certificate is core's (its fingerprint arrives as
/// `ConnInfo::local_fingerprint` and replaces the stack's own in the description), so the stack holds a
/// placeholder it never signs with.
const PLACEHOLDER_CERTIFICATE: &[u8] = b"the host presents the certificate";

/// `config` with the placeholder certificate and the media stack's own fingerprint check off: the host's
/// secure layer verified the far end's certificate, and the media stack never sees one.
#[must_use]
pub fn present(config: RtcConfig) -> RtcConfig {
    let cert = DtlsCert {
        certificate: SecureVec::from(PLACEHOLDER_CERTIFICATE).into_vec(),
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

/// The refusal keying material meets when there is no memory for its frame.
const KEYING_ROOM_REFUSED: &str = "no memory for the keying material's frame";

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
/// registry code is `profile`. AEAD-AES-GCM only, at its profile's length; it is wiped on drop.
pub fn keying_frame(material: &[u8], profile: u32) -> Result<SecureVec, &'static str> {
    let (_, len) = admitted(profile, material)?;
    let mut frame = SecureVec::with_capacity(2 + len).map_err(|_| KEYING_ROOM_REFUSED)?;
    frame.extend_from_slice(&[KEYING, u8::try_from(profile).unwrap_or_default()]);
    frame.extend_from_slice(material);
    Ok(frame)
}

/// Whether `frame` is a keying datagram not yet handed to the shim.
#[must_use]
#[cfg(test)]
pub fn is_keying(frame: &[u8]) -> bool {
    frame.first() == Some(&KEYING)
}

/// Write into `frame` (a buffer the framer reuses, wiped between uses) the datagram that hands
/// the shim `plaintext`.
pub fn opened_frame(frame: &mut SecureVec, plaintext: &[u8]) {
    frame.clear();
    frame.extend_from_slice(&[OPENED]);
    frame.extend_from_slice(plaintext);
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

/// How far ahead the shim's timer lies: it has nothing to time.
const IDLE: Duration = Duration::from_secs(3600);

/// Frames queued one way, each wiped as it is taken. The media stack usually takes a frame before
/// the next arrives, so the frame at the head waits in the shim's one buffer for that way, which is
/// released with the shim: nothing is allocated per frame. A frame that arrives while others wait
/// gets a buffer of its own, released as it is taken.
#[derive(Default)]
struct Frames {
    head: SecureVec,
    /// `head` holds a frame (which may be empty).
    waiting: bool,
    rest: VecDeque<SecureVec>,
}

impl Frames {
    fn len(&self) -> usize {
        usize::from(self.waiting) + self.rest.len()
    }

    fn push(&mut self, frame: &[u8]) {
        if self.len() == 0 {
            self.head.extend_from_slice(frame);
            self.waiting = true;
        } else {
            self.rest.push_back(SecureVec::from(frame));
        }
    }

    /// Copy the next frame into `buf` after `lead` bytes and answer where it ends there. A frame
    /// `buf` has no room for is dropped and the one after it tried.
    fn pop_into(&mut self, buf: &mut [u8], lead: usize) -> Option<usize> {
        loop {
            let mut own;
            let frame = if self.waiting {
                self.waiting = false;
                &mut self.head
            } else {
                own = self.rest.pop_front()?;
                &mut own
            };
            let end = lead + frame.len();
            let fits = buf.len() >= end;
            if fits {
                buf[lead..end].copy_from_slice(frame);
            }
            // One block wipe: `head` keeps its room, and a frame's own buffer then drops with
            // nothing live left to wipe byte by byte.
            frame.clear();
            if fits {
                return Some(end);
            }
        }
    }
}

/// A key's length in `Debug`, as a quoted `<redacted N bytes>` and nothing of the key.
struct RedactedLen(usize);

impl std::fmt::Debug for RedactedLen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "\"<redacted {} bytes>\"", self.0)
    }
}

/// One association's shim: the media stack's handshake slot, owned by that association's stack. Its
/// `Debug` prints the SRTP keying material and every queued plaintext as `<redacted>` (lengths only).
pub struct Shim {
    active: bool,
    keying: Option<(SecureVec, SrtpProfile)>,
    connected: bool,
    connected_owed: bool,
    opened: Frames,
    to_seal: Frames,
    closed: bool,
    /// The media stack's clock: the instant the shim was made at, then each it is handed.
    now: Instant,
}

impl std::fmt::Debug for Shim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shim")
            .field("active", &self.active)
            .field(
                "keying",
                &self.keying.as_ref().map(|(k, p)| (RedactedLen(k.len()), p)),
            )
            .field("connected", &self.connected)
            .field("connected_owed", &self.connected_owed)
            .field(
                "opened",
                &format_args!("<redacted {} frames>", self.opened.len()),
            )
            .field(
                "to_seal",
                &format_args!("<redacted {} frames>", self.to_seal.len()),
            )
            .field("closed", &self.closed)
            .field("now", &self.now)
            .finish()
    }
}

#[cfg(test)]
impl Default for Shim {
    fn default() -> Self {
        Shim::at(Instant::now())
    }
}

impl Shim {
    /// A shim made at `now` (the media stack's clock as it builds the association).
    #[must_use]
    pub fn at(now: Instant) -> Self {
        Shim {
            active: false,
            keying: None,
            connected: false,
            connected_owed: false,
            opened: Frames::default(),
            to_seal: Frames::default(),
            closed: false,
            now,
        }
    }

    /// The host's secure layer exported `material` under the protection profile whose registry code
    /// is `profile`. AEAD-AES-GCM only, at its profile's length: anything else is refused and
    /// nothing of the material is held.
    pub fn keyed(&mut self, material: &[u8], profile: u32) -> Result<(), &'static str> {
        let (profile, _) = admitted(profile, material)?;
        self.keying = Some((SecureVec::from(material), profile));
        Ok(())
    }

    /// The host verified the far end: the handshake is, for the media stack, connected.
    pub fn connected(&mut self) {
        if !self.connected {
            self.connected = true;
            self.connected_owed = true;
        }
    }

    /// Plaintext the host's secure layer opened (dropped before "connected").
    pub fn opened(&mut self, plaintext: &[u8]) {
        if self.connected {
            self.opened.push(plaintext);
        }
    }

    /// Whether material is still held (not yet handed to the media stack).
    #[must_use]
    #[cfg(test)]
    pub fn holds_keying(&self) -> bool {
        self.keying.is_some()
    }
}

impl DtlsInstance for Shim {
    fn set_active(&mut self, active: bool) {
        self.active = active;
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

    /// Never fails: the shim only hands on what the host's secure layer already did.
    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Result<DtlsOutput<'a>, DtlsImplError> {
        if let Some((material, profile)) = self.keying.take() {
            let keying = KeyingMaterial::new(&material);
            return Ok(DtlsOutput::KeyingMaterial(keying, profile));
        }
        if self.connected_owed {
            self.connected_owed = false;
            return Ok(DtlsOutput::Connected);
        }
        if let Some(n) = self.opened.pop_into(buf, 0) {
            return Ok(DtlsOutput::ApplicationData(&buf[..n]));
        }
        if let Some(n) = self.to_seal.pop_into(buf, 1) {
            buf[0] = SEAL;
            return Ok(DtlsOutput::Packet(&buf[..n]));
        }
        Ok(DtlsOutput::Timeout(self.now + IDLE))
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.now = now;
        Ok(())
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<(), DtlsImplError> {
        if self.closed {
            return Err(DtlsImplError::ConnectionClosed);
        }
        if !self.connected {
            return Err(DtlsImplError::HandshakePending);
        }
        self.to_seal.push(data);
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.active
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        None
    }

    fn is_closed(&self) -> bool {
        self.closed
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.closed = true;
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/shim_tests.rs"]
mod tests;
