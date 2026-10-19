// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host DTLS shim bridging str0m's `DtlsInstance` slot to core's external DTLS layer.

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

/// Stateless `DtlsProvider` producing a [`Shim`] per association without local DTLS state.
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

/// Builds str0m's `CryptoProvider` backed by host primitives and [`Host`].
#[must_use]
pub fn provider(ring: &'static crate::crypto::Ring) -> CryptoProvider {
    CryptoProvider {
        srtp_provider: ring,
        sha1_hmac_provider: ring,
        sha256_provider: ring,
        dtls_provider: &Host,
    }
}

/// Placeholder cert for str0m; core owns the real cert and injects its fingerprint into SDP.
const PLACEHOLDER_CERTIFICATE: &[u8] = b"the host presents the certificate";

/// Installs the placeholder cert and disables str0m's fingerprint check (core verifies the peer).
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

/// RFC 7714 §12 keying lengths (2 master keys + 2 12-byte master salts).
const KEYING_LEN_128: usize = 2 * 16 + 2 * 12;
const KEYING_LEN_256: usize = 2 * 32 + 2 * 12;

pub const KEYING_LENGTH_REFUSED: &str =
    "the keying material's length is not its protection profile's";

const KEYING_ROOM_REFUSED: &str = "no memory for the keying material's frame";

/// str0m's `DtlsInstance::poll_output` scratch buffer size; larger DTLS plaintexts cannot be delivered.
pub const MAX_PLAIN: usize = 2000;

pub const CONNECTED_FRAME: [u8; 1] = [CONNECTED];

/// RFC 7983 DTLS range (20..=63): intercepted by the host on ingress and reused for framer-to-shim control.
#[must_use]
pub fn is_relay_range(datagram: &[u8]) -> bool {
    matches!(datagram.first(), Some(20..=63))
}

pub const PROFILE_REFUSED: &str = "the keying material's protection profile is not AEAD-AES-GCM";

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

/// Encodes a wiped keying control frame for an admitted AEAD-AES-GCM profile.
pub fn keying_frame(material: &[u8], profile: u32) -> Result<SecureVec, &'static str> {
    let (_, len) = admitted(profile, material)?;
    let mut frame = SecureVec::with_capacity(2 + len).map_err(|_| KEYING_ROOM_REFUSED)?;
    frame.extend_from_slice(&[KEYING, u8::try_from(profile).unwrap_or_default()]);
    frame.extend_from_slice(material);
    Ok(frame)
}

pub fn opened_frame(frame: &mut SecureVec, plaintext: &[u8]) {
    frame.clear();
    frame.extend_from_slice(&[OPENED]);
    frame.extend_from_slice(plaintext);
}

pub fn is_seal(datagram: &[u8]) -> bool {
    datagram.first() == Some(&SEAL)
}

const IDLE: Duration = Duration::from_secs(3600);

/// Wiped frame queue with a reusable inline `head` slot to avoid per-frame allocation in the common case.
#[derive(Default)]
struct Frames {
    head: SecureVec,
    /// True when `head` holds a queued frame (which may be empty).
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

    /// Copies the next frame into `buf[lead..]`, dropping any frame too large for `buf`.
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
            // Wipe in place before reuse or drop.
            frame.clear();
            if fits {
                return Some(end);
            }
        }
    }
}

struct RedactedLen(usize);

impl std::fmt::Debug for RedactedLen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "\"<redacted {} bytes>\"", self.0)
    }
}

/// Per-association DTLS shim; `Debug` redacts keying material and queued plaintexts to lengths only.
pub struct Shim {
    active: bool,
    keying: Option<(SecureVec, SrtpProfile)>,
    connected: bool,
    connected_owed: bool,
    opened: Frames,
    to_seal: Frames,
    closed: bool,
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

    pub fn keyed(&mut self, material: &[u8], profile: u32) -> Result<(), &'static str> {
        let (profile, _) = admitted(profile, material)?;
        self.keying = Some((SecureVec::from(material), profile));
        Ok(())
    }

    pub fn connected(&mut self) {
        if !self.connected {
            self.connected = true;
            self.connected_owed = true;
        }
    }

    /// Queues host-decrypted plaintext; dropped until `connected`.
    pub fn opened(&mut self, plaintext: &[u8]) {
        if self.connected {
            self.opened.push(plaintext);
        }
    }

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

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Result<DtlsOutput<'a>, DtlsImplError> {
        if let Some((material, profile)) = self.keying.take() {
            // str0m copies keying material into an unwiped buffer; hand it stand-ins instead of real keys.
            let handed = crate::crypto::stand_in(&material);
            drop(material);
            let keying = KeyingMaterial::new(&handed);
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
