// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::test_backend::{AES_128_GCM, AES_256_GCM};
use super::*;
use crate::framing::{PROFILE_AEAD_AES_128_GCM, PROFILE_AEAD_AES_256_GCM};
use crate::shim::Shim;

#[path = "srtcp_replay_tests.rs"]
mod srtcp_replay;

#[path = "aead_provider_tests.rs"]
mod aead_provider;

/// RFC 5764 §4.1.2 `SRTP_AES128_CM_HMAC_SHA1_{80,32}`.
const PROFILE_AES_CM_SHA1_80: u32 = 0x0001;
const PROFILE_AES_CM_SHA1_32: u32 = 0x0002;

fn is_aes_cm_refusal(e: &CryptoError) -> bool {
    matches!(e, CryptoError::Other(why) if why == AES_CM_REFUSED)
}

#[test]
fn the_aes_cm_cipher_refuses_every_packet_both_ways() {
    for encrypt in [true, false] {
        let mut c = Ring.aes_128_cm_sha1_80().create_cipher([9_u8; 16], encrypt);
        let mut out = [0_u8; 64];
        let sealed = c.encrypt(&[1_u8; 16], b"a protected payload", &mut out);
        assert!(sealed.as_ref().is_err_and(is_aes_cm_refusal), "{sealed:?}");
        assert_eq!(out, [0_u8; 64], "nothing was written");
        let opened = c.decrypt(&[1_u8; 16], b"a protected payload", &mut out);
        assert!(opened.as_ref().is_err_and(is_aes_cm_refusal), "{opened:?}");
    }
}

#[test]
fn red_arm_the_gcm_ciphers_of_the_same_provider_seal_and_open() {
    let (iv, aad, plain) = ([3_u8; 12], b"rtp header", b"an opus frame");
    let mut sealed = vec![0_u8; plain.len() + 16];
    let mut opened = vec![0_u8; plain.len()];
    let mut seal = Ring.aead_aes_128_gcm().create_cipher([5_u8; 16], true);
    seal.encrypt(&iv, aad, plain, &mut sealed).expect("sealed");
    let mut open = Ring.aead_aes_128_gcm().create_cipher([5_u8; 16], false);
    let n = open
        .decrypt(&iv, &[aad], &sealed, &mut opened)
        .expect("opened");
    assert_eq!(&opened[..n], plain);

    sealed[plain.len()] ^= 1;
    assert!(open.decrypt(&iv, &[aad], &sealed, &mut opened).is_err());

    let mut sealed = vec![0_u8; plain.len() + 16];
    let mut seal = Ring.aead_aes_256_gcm().create_cipher([6_u8; 32], true);
    seal.encrypt(&iv, aad, plain, &mut sealed).expect("sealed");
    let mut open = Ring.aead_aes_256_gcm().create_cipher([6_u8; 32], false);
    let n = open
        .decrypt(&iv, &[aad], &sealed, &mut opened)
        .expect("opened");
    assert_eq!(&opened[..n], plain);
}

#[test]
fn an_aes_cm_profile_is_refused_at_the_keying_material_and_nothing_is_held() {
    let material = [7_u8; 60];
    for (profile, why) in [
        (PROFILE_AES_CM_SHA1_80, AES_CM_REFUSED),
        (PROFILE_AES_CM_SHA1_32, AES_CM_REFUSED),
        (0x0003, crate::shim::PROFILE_REFUSED),
        (0xFFFF, crate::shim::PROFILE_REFUSED),
    ] {
        let mut shim = Shim::default();
        assert_eq!(shim.keyed(&material, profile), Err(why));
        assert!(!shim.holds_keying(), "profile {profile:#06x}: nothing held");
    }

    for (profile, len) in [
        (PROFILE_AEAD_AES_128_GCM, 56),
        (PROFILE_AEAD_AES_256_GCM, 88),
    ] {
        let mut shim = Shim::default();
        assert_eq!(shim.keyed(&[7_u8; 88][..len], profile), Ok(()));
        assert!(shim.holds_keying(), "profile {profile:#06x}: held");
    }
}

#[test]
fn keying_material_of_the_wrong_length_is_refused_and_nothing_is_held() {
    for (profile, len) in [
        (PROFILE_AEAD_AES_128_GCM, 55),
        (PROFILE_AEAD_AES_128_GCM, 88),
        (PROFILE_AEAD_AES_256_GCM, 56),
        (PROFILE_AEAD_AES_256_GCM, 0),
    ] {
        let mut shim = Shim::default();
        assert_eq!(
            shim.keyed(&[7_u8; 88][..len], profile),
            Err(crate::shim::KEYING_LENGTH_REFUSED)
        );
        assert!(!shim.holds_keying());
        assert_eq!(
            crate::shim::keying_frame(&[7_u8; 88][..len], profile).err(),
            Some(crate::shim::KEYING_LENGTH_REFUSED)
        );
    }
}

#[test]
fn the_srtp_key_derivation_block_is_aes() {
    let key: Vec<u8> = (0..16).collect();
    let input: Vec<u8> = (0..16).map(|i| i * 0x11).collect();
    let mut out = [0_u8; 16];
    Ring.srtp_aes_128_ecb_round(&key, &input, &mut out);
    assert_eq!(
        out,
        [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a
        ]
    );

    Ring.srtp_aes_128_ecb_round(&key[..15], &input, &mut out);
    assert_eq!(out, [0_u8; 16]);
}

#[test]
fn a_refused_key_derivation_block_latches_the_fault_barrier() {
    let _scope = enter(&test_backend::Ring);
    let key: Vec<u8> = (0..16).collect();
    let input: Vec<u8> = (0..16).map(|i| i * 0x11).collect();
    let mut out = [0_u8; 16];
    Ring.srtp_aes_128_ecb_round(&key, &input, &mut out);
    assert_ne!(out, [0_u8; 16]);
    assert!(!failed(), "a good block leaves the barrier alone");

    Ring.srtp_aes_128_ecb_round(&key[..15], &input, &mut out);
    assert_eq!(out, [0_u8; 16]);
    assert!(failed(), "a refused block latches the barrier");

    let _nested = enter(&test_backend::Ring);
    assert!(!failed());
    let key256: Vec<u8> = (0..31).collect();
    let mut out = [0xAA_u8; 16];
    Ring.srtp_aes_256_ecb_round(&key256, &input, &mut out);
    assert_eq!(out, [0_u8; 16]);
    assert!(failed(), "a wrong-length 256-bit key latches the barrier");
}

#[test]
fn a_short_input_block_or_output_latches_the_fault_barrier() {
    let key: Vec<u8> = (0..16).collect();
    {
        let _scope = enter(&test_backend::Ring);
        let mut out = [0_u8; 16];
        Ring.srtp_aes_128_ecb_round(&key, &[1_u8; 15], &mut out);
        assert_eq!(out, [0_u8; 16]);
        assert!(failed(), "a 15-byte input block latches");
    }
    {
        let _scope = enter(&test_backend::Ring);
        let mut out = [0xAA_u8; 15];
        Ring.srtp_aes_128_ecb_round(&key, &[1_u8; 16], &mut out);
        assert_eq!(out, [0_u8; 15]);
        assert!(failed(), "an output shorter than a block latches");
    }
}

struct SealRefuser;

test_backend::delegate_backend! {
    SealRefuser: random_into, hmac_sha1, sha256, aes_block, open;
    fn seal(&self, _: &[u8], _: &[u8; 12], _: &[u8], _: &[u8], _: &mut Vec<u8>) -> bool {
        false
    }
}

#[test]
fn a_refused_backend_seal_latches_the_fault_barrier() {
    let backend: &'static SealRefuser = Box::leak(Box::new(SealRefuser));
    let _scope = enter(backend);
    let mut gcm = Gcm::new(16, &[3; 16]).unwrap();
    let aad = [0x80, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let input = [7_u8; 20];
    let mut output = vec![0_u8; input.len() + 16];
    assert!(!failed());
    assert!(gcm.seal(&[1; 12], &aad, &input, &mut output).is_err());
    assert!(failed(), "the refused seal latches the barrier");
}

#[test]
fn debug_of_a_keyed_shim_prints_no_key_or_plaintext_bytes() {
    let canary: [u8; 4] = [0xCA, 0x4A, 0x21, 0x7E];
    let material: Vec<u8> = canary
        .iter()
        .copied()
        .cycle()
        .take(2 * 16 + 2 * 12)
        .collect();
    let mut shim = Shim::default();
    shim.keyed(&material, PROFILE_AEAD_AES_128_GCM).unwrap();
    shim.connected();
    shim.opened(&canary.repeat(4));
    assert!(shim.holds_keying());
    let out = format!("{shim:?}");
    assert!(
        out.contains("<redacted 1 frames>"),
        "opened plaintext must be queued for redaction check: {out}"
    );
    let dec = canary
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let hex = canary.iter().map(|b| format!("{b:x}")).collect::<String>();
    assert!(
        !out.contains(&dec),
        "keying/plaintext bytes in Debug: {out}"
    );
    assert!(
        !out.contains(&hex),
        "keying/plaintext bytes in Debug: {out}"
    );
    assert!(out.contains("<redacted"), "no redaction marker: {out}");
}

#[test]
fn a_send_on_a_closed_shim_is_refused_as_closed_not_pending() {
    use str0m::crypto::dtls::{DtlsImplError, DtlsInstance};
    let mut shim = Shim::default();
    assert!(matches!(
        shim.send_application_data(b"early"),
        Err(DtlsImplError::HandshakePending)
    ));
    shim.handle_packet(&crate::shim::CONNECTED_FRAME)
        .expect("the relay is taken");
    assert!(shim.send_application_data(b"open").is_ok());
    shim.close().expect("closes");
    assert!(matches!(
        shim.send_application_data(b"late"),
        Err(DtlsImplError::ConnectionClosed)
    ));
}

#[test]
fn an_unknown_protection_profile_is_not_called_aes_cm() {
    let why = "the keying material's protection profile is not AEAD-AES-GCM";
    for code in [0x0005_u32, 0x0006, 0x1234] {
        let material = [7_u8; 56];
        assert_eq!(
            crate::shim::keying_frame(&material, code).err(),
            Some(why),
            "{code:#x}"
        );
        assert_eq!(
            Shim::default().keyed(&material, code),
            Err(why),
            "{code:#x}"
        );
    }
    for code in [PROFILE_AES_CM_SHA1_80, PROFILE_AES_CM_SHA1_32] {
        assert_eq!(
            crate::shim::keying_frame(&[7_u8; 56], code).err(),
            Some(AES_CM_REFUSED)
        );
    }
}

#[test]
fn the_256_bit_key_derivation_block_is_aes_256() {
    let key: Vec<u8> = (0..32).collect();
    let input: Vec<u8> = (0..16).map(|i| i * 0x11).collect();
    let mut out = [0_u8; 16];
    Ring.srtp_aes_256_ecb_round(&key, &input, &mut out);
    assert_eq!(
        out,
        [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89
        ]
    );
}

#[test]
fn the_digests_meet_their_vectors() {
    assert_eq!(
        Ring.sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );
    assert_eq!(
        Ring.sha1_hmac(&[0x0b; 20], &[b"Hi ", b"There"]),
        [
            0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb, 0x37,
            0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00
        ]
    );
}

#[test]
fn sha1_hmac_joined_buffer_caps_retained_capacity_and_stays_empty() {
    let part = vec![0x42_u8; 40 * 1024];
    let _ = Ring.sha1_hmac(&[0x0b; 20], &[&part, &part]);
    JOINED.with(|cell| {
        let data = cell.borrow();
        assert!(data.is_empty(), "JOINED must be cleared after sha1_hmac");
        assert!(
            data.capacity() <= 64 * 1024,
            "JOINED retained {} bytes after an 80 KiB multi-piece HMAC; must cap at 64 KiB",
            data.capacity()
        );
    });
}

#[test]
fn sha1_hmac_small_and_single_non_empty_slices_avoid_joined_heap_allocation() {
    std::thread::spawn(|| {
        let key = [0x0b_u8; 20];
        assert_eq!(
            Ring.sha1_hmac(&key, &[]),
            test_backend::hmac_sha1_ref(&key, b"")
        );
        assert_eq!(
            Ring.sha1_hmac(&key, &[b"Hi There", b""]),
            test_backend::hmac_sha1_ref(&key, b"Hi There")
        );
        assert_eq!(
            Ring.sha1_hmac(&key, &[b"", b"Hi There"]),
            test_backend::hmac_sha1_ref(&key, b"Hi There")
        );
        assert_eq!(
            Ring.sha1_hmac(&key, &[b"Hi ", b"There"]),
            test_backend::hmac_sha1_ref(&key, b"Hi There")
        );
        let big_stack = [0x3c_u8; 256];
        let mut joined_expected = Vec::with_capacity(512);
        joined_expected.extend_from_slice(&big_stack);
        joined_expected.extend_from_slice(&big_stack);
        assert_eq!(
            Ring.sha1_hmac(&key, &[&big_stack, &big_stack]),
            test_backend::hmac_sha1_ref(&key, &joined_expected)
        );
        JOINED.with(|cell| {
            assert_eq!(
                cell.borrow().capacity(),
                0,
                "small and single-non-empty HMAC inputs must not allocate JOINED"
            );
        });
    })
    .join()
    .expect("hmac thread");
}

struct OpenCapCheck {
    saw_prereserved: std::sync::atomic::AtomicBool,
}

test_backend::delegate_backend! {
    OpenCapCheck: random_into, hmac_sha1, sha256, aes_block, seal;
    fn open(
        &self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        sealed: &[u8],
        out: &mut Vec<u8>,
    ) -> bool {
        if let Some(plain_len) = sealed.len().checked_sub(16) {
            if out.capacity() >= plain_len {
                self.saw_prereserved
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        test_backend::Ring.open(key, nonce, aad, sealed, out)
    }
}

#[test]
fn gcm_open_reserves_before_growth_and_clears_output_on_auth_and_replay_failure() {
    let backend: &'static OpenCapCheck = Box::leak(Box::new(OpenCapCheck {
        saw_prereserved: std::sync::atomic::AtomicBool::new(false),
    }));
    let _scope = enter(backend);
    let mut sealer = Gcm::new(AES_128_GCM.key_len(), &[3; 16]).unwrap();
    let mut opener = Gcm::new(AES_128_GCM.key_len(), &[3; 16]).unwrap();
    let srtcp_aad: [u8; 12] = [0x80, 200, 0, 1, 0, 0, 0, 7, 0x80, 0, 0, 1];
    let plain = [0x5a_u8; 32];
    let mut sealed = [0_u8; 48];
    sealer
        .seal(&[1; 12], &srtcp_aad, &plain, &mut sealed)
        .unwrap();

    let mut out = [0_u8; 32];
    assert_eq!(
        opener
            .open(&[1; 12], &[&srtcp_aad, &[]], &sealed, &mut out)
            .unwrap(),
        32
    );
    assert_eq!(out, plain);
    assert!(
        backend
            .saw_prereserved
            .load(std::sync::atomic::Ordering::SeqCst),
        "Gcm::open must reserve scratch before invoking backend open on growth"
    );

    let mut replay_out = [0xff_u8; 32];
    assert!(refused_with(
        opener.open(&[1; 12], &[&srtcp_aad, &[]], &sealed, &mut replay_out),
        SRTCP_REPLAY_REFUSED
    ));
    assert_eq!(replay_out, [0_u8; 32]);

    let mut bad_tag = sealed;
    bad_tag[47] ^= 1;
    let mut bad_out = [0xee_u8; 32];
    assert!(opener
        .open(&[1; 12], &[&srtcp_aad, &[]], &bad_tag, &mut bad_out)
        .is_err());
    assert_eq!(bad_out, [0_u8; 32]);
}

fn refused_with(r: Result<impl std::fmt::Debug, CryptoError>, words: &str) -> bool {
    matches!(r, Err(CryptoError::Other(why)) if why == words)
}

#[test]
fn a_cipher_whose_key_the_provider_refused_refuses_every_packet() {
    let mut out = [0_u8; 64];
    let mut c128: Box<dyn AeadAes128GcmCipher> = Box::new(Unkeyed);
    assert!(refused_with(
        c128.encrypt(&[0; 12], b"aad", b"payload", &mut out),
        "SRTP key refused"
    ));
    assert!(refused_with(
        c128.decrypt(&[0; 12], &[b"aad"], &[0; 32], &mut out),
        "SRTP key refused"
    ));
    let mut c256: Box<dyn AeadAes256GcmCipher> = Box::new(Unkeyed);
    assert!(refused_with(
        c256.encrypt(&[0; 12], b"aad", b"payload", &mut out),
        "SRTP key refused"
    ));
    assert!(refused_with(
        c256.decrypt(&[0; 12], &[b"aad"], &[0; 32], &mut out),
        "SRTP key refused"
    ));
}

#[test]
fn a_key_of_the_wrong_length_builds_no_cipher() {
    assert!(Gcm::new(AES_128_GCM.key_len(), &[1; 32]).is_none());
    assert!(Gcm::new(AES_256_GCM.key_len(), &[1; 16]).is_none());
}

#[test]
fn seal_and_open_refuse_buffers_that_cannot_hold_the_packet() {
    let mut c = Gcm::new(AES_128_GCM.key_len(), &[3; 16]).unwrap();
    let rtp = [0x80, 111, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7];
    let mut short = [0_u8; 20];
    assert!(refused_with(
        c.seal(&[0; 12], &rtp, &[5; 8], &mut short),
        "SRTP seal: output too short"
    ));
    let mut sealed = [0_u8; 24];
    c.seal(&[0; 12], &rtp, &[5; 8], &mut sealed).unwrap();
    let mut out = [0_u8; 8];
    assert!(refused_with(
        c.open(&[0; 12], &[&rtp], &sealed[..15], &mut out),
        "SRTP open: shorter than its tag"
    ));
    assert!(refused_with(
        c.open(&[0; 12], &[&rtp], &sealed, &mut out[..7]),
        "SRTP open: output too short"
    ));
    assert_eq!(c.open(&[0; 12], &[&rtp], &sealed, &mut out).unwrap(), 8);
    assert_eq!(out, [5; 8], "the packet opens to what was sealed");
}

#[test]
fn an_authenticated_srtcp_report_in_an_unknown_layout_is_refused_and_cleared() {
    let mut c = Gcm::new(AES_128_GCM.key_len(), &[3; 16]).unwrap();
    // Two AAD slices that are neither str0m SRTCP layout: a short head and a three-byte index.
    let (head, tail): (&[u8], &[u8]) = (&[0x80, 200, 0, 1, 0, 0, 0], &[0, 0, 1]);
    let aad = [head, tail].concat();
    let mut sealed = [0_u8; 26];
    c.seal(&[0; 12], &aad, &[5; 10], &mut sealed).unwrap();
    let mut out = [0xa5_u8; 10];
    assert!(refused_with(
        c.open(&[0; 12], &[head, tail], &sealed, &mut out),
        SRTCP_LAYOUT_REFUSED
    ));
    assert_eq!(
        out, [0; 10],
        "the opened bytes of a refused report are cleared"
    );
}

#[test]
fn a_ciphers_debug_names_no_key_state() {
    let c = Gcm::new(AES_128_GCM.key_len(), &[3; 16]).unwrap();
    assert_eq!(format!("{c:?}"), "Gcm { .. }");
}

#[test]
fn successful_zero_callback_results_do_not_mean_refusal() {
    let _scope = enter(&test_backend::Ring);
    assert_eq!(callback_result(Some([0; 20])), [0; 20]);
    assert_eq!(callback_result(Some([0; 32])), [0; 32]);
    assert!(!failed());
}

#[test]
fn absent_callback_results_latch_until_scope_exit() {
    let _scope = enter(&test_backend::Ring);
    assert_eq!(callback_result::<20>(None), [0; 20]);
    assert!(failed());
    assert_eq!(callback_result(Some([1; 32])), [1; 32]);
    assert!(failed(), "a later success cannot clear refusal");
    {
        let _nested = enter(&test_backend::Ring);
        assert!(!failed());
        assert_eq!(callback_result::<32>(None), [0; 32]);
        assert!(failed());
    }
    assert!(failed(), "the outer failure is restored");
}

#[test]
fn the_master_keys_are_gone_when_their_call_ends() {
    let held = || MASTERS.with(|m| m.borrow().is_some());
    {
        let _scope = enter(&test_backend::Ring);
        let _handed = stand_in(&[7_u8; 56]);
        assert!(!failed());
        assert!(held(), "the call that keys holds the master keys");
    }
    assert!(!held(), "leaving the call wipes them, not the next entry");
}

struct NoRandomness;

test_backend::delegate_backend! {
    NoRandomness: hmac_sha1, sha256, aes_block, seal, open;
    fn random_into(&self, _: &mut [u8]) -> bool {
        false
    }
}

#[test]
fn a_failing_random_source_hands_out_no_bytes() {
    // A thread of its own: the refill buffer is per thread and must start empty.
    std::thread::spawn(|| {
        let _scope = enter(&NoRandomness);
        let mut drawn = [0xA5_u8; 16];
        let filled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fill(&mut drawn)));
        assert!(filled.is_err(), "the draw must not pass for a success");
        assert_eq!(drawn, [0xA5; 16], "no zeros served as randomness");
    })
    .join()
    .expect("the draws thread");
}

#[test]
fn a_failed_nested_scope_does_not_poison_its_healthy_parent() {
    let _scope = enter(&test_backend::Ring);
    {
        let _nested = enter(&test_backend::Ring);
        let _ = callback_result::<32>(None);
        assert!(failed());
    }
    assert!(!failed());
}
