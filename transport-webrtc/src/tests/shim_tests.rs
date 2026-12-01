// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The host shim as the media stack sees it: no certificate of its own, the role it is set to, and
//! what it hands back from the relay.

use super::*;

#[test]
fn the_host_makes_no_certificate_and_a_fresh_shim_per_association() {
    assert!(
        Host.generate_certificate().is_none(),
        "the host's certificate is presented, never made"
    );
    let cert = DtlsCert {
        certificate: b"public".to_vec(),
        private_key: Vec::new(),
    };
    let shim = Host
        .new_dtls(&cert, Instant::now(), DtlsVersion::Dtls12, None)
        .expect("a shim");
    assert!(
        !shim.is_active(),
        "a shim is passive until the stack sets its role"
    );
    assert!(
        shim.protocol_version().is_none(),
        "the shim negotiates no protocol"
    );
    assert!(!shim.is_closed());
}

#[test]
fn the_shim_reports_the_role_it_is_set_to() {
    let mut shim = Shim::default();
    shim.set_active(true);
    assert!(shim.is_active());
    shim.set_active(false);
    assert!(!shim.is_active());
}

#[test]
fn relayed_data_too_large_for_the_stacks_buffer_is_dropped_and_the_next_is_handed_on() {
    let mut shim = Shim::default();
    shim.connected();
    shim.opened(&[1; 64]);
    shim.opened(&[2; 8]);
    let mut buf = [0_u8; 16];
    assert!(matches!(
        shim.poll_output(&mut buf).expect("the shim never fails"),
        DtlsOutput::Connected
    ));
    match shim.poll_output(&mut buf).expect("the shim never fails") {
        DtlsOutput::ApplicationData(d) => {
            assert_eq!(d, &[2; 8], "the oversized datagram was skipped")
        }
        _ => panic!("the plaintext that fits is handed on"),
    }
    shim.send_application_data(&[3; 64]).expect("connected");
    shim.send_application_data(&[4; 8]).expect("connected");
    match shim.poll_output(&mut buf).expect("the shim never fails") {
        DtlsOutput::Packet(p) => {
            assert_eq!(p[0], SEAL);
            assert_eq!(&p[1..], &[4; 8], "the oversized seal was skipped");
        }
        _ => panic!("the plaintext to seal that fits is handed on"),
    }
    assert!(matches!(
        shim.poll_output(&mut buf).expect("the shim never fails"),
        DtlsOutput::Timeout(_)
    ));
}

/// Frames that arrive while others wait come out in the order they went in (an empty one among
/// them), whichever buffer each waited in, and a taken frame leaves nothing in the shim's buffer.
#[test]
fn queued_frames_are_handed_on_in_order_and_wiped_as_they_are_taken() {
    let mut shim = Shim::default();
    shim.connected();
    let mut buf = [0_u8; 64];
    assert!(matches!(
        shim.poll_output(&mut buf).expect("the shim never fails"),
        DtlsOutput::Connected
    ));
    let frames: [&[u8]; 4] = [&[1; 8], &[], &[3; 5], &[4; 2]];
    for round in 0..2 {
        for frame in frames {
            shim.send_application_data(frame).expect("connected");
        }
        for frame in frames {
            match shim.poll_output(&mut buf).expect("the shim never fails") {
                DtlsOutput::Packet(p) => {
                    assert_eq!((p[0], &p[1..]), (SEAL, frame), "round {round}");
                }
                _ => panic!("a queued frame is handed on"),
            }
        }
        assert!(matches!(
            shim.poll_output(&mut buf).expect("the shim never fails"),
            DtlsOutput::Timeout(_)
        ));
        assert!(
            crate::secure::room_past_live(&mut shim.to_seal.head)
                .iter()
                .all(|b| *b == 0),
            "a taken frame is wiped"
        );
    }
}

#[test]
fn a_cleared_relay_buffer_holds_zeros_through_its_whole_allocation_and_keeps_it() {
    let mut b = SecureVec::from(&[0xAA_u8; 64][..]);
    let cap = b.capacity();
    b.clear();
    assert!(b.is_empty());
    assert_eq!(b.capacity(), cap, "the allocation is kept for reuse");
    assert!(
        crate::secure::room_past_live(&mut b)
            .iter()
            .all(|x| *x == 0),
        "everything it held is zero"
    );
    b.extend_from_slice(&[0xBB; 10]);
    b.clear();
    assert!(crate::secure::room_past_live(&mut b)
        .iter()
        .all(|x| *x == 0));
    let mut frame = SecureVec::from(&[0xCC_u8; 48][..]);
    opened_frame(&mut frame, &[0xDD; 4]);
    assert_eq!(frame.as_slice(), &[OPENED, 0xDD, 0xDD, 0xDD, 0xDD]);
    assert!(
        crate::secure::room_past_live(&mut frame)
            .iter()
            .all(|x| *x == 0),
        "the earlier contents past the new frame are zero"
    );
}

/// Keying material of `len` bytes, every byte distinct (`0x80 | i`), so any four of its bytes in a
/// row identify it.
fn distinct_material(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| 0x80 | u8::try_from(i).expect("short material"))
        .collect()
}

/// The material the shim hands the media stack for `material` exported under `code`.
fn handed(material: &[u8], code: u32) -> Vec<u8> {
    let mut shim = Shim::default();
    shim.keyed(material, code).expect("admitted");
    let mut buf = [0_u8; 16];
    match shim.poll_output(&mut buf).expect("the shim never fails") {
        DtlsOutput::KeyingMaterial(km, _) => km.iter().copied().collect(),
        _ => panic!("the keying material is handed on first"),
    }
}

/// The media stack copies the keying material it is handed into a plain buffer and frees it
/// unwiped (str0m's `Rtc`, before `set_keying_material`), so the shim hands it none of the SRTP
/// master keys or salts: stand-ins of the same length, which the key derivation resolves only
/// within the call.
#[test]
fn the_keying_material_the_media_stack_copies_holds_no_master_key_or_salt() {
    for (code, len) in [
        (PROFILE_AEAD_AES_128_GCM, 56),
        (PROFILE_AEAD_AES_256_GCM, 88),
    ] {
        let material = distinct_material(len);
        let _scope = crate::crypto::enter(&crate::crypto::test_backend::Ring);
        let handed = handed(&material, code);
        assert_eq!(handed.len(), len, "the stand-ins keep the profile's layout");
        for run in material.windows(4) {
            assert!(
                !handed.windows(4).any(|w| w == run),
                "the media stack was handed master key or salt bytes"
            );
        }
        assert!(!crate::crypto::failed(), "keying latches no fault");
    }
}

/// The media stack derives each direction's session key and salt (RFC 3711 §4.3) by AES blocks
/// under the master key it was handed: under the stand-ins, within the call, those blocks are the
/// blocks under the real master key and salt; once the call ends the stand-ins resolve to nothing.
#[test]
fn the_derivation_under_the_stand_ins_is_the_derivation_under_the_master_keys() {
    use str0m::crypto::SrtpProvider as _;
    const SALT: usize = 12;
    for (code, key_len) in [
        (PROFILE_AEAD_AES_128_GCM, 16),
        (PROFILE_AEAD_AES_256_GCM, 32),
    ] {
        let round = |key: &[u8], block: &[u8; 16]| {
            let mut out = [0_u8; 16];
            if key_len == 16 {
                crate::crypto::Ring.srtp_aes_128_ecb_round(key, block, &mut out);
            } else {
                crate::crypto::Ring.srtp_aes_256_ecb_round(key, block, &mut out);
            }
            out
        };
        // The derivation block of `side` under `label` at `index`: the master salt, the label
        // folded into byte 7, the block counter in bytes 14..16.
        let block = |material: &[u8], side: usize, label: u8, index: u16| {
            let at = 2 * key_len + side * SALT;
            let mut b = [0_u8; 16];
            b[..SALT].copy_from_slice(&material[at..at + SALT]);
            b[7] ^= label;
            b[14..].copy_from_slice(&index.to_be_bytes());
            b
        };
        let material = distinct_material(2 * key_len + 2 * SALT);
        let scope = crate::crypto::enter(&crate::crypto::test_backend::Ring);
        let mut expected = Vec::new();
        for side in 0..2 {
            let key = &material[side * key_len..(side + 1) * key_len];
            for (label, index) in [(0_u8, 0_u16), (0, 1), (2, 0)] {
                expected.push(round(key, &block(&material, side, label, index)));
            }
        }
        let handed = handed(&material, code);
        let derive = |handed: &[u8]| {
            let mut got = Vec::new();
            for side in 0..2 {
                let key = &handed[side * key_len..(side + 1) * key_len];
                for (label, index) in [(0_u8, 0_u16), (0, 1), (2, 0)] {
                    got.push(round(key, &block(handed, side, label, index)));
                }
            }
            got
        };
        assert_eq!(
            derive(&handed),
            expected,
            "the stand-ins derive the real session keys and salts"
        );
        assert!(!crate::crypto::failed(), "the derivation latches no fault");
        drop(scope);
        let _later = crate::crypto::enter(&crate::crypto::test_backend::Ring);
        assert_ne!(
            derive(&handed),
            expected,
            "after the call the stand-ins resolve to nothing"
        );
    }
}
