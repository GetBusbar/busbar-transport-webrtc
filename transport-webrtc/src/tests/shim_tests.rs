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
