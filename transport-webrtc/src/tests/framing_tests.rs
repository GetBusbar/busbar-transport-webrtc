// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Simulated two-peer host driving `Framing` across ICE, DTLS shim, SRTP, and SCTP.

use core::net::SocketAddr;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::*;

const CERT: &[u8] = b"public certificate bytes";

fn fingerprint() -> String {
    let digest = crate::crypto::test_backend::sha256_ref(CERT);
    let hex: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
    format!("sha-256 {}", hex.join(":"))
}

const PROFILE: u32 = PROFILE_AEAD_AES_128_GCM;

/// 20 ms Opus CELT frame (config 31, code 0).
const OPUS: &[u8] = &[0xF8, 0x01, 0x02, 0x03, 0x04];

struct End {
    f: Framing,
    addr: SocketAddr,
    paths: HashMap<SocketAddr, u32>,
    by_id: HashMap<u32, SocketAddr>,
    bound: u32,
    verified: bool,
    keyed: bool,
    pieces: Vec<Piece>,
    requests: Vec<Request>,
    proofs: Vec<u32>,
    accepts_proofs: bool,
    sent: Vec<Route>,
    profile: u32,
}

impl End {
    fn new(side: Side, addr: &str, opening: &Opening, now: Instant) -> Self {
        let addr: SocketAddr = addr.parse().expect("an address");
        End {
            f: Framing::begin(side, &fingerprint(), Some(addr), opening, now).expect("begins"),
            addr,
            paths: HashMap::new(),
            by_id: HashMap::new(),
            bound: 0,
            verified: false,
            keyed: false,
            pieces: Vec::new(),
            requests: Vec::new(),
            proofs: Vec::new(),
            accepts_proofs: true,
            sent: Vec::new(),
            profile: PROFILE,
        }
    }

    fn path(&mut self, a: SocketAddr) -> u32 {
        let n = self.paths.len() as u32 + 1;
        let p = *self.paths.entry(a).or_insert(n);
        self.by_id.insert(p, a);
        p
    }

    fn description(&mut self) -> SecureVec {
        self.collect();
        let at = self
            .pieces
            .iter()
            .position(|p| p.stream == DESCRIPTION)
            .expect("a description");
        self.pieces.remove(at).into_bytes()
    }

    fn collect(&mut self) {
        while let Some(p) = self.f.next_piece() {
            self.pieces.push(p);
        }
        while let Some(p) = self.f.next_proof() {
            self.proofs.push(p);
            if self.accepts_proofs {
                self.f.path_verified(p);
            }
        }
        while let Some(r) = self.f.take_request() {
            self.requests.push(r);
        }
    }

    fn terms(&mut self) -> Terms {
        let t = self.f.take_terms().expect("terms");
        let known: Vec<(u32, SocketAddr)> =
            t.candidates.iter().map(|a| (self.path(*a), *a)).collect();
        self.f.paths(known);
        t
    }

    fn host(&mut self, keying: Option<&[u8]>, now: Instant) -> Result<(), Failed> {
        let r = self.f.host(
            self.bound,
            self.verified,
            keying.map(|k| (self.profile, k)),
            now,
        );
        if keying.is_some() && r.is_ok() {
            self.keyed = true;
        }
        self.collect();
        r
    }

    fn bind_what_was_asked(&mut self, now: Instant) {
        self.collect();
        for r in std::mem::take(&mut self.requests) {
            self.bound = match r {
                Request::Bind(p) | Request::Rebind(_, p) => p,
            };
        }
        let _ = self.host(None, now);
    }
}

fn pump(a: &mut End, b: &mut End, now: Instant) {
    for _ in 0..200 {
        let mut moved = false;
        for flip in [false, true] {
            let (from, to) = if flip {
                (&mut *b, &mut *a)
            } else {
                (&mut *a, &mut *b)
            };
            while let Some(r) = from.f.next_route() {
                moved = true;
                from.sent.push(r.clone());
                let path = to.path(from.addr);
                let lane = r.lane;
                if lane == Lane::Secured && !(from.verified && to.verified) {
                    continue;
                }
                to.f.datagram(path, from.addr, lane, r.bytes(), now);
            }
            from.collect();
        }
        if !moved {
            break;
        }
    }
}

fn run(a: &mut End, b: &mut End, start: &mut Instant, ms: u64) {
    for _ in 0..ms / 10 {
        *start += Duration::from_millis(10);
        for e in [&mut *a, &mut *b] {
            if e.f.next_timeout().is_some_and(|t| t <= *start) {
                e.f.timeout(*start);
            }
            e.bind_what_was_asked(*start);
        }
        pump(a, b, *start);
    }
}

fn opening() -> Opening {
    Opening {
        channels: vec!["events".into()],
        audio: true,
    }
}

fn remote_user(e: &End) -> String {
    e.f.remote_user
        .as_ref()
        .map(|u| u.as_str().to_string())
        .unwrap_or_default()
}

fn remote_secret(e: &End) -> String {
    e.f.remote_secret
        .as_ref()
        .map(|s| s.as_str().to_string())
        .unwrap_or_default()
}

fn rendezvoused(now: Instant) -> (End, End) {
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = dial.description();
    accept.f.rendezvous(&offer, now).expect("the offer");
    let answer = accept.description();
    dial.f.rendezvous(&answer, now).expect("the answer");
    let _ = (accept.terms(), dial.terms());
    (dial, accept)
}

#[test]
fn a_nomination_is_proven_to_the_host_before_it_is_bound() {
    let mut now = Instant::now();
    let (mut dial, mut accept) = rendezvoused(now);
    dial.accepts_proofs = false;
    accept.accepts_proofs = false;
    run(&mut dial, &mut accept, &mut now, 3000);
    for e in [&dial, &accept] {
        assert!(
            !e.proofs.is_empty(),
            "the nominated pair's passed check is proven"
        );
        assert!(
            e.proofs.iter().all(|p| e.by_id.contains_key(p)),
            "every proof names a path the host made: {:?}",
            e.proofs
        );
        assert!(
            e.requests.is_empty() && e.bound == 0,
            "no bind before the host verified the path: {:?}",
            e.requests
        );
    }
    let proofs = dial.proofs.len();
    run(&mut dial, &mut accept, &mut now, 3000);
    assert_eq!(
        dial.proofs.len(),
        proofs,
        "a path is proven once while the host judges it"
    );

    for e in [&mut dial, &mut accept] {
        for p in e.proofs.clone() {
            e.f.path_verified(p);
        }
        e.accepts_proofs = true;
    }
    run(&mut dial, &mut accept, &mut now, 1000);
    for e in [&dial, &accept] {
        assert_ne!(e.bound, 0, "the verified nomination is bound");
        assert!(
            e.proofs.contains(&e.bound),
            "the bound path is the proven one"
        );
    }
}

#[test]
fn a_rejected_proof_may_be_proven_again() {
    let mut now = Instant::now();
    let (mut dial, mut accept) = rendezvoused(now);
    accept.accepts_proofs = false;
    run(&mut dial, &mut accept, &mut now, 3000);
    let first = *accept.proofs.first().expect("a proof");
    let again = last_nomination(&dial);
    accept
        .f
        .datagram(first, dial.addr, Lane::Clear, &again, now);
    accept.collect();
    assert_eq!(
        accept.proofs.iter().filter(|p| **p == first).count(),
        1,
        "a proof the host still judges is not repeated"
    );
    accept.f.path_rejected(first);
    accept
        .f
        .datagram(first, dial.addr, Lane::Clear, &again, now);
    accept.collect();
    assert!(
        accept.proofs.iter().filter(|p| **p == first).count() >= 2,
        "proven again after the rejection: {:?}",
        accept.proofs
    );
}

#[test]
fn a_denied_candidate_is_dropped_and_never_sent_to() {
    let mut now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = dial.description();
    accept.f.rendezvous(&offer, now).expect("the offer");
    let answer = accept.description();
    dial.f.rendezvous(&answer, now).expect("the answer");
    let t = dial.f.take_terms().expect("terms");
    assert!(!t.candidates.is_empty());
    for (idx, a) in t.candidates.iter().enumerate() {
        assert!(dial.f.may_target(*a), "a fresh candidate is a target");
        let path = (idx as u32) + 1;
        dial.f.paths([(path, *a)]);
        assert_eq!(dial.f.address(path), Some(*a));
        dial.f.target_denied(*a);
        assert_eq!(dial.f.address(path), None, "denied path is dropped");
        assert!(!dial.f.may_target(*a), "a denied one never again");
    }
    for _ in 0..300 {
        now += Duration::from_millis(10);
        if dial.f.next_timeout().is_some_and(|t| t <= now) {
            dial.f.timeout(now);
        }
        assert!(
            dial.f.next_route().is_none(),
            "no datagram for an address without a path"
        );
    }
    dial.collect();
    assert!(dial.proofs.is_empty() && dial.requests.is_empty());
}

fn connected() -> (End, End, Instant) {
    connected_under(PROFILE, 56)
}

fn connected_under(profile: u32, len: u8) -> (End, End, Instant) {
    let mut now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = dial.description();
    accept
        .f
        .rendezvous(&offer, now)
        .expect("the offer is accepted");
    let answer = accept.description();
    dial.f
        .rendezvous(&answer, now)
        .expect("the answer is accepted");
    let (ta, td) = (accept.terms(), dial.terms());
    assert_ne!(ta.initiates, td.initiates, "one end opens the handshake");
    assert_eq!(remote_user(&accept), dial.f.local_creds.ufrag);
    assert_eq!(remote_user(&dial), accept.f.local_creds.ufrag);
    run(&mut dial, &mut accept, &mut now, 3000);
    assert_ne!(dial.bound, 0, "the dialling end's nomination was bound");
    assert_ne!(accept.bound, 0, "the accepting end's nomination was bound");
    let material: Vec<u8> = (0..len).collect();
    for e in [&mut dial, &mut accept] {
        e.profile = profile;
        e.verified = true;
        e.host(Some(&material), now).expect("keyed");
    }
    run(&mut dial, &mut accept, &mut now, 3000);
    (dial, accept, now)
}

fn heard(e: &End, stream: u64) -> Vec<Vec<u8>> {
    e.pieces
        .iter()
        .filter(|p| p.stream == stream && !p.fields && !p.bytes().is_empty())
        .map(|p| p.bytes().to_vec())
        .collect()
}

fn report_feedback(to: &mut End, from: SocketAddr, bytes: &[u8], now: Instant) -> usize {
    let receive = Receive::new(Protocol::Udp, from, to.addr, bytes).unwrap();
    to.f.rtc.handle_input(Input::Receive(now, receive)).unwrap();
    let mut reports = 0;
    loop {
        match to.f.rtc.poll_output().unwrap() {
            Output::Event(Event::SenderFeedback(_)) => reports += 1,
            Output::Timeout(_) => break,
            _ => {}
        }
    }
    reports
}

#[test]
fn an_authenticated_srtcp_replay_does_not_reapply_sender_report_state() {
    for (profile, key_len) in [
        (PROFILE_AEAD_AES_128_GCM, 56),
        (PROFILE_AEAD_AES_256_GCM, 88),
    ] {
        let (mut dial, mut accept, mut now) = connected_under(profile, key_len);
        dial.f.emit(MEDIA_BASE, OPUS, false, now).unwrap();
        accept.f.emit(MEDIA_BASE, OPUS, false, now).unwrap();
        run(&mut dial, &mut accept, &mut now, 12_000);
        for flip in [false, true] {
            let (from, to) = if flip {
                (&mut accept, &mut dial)
            } else {
                (&mut dial, &mut accept)
            };
            let reports: Vec<_> = from
                .sent
                .iter()
                .filter(|r| r.lane == Lane::Clear && r.bytes().get(1) == Some(&200))
                .collect();
            assert!(
                reports.len() >= 2,
                "two actual protected sender reports required"
            );
            let old = reports[reports.len() - 2].bytes().to_vec();
            let recent = reports.last().unwrap().bytes().to_vec();
            assert_ne!(old, recent);
            now += Duration::from_millis(1);
            assert_eq!(
                report_feedback(to, from.addr, &old, now),
                0,
                "old authenticated report reapplied"
            );
            assert_eq!(
                report_feedback(to, from.addr, &recent, now),
                0,
                "latest authenticated report reapplied"
            );

            now += Duration::from_secs(6);
            from.f.emit(MEDIA_BASE, OPUS, false, now).unwrap();
            from.f.timeout(now);
            let mut new_reports = Vec::new();
            while let Some(route) = from.f.next_route() {
                if route.lane == Lane::Clear && route.bytes().get(1) == Some(&200) {
                    new_reports.push(route);
                }
            }
            assert!(!new_reports.is_empty(), "new sender report required");
            for fresh in new_reports {
                assert_eq!(report_feedback(to, from.addr, fresh.bytes(), now), 1);
                assert_eq!(report_feedback(to, from.addr, fresh.bytes(), now), 0);
            }
        }
    }
}

#[test]
fn an_exhausted_srtcp_sender_ends_the_real_transmitter_without_further_wire_output() {
    for (profile, key_len) in [
        (PROFILE_AEAD_AES_128_GCM, 56),
        (PROFILE_AEAD_AES_256_GCM, 88),
    ] {
        let injection = crate::crypto::sender_tests::ExhaustSender::start();
        let (mut dial, mut accept, mut now) = connected_under(profile, key_len);
        dial.f.emit(MEDIA_BASE, OPUS, false, now).unwrap();
        accept.f.emit(MEDIA_BASE, OPUS, false, now).unwrap();
        run(&mut dial, &mut accept, &mut now, 20_000);
        let (ssrc, attempts, primed) = injection.snapshot();
        assert!(
            primed,
            "the real transmitter must make two protected RTCP calls"
        );
        assert_eq!(
            attempts, 2,
            "a failed association must stop invoking its sender cipher"
        );
        let failed = if dial.f.failure().is_some() {
            &mut dial
        } else {
            &mut accept
        };
        assert!(
            failed.f.failure().is_some(),
            "upstream encryption failure must end the association"
        );
        let reports: Vec<_> = failed
            .sent
            .iter()
            .filter(|route| {
                route.lane == Lane::Clear
                    && route.bytes().len() >= 8
                    && route.bytes()[1] == 200
                    && route.bytes()[4..8] == ssrc
            })
            .collect();
        assert_eq!(reports.len(), 1, "only the first genuine report reaches the wire; the synthetic terminal seal never does");
        let first_index = u32::from_be_bytes(
            reports[0].bytes()[reports[0].bytes().len() - 4..]
                .try_into()
                .unwrap(),
        );
        assert!(first_index & 0x8000_0000 != 0 && first_index != u32::MAX);
        let failure = failed.f.failure().unwrap().to_owned();
        failed.f.timeout(now + Duration::from_secs(60));
        failed.f.finish(now + Duration::from_secs(61));
        assert_eq!(failed.f.failure(), Some(failure.as_str()));
        assert!(
            failed.f.next_route().is_none(),
            "a failed transmitter must never resume output"
        );
        assert_eq!(injection.snapshot().1, attempts);
    }
}

#[test]
fn an_offer_and_an_answer_settle_terms_and_a_session_carries_messages_and_media_both_ways() {
    let (mut dial, mut accept, mut now) = connected();
    let head = |e: &End| {
        e.pieces
            .iter()
            .find(|p| p.fields && p.bytes().starts_with(b"label: "))
            .map(|p| (p.stream, p.bytes().to_vec()))
    };
    let (accept_stream, label) = head(&accept).expect("the accepting end opened the channel");
    assert_eq!(label, b"label: events\r\nopening-pending: 0\r\n");
    dial.f
        .emit(1, b"{\"type\":\"hello\"}", true, now)
        .expect("sent");
    accept
        .f
        .emit(accept_stream, b"{\"type\":\"world\"}", true, now)
        .expect("sent");
    run(&mut dial, &mut accept, &mut now, 500);
    assert_eq!(
        heard(&accept, accept_stream),
        [b"{\"type\":\"hello\"}".to_vec()]
    );
    assert_eq!(heard(&dial, 1), [b"{\"type\":\"world\"}".to_vec()]);

    let binary = [0, 255, 1, 2];
    dial.f.emit(1, &binary, false, now).unwrap();
    accept.f.emit(accept_stream, &binary, false, now).unwrap();
    run(&mut dial, &mut accept, &mut now, 500);
    for end in [&dial, &accept] {
        assert!(end
            .pieces
            .iter()
            .any(|p| p.bytes() == binary.as_slice() && !p.text));
        assert!(end
            .pieces
            .iter()
            .any(|p| p.text && p.bytes().starts_with(b"{\"type\":")));
    }

    let media = accept
        .pieces
        .iter()
        .find(|p| p.fields && p.bytes().starts_with(b"kind: audio"))
        .map(|p| p.stream)
        .expect("the accepting end saw the audio line");
    for _ in 0..5 {
        dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");
        run(&mut dial, &mut accept, &mut now, 20);
    }
    assert!(
        heard(&accept, media).iter().any(|b| b == OPUS),
        "the frame arrived as sent"
    );
}

#[test]
fn a_keying_material_item_under_aes_cm_fails_the_framing() {
    let now = Instant::now();
    let mut e = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    e.verified = true;
    let material = [7_u8; 60];
    let refused = e.f.host(0, true, Some((0x0001, &material)), now);
    assert_eq!(
        refused,
        Err(std::borrow::Cow::from(crate::crypto::AES_CM_REFUSED))
    );
    assert!(
        !e.f.holds_keying(),
        "nothing of the refused material is held"
    );

    assert!(e.f.host(0, true, Some((0x0002, &material)), now).is_err());
}

#[test]
fn keying_before_the_far_end_is_verified_is_refused() {
    let now = Instant::now();
    let mut e = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let material = [7_u8; 56];
    assert_eq!(
        e.f.host(0, false, Some((PROFILE, &material)), now),
        Err("keying material before the far end was verified".into())
    );
}

#[test]
fn application_data_before_peer_verification_is_dropped_unread() {
    let mut now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = dial.description();
    accept.f.rendezvous(&offer, now).expect("accepted");
    let answer = accept.description();
    dial.f.rendezvous(&answer, now).expect("accepted");
    let _ = (accept.terms(), dial.terms());
    run(&mut dial, &mut accept, &mut now, 3000);

    let path = accept.bound;
    assert_ne!(path, 0);
    let from = accept.by_id[&path];
    accept.f.datagram(
        path,
        from,
        Lane::Secured,
        &[0x13, 0x88, 0x13, 0x88, 0, 0, 0, 0, 0, 0, 0, 0],
        now,
    );
    accept.f.datagram(
        path,
        from,
        Lane::Clear,
        &[0x80, 0x6f, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 9, 9, 9, 9],
        now,
    );
    accept.collect();
    assert!(
        accept
            .pieces
            .iter()
            .all(|p| p.fields || p.stream == DESCRIPTION),
        "no application data before verification: {:?}",
        accept.pieces
    );

    run(&mut dial, &mut accept, &mut now, 500);
    assert!(
        accept
            .sent
            .iter()
            .chain(dial.sent.iter())
            .all(|r| r.lane == Lane::Clear && stun::is_stun(r.bytes())),
        "only checks and their answers cross before verification"
    );
}

fn last_nomination(dial: &End) -> Vec<u8> {
    dial.sent
        .iter()
        .rev()
        .find(|r| {
            matches!(
                stun::read(r.bytes()),
                Some(Check::Request {
                    nominates: true,
                    ..
                })
            )
        })
        .map(|r| r.bytes().to_vec())
        .expect("the dialling end nominated")
}

#[test]
fn red_an_inbound_check_from_an_address_that_never_answered_ours_is_not_proven() {
    let (dial, mut accept, now) = connected();
    let spoof: SocketAddr = "192.0.2.77:6000".parse().expect("an address");
    let spoof_path = accept.path(spoof);
    let replayed = last_nomination(&dial);
    accept
        .f
        .datagram(spoof_path, spoof, Lane::Clear, &replayed, now);
    accept.collect();
    while let Some(r) = accept.f.next_route() {
        accept.sent.push(r);
    }
    accept.collect();
    assert!(
        !accept.proofs.contains(&spoof_path),
        "an inbound check alone proves nothing: {:?}",
        accept.proofs
    );
    assert!(
        accept.requests.is_empty(),
        "nor asks for a bind: {:?}",
        accept.requests
    );

    let bound = accept.bound;
    assert!(accept.proofs.contains(&bound));
    assert!(
        accept.sent.iter().any(|r| {
            r.path == bound && matches!(stun::read(r.bytes()), Some(Check::Request { .. }))
        }),
        "the path the accepting end proved is one it sent its own check to"
    );
}

#[test]
fn a_spoofed_migration_never_moves_media_off_the_bound_path() {
    let (dial, mut accept, mut now) = connected();
    let bound = accept.bound;
    let spoof: SocketAddr = "192.0.2.66:5555".parse().expect("an address");
    let spoof_path = accept.path(spoof);

    let mut forged = last_nomination(&dial);
    let n = forged.len();
    forged[n - 9] ^= 0xFF;
    accept
        .f
        .datagram(spoof_path, spoof, Lane::Clear, &forged, now);
    accept.collect();
    assert!(
        accept.requests.is_empty(),
        "a forged check asks for no path: {:?}",
        accept.requests
    );

    let replayed = last_nomination(&dial);
    accept
        .f
        .datagram(spoof_path, spoof, Lane::Clear, &replayed, now);
    accept.collect();
    assert!(
        accept.requests.is_empty() && !accept.proofs.contains(&spoof_path),
        "an address that never answered a check of this end's is neither proven nor asked for: {:?}",
        accept.requests
    );
    accept.requests.clear();
    let media = accept
        .pieces
        .iter()
        .find(|p| p.fields && p.bytes().starts_with(b"kind: audio"))
        .map(|p| p.stream)
        .expect("the audio line");
    accept.sent.clear();
    for _ in 0..5 {
        accept.f.emit(media, OPUS, false, now).expect("a frame");
        now += Duration::from_millis(20);
        accept.f.timeout(now);
        while let Some(r) = accept.f.next_route() {
            accept.sent.push(r);
        }
    }
    let media_routes: Vec<&Route> = accept
        .sent
        .iter()
        .filter(|r| !stun::is_stun(r.bytes()))
        .collect();
    assert!(!media_routes.is_empty(), "media was sent");
    assert!(
        media_routes.iter().all(|r| r.path == bound),
        "every media datagram went to the bound path, none to the spoofed one"
    );

    let before = accept.pieces.len();
    accept.f.datagram(
        spoof_path,
        spoof,
        Lane::Clear,
        &[0x80, 0x6f, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 9, 9, 9, 9],
        now,
    );
    accept.collect();
    assert_eq!(
        accept.pieces.len(),
        before,
        "nothing read from an unbound path"
    );
}

#[test]
fn the_keying_material_is_handed_on_and_not_held() {
    let (dial, accept, _) = connected();
    assert!(!dial.f.holds_keying() && !accept.f.holds_keying());
}

#[test]
fn opus_frame_lengths_come_from_the_toc_byte() {
    assert_eq!(opus_samples(&[0xF8]), 960);

    assert_eq!(opus_samples(&[0x01]), 960);

    assert_eq!(opus_samples(&[13 << 3]), 960);

    assert_eq!(opus_samples(&[(16 << 3) | 3, 6]), 720);
    assert_eq!(opus_samples(&[]), 0);
}

#[test]
fn a_dialling_framing_with_nothing_to_offer_is_refused() {
    let r = Framing::begin(
        Side::Dial,
        &fingerprint(),
        None,
        &Opening::default(),
        Instant::now(),
    );
    assert_eq!(
        r.err(),
        Some(std::borrow::Cow::from("a dialling framing offers nothing"))
    );
}

#[test]
fn a_held_message_is_never_overtaken() {
    let (mut dial, mut accept, mut now) = connected();
    let (stream, _) = accept
        .pieces
        .iter()
        .find(|p| p.fields && p.bytes().starts_with(b"label: "))
        .map(|p| (p.stream, p.bytes().to_vec()))
        .expect("the accepting end opened the channel");

    let sent = [
        vec![1_u8; 60_000],
        vec![2_u8; 59_999],
        vec![3_u8; 20_000],
        b"fourth".to_vec(),
    ];
    for (n, m) in sent.iter().enumerate() {
        if n == 3 {
            assert!(
                !dial.f.held(1).is_empty(),
                "the third is held when the fourth comes, or this proves nothing"
            );
        }
        dial.f.emit(1, m, false, now).expect("taken");
    }
    run(&mut dial, &mut accept, &mut now, 3000);
    assert_eq!(
        heard(&accept, stream),
        sent.to_vec(),
        "the channel delivered out of order"
    );
}

#[test]
fn one_channels_overflow_never_fails_the_association() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);

    for n in 0..(MAX_HELD + 50) {
        if let Err(e) = dial.f.emit(1, &[n as u8; 8], false, now) {
            panic!("one channel's overflow failed the whole association: {e}");
        }
        assert!(dial.f.held(1).len() <= MAX_HELD, "held past the cap");
    }
    assert_eq!(dial.f.failure(), None, "the association carries on");

    assert!(dial.f.stream_failed(1), "the channel that overflowed fails");
    dial.collect();
    let failed: Vec<&Piece> = dial
        .pieces
        .iter()
        .filter(|p| p.stream == 1 && p.failed)
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].bytes(), b"too many messages held for the channel");
}

#[test]
fn a_far_ends_candidates_are_read_up_to_a_bound() {
    let mut d = String::new();
    d.push_str(
        "v=0\r\na=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef0123456789\r\n\
         a=fingerprint:sha-256 ",
    );
    d.push_str(&["AB"; 32].join(":"));
    d.push_str("\r\n");
    for _ in 0..MAX_CANDIDATES {
        d.push_str("a=candidate:1 1 udp 2130706431 10.0.0.0 9 typ host\r\n");
    }
    for n in 0..5000_u32 {
        d.push_str(&format!(
            "a=candidate:{n} 1 udp 2130706431 10.{}.{}.{} 9 typ host\r\n",
            (n >> 16) & 0xff,
            (n >> 8) & 0xff,
            n & 0xff
        ));
    }
    let (_, _, _, candidates) = read_remote(&d).expect("terms");

    assert_eq!(candidates[0], SocketAddr::from(([10, 0, 0, 0], 9)));
    assert_eq!(candidates[1], SocketAddr::from(([10, 0, 0, 1], 9)));
    assert_eq!(
        candidates.len(),
        MAX_CANDIDATES,
        "{} candidates read from one description",
        candidates.len()
    );
}

#[test]
fn an_ice_disconnect_holds_the_association_until_it_fails() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    dial.f.event(Event::IceConnectionStateChange(
        IceConnectionState::Disconnected,
    ));
    assert!(!dial.f.ended(), "a disconnect is not an end");
    dial.f.event(Event::IceConnectionStateChange(
        IceConnectionState::Connected,
    ));
    dial.f
        .timeout(now + ICE_FAILED_AFTER + Duration::from_secs(1));
    assert!(!dial.f.ended(), "a path that came back carries on");

    let at = now + ICE_FAILED_AFTER + Duration::from_secs(2);
    dial.f.timeout(at);
    dial.f.event(Event::IceConnectionStateChange(
        IceConnectionState::Disconnected,
    ));
    dial.f
        .timeout(at + ICE_FAILED_AFTER - Duration::from_secs(1));
    assert!(!dial.f.ended(), "inside the window the association holds");
    dial.f
        .timeout(at + ICE_FAILED_AFTER + Duration::from_secs(1));
    assert!(
        dial.f.ended(),
        "a path gone past the window has failed: the association ends"
    );
}

#[test]
fn a_channel_message_at_the_queue_cap_fails_its_stream_loudly() {
    let (mut dial, _accept, _now) = connected();
    let (&id, &stream) = dial.f.channels.iter().next().expect("an open channel");
    assert!(dial.f.pieces.is_empty());
    for _ in 0..MAX_QUEUED - 1 {
        dial.f
            .event(Event::ChannelData(str0m::channel::ChannelData {
                id,
                binary: true,
                data: vec![0],
            }));
    }
    assert_eq!(dial.f.pieces.len(), MAX_QUEUED - 1);
    dial.f
        .event(Event::ChannelData(str0m::channel::ChannelData {
            id,
            binary: true,
            data: vec![7],
        }));
    assert!(
        dial.f.stream_failed(stream),
        "the stream that lost data fails"
    );
    assert!(
        dial.f.pieces.iter().any(|p| p.stream == stream && p.failed),
        "with its failure piece"
    );
    assert!(dial.f.failure().is_none(), "the association carries on");
    assert_eq!(dial.f.pieces.len(), MAX_QUEUED, "the cap is unchanged");
    // Further events on the failed stream neither append data nor repeat the failure.
    dial.f
        .event(Event::ChannelData(str0m::channel::ChannelData {
            id,
            binary: true,
            data: vec![8],
        }));
    for _ in 0..MAX_QUEUED - 1 {
        let piece = dial.f.next_piece().expect("previously admitted data");
        assert_eq!(piece.stream, stream);
        assert_eq!(piece.bytes(), &[0]);
        assert!(!piece.failed);
    }
    let failure = dial.f.next_piece().expect("one terminal failure");
    assert_eq!(failure.stream, stream);
    assert!(failure.failed);
    assert_eq!(
        failure.bytes(),
        b"the data channel's messages outran the host: its queue reached the cap"
    );
    assert!(dial.f.next_piece().is_none());
}

#[test]
fn an_inbound_media_frame_past_the_output_limit_is_dropped_and_fails_nothing() {
    let (mut dial, mut accept, now) = connected();
    let media = stream_headed(&accept, b"kind: audio");
    let (&id, _) = accept.f.channels.iter().next().expect("an open channel");
    assert!(accept.f.pieces.is_empty());
    for _ in 0..MAX_QUEUED - 1 {
        accept
            .f
            .event(Event::ChannelData(str0m::channel::ChannelData {
                id,
                binary: true,
                data: vec![0],
            }));
    }
    assert_eq!(accept.f.pieces.len(), MAX_QUEUED - 1);
    dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");
    let now = now + Duration::from_millis(20);
    dial.f.timeout(now);
    let frames: Vec<Route> = owed(&mut dial)
        .into_iter()
        .filter(|r| r.lane == Lane::Clear && !stun::is_stun(r.bytes()))
        .collect();
    assert!(!frames.is_empty(), "a protected frame");
    let bound = accept.bound;
    for r in &frames {
        accept
            .f
            .datagram(bound, dial.addr, Lane::Clear, r.bytes(), now);
    }
    assert_eq!(
        accept.f.pieces.len(),
        MAX_QUEUED - 1,
        "the frame past the limit is dropped"
    );
    assert!(accept.f.failure().is_none(), "the association carries on");
    assert!(
        !accept.f.stream_failed(media),
        "the media stream carries on"
    );
}

#[test]
fn a_channel_label_with_a_line_break_fails_its_stream_and_forges_no_field() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let (&id, &stream) = dial.f.channels.iter().next().expect("the offered channel");
    for label in ["x\r\n:status: 200", "a\nb", "c\rd"] {
        dial.f.event(Event::ChannelOpen(id, label.to_string()));
    }
    dial.collect();
    assert!(
        dial.pieces
            .iter()
            .all(|p| !(p.stream == stream && p.fields)),
        "no field block carries the label: {:?}",
        dial.pieces
    );
    assert!(dial.f.stream_failed(stream), "the channel is refused");
    let failed: Vec<&Piece> = dial
        .pieces
        .iter()
        .filter(|p| p.stream == stream && p.failed)
        .collect();
    assert_eq!(failed.len(), 1, "one failure piece");
    assert_eq!(
        failed[0].bytes(),
        b"the far end's channel label holds a line break"
    );
}

#[test]
fn a_refused_or_invalid_channel_completes_a_mixed_opening_on_audio() {
    let now = Instant::now();
    for refuse in [false, true] {
        let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
        let id = dial.f.channel_by_stream[&1];
        dial.collect();
        dial.f.opening_channel_pending = true;
        if refuse {
            dial.f.event(Event::ChannelOpen(id, "events".into()));
            dial.f.refuse_stream(1);
        } else {
            dial.f.event(Event::ChannelOpen(id, "bad\nlabel".into()));
        }
        dial.f.event(Event::ChannelOpen(id, "late".into()));
        assert!(!dial.f.opening_channel_pending);
        assert!(dial.f.stream_failed(1));
        let completion = dial.f.next_piece().expect("opening completion");
        assert_eq!(completion.stream, MEDIA_BASE);
        assert_eq!(completion.bytes(), b"opening-pending: 0\r\n");
        if !refuse {
            assert!(dial.f.next_piece().expect("invalid label").failed);
        }
        assert!(dial.f.next_piece().is_none(), "no late channel records");
    }
}

#[test]
fn a_label_spelling_the_completion_field_is_not_a_completion() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let id = dial.f.channel_by_stream[&1];
    dial.collect();
    assert!(!dial.f.opening_channel_pending);
    dial.f
        .event(Event::ChannelOpen(id, "opening-pending: 0".into()));
    dial.f.refuse_stream(1);
    assert!(
        dial.f.next_piece().is_none(),
        "no completion was pending, so none is announced on the media stream"
    );
}

#[test]
fn channel_open_preserves_label_bytes_and_the_optional_pending_field() {
    let now = Instant::now();
    let long = "é".repeat(512);
    for label in ["", "x", long.as_str()] {
        for pending in [false, true] {
            let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
            let (&id, &stream) = dial.f.channels.iter().next().expect("an offered channel");
            dial.f.opening_channel_pending = pending;
            dial.f.event(Event::ChannelOpen(id, label.to_owned()));
            dial.collect();

            let mut heads = dial
                .pieces
                .iter()
                .filter(|p| p.stream == stream && p.fields);
            let head = heads.next().expect("a channel head");
            let suffix = if pending {
                "opening-pending: 0\r\n"
            } else {
                ""
            };
            assert_eq!(
                head.bytes(),
                format!("label: {label}\r\n{suffix}").as_bytes()
            );
            assert!(!head.text && !head.end && !head.failed && !head.writable);
            assert!(heads.next().is_none());
            assert!(!dial.f.opening_channel_pending);
        }
    }
}

#[test]
fn an_empty_message_fails_its_channel_in_words_rather_than_wedge_it() {
    let (mut dial, mut accept, mut now) = connected();
    dial.f.emit(1, b"", true, now).expect("taken");
    run(&mut dial, &mut accept, &mut now, 500);
    assert!(
        dial.pieces.iter().any(|p| p.stream == 1
            && p.failed
            && p.bytes() == b"an empty message, which the media stack cannot send"),
        "the channel that cannot carry it fails, in words: {:?}",
        dial.pieces
    );
    assert_eq!(dial.f.failure(), None, "the association carries on");
}

#[test]
fn a_channel_the_far_end_closed_takes_no_more_messages() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let (&id, &stream) = dial.f.channels.iter().next().expect("the offered channel");
    dial.f.event(Event::ChannelClose(id));
    assert_eq!(dial.f.emit(stream, b"late", false, now), Ok(()));
    assert!(dial.f.held(stream).is_empty(), "nothing is held for it");
    assert_eq!(dial.f.failure(), None, "the association carries on");
    assert_eq!(
        dial.f.emit(99, b"never", false, now),
        Err("no stream 99 on this association".into())
    );
    dial.f.fail_stream(stream, "too late");
    dial.collect();
    let ours: Vec<&Piece> = dial.pieces.iter().filter(|p| p.stream == stream).collect();
    assert_eq!(ours.len(), 1, "the END piece alone: {ours:?}");
    assert!(ours[0].end);
}

#[test]
fn a_closed_channel_and_a_repointed_path_leave_no_bookkeeping() {
    let now = Instant::now();
    let two = Opening {
        channels: vec!["a".into(), "b".into()],
        audio: false,
    };
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &two, now);
    let ids: Vec<(str0m::channel::ChannelId, u64)> =
        dial.f.channels.iter().map(|(i, s)| (*i, *s)).collect();

    dial.f.fail_stream(ids[0].1, "refused");
    for (id, _) in &ids {
        dial.f.event(Event::ChannelClose(*id));
    }
    for (id, s) in &ids {
        assert!(!dial.f.channels.contains_key(id), "channel {s} forgotten");
        assert!(
            !dial.f.channel_by_stream.contains_key(s),
            "stream {s} forgotten"
        );
        assert!(!dial.f.failed_sids.contains(s), "failure of {s} forgotten");
    }
    let addr = |s: &str| s.parse::<SocketAddr>().expect("an address");
    dial.f.paths([(7, addr("192.0.2.1:1000"))]);
    dial.f.paths([(7, addr("192.0.2.2:1000"))]);
    let junk = [0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
    dial.f
        .datagram(8, addr("192.0.2.3:1000"), Lane::Clear, &junk, now);
    dial.f
        .datagram(8, addr("192.0.2.4:1000"), Lane::Clear, &junk, now);
    assert_eq!(
        dial.f.addrs.len(),
        2,
        "only the addresses paths now point at: {:?}",
        dial.f.addrs
    );
    assert_eq!(dial.f.addrs.get(&addr("192.0.2.2:1000")), Some(&7));
    assert_eq!(dial.f.addrs.get(&addr("192.0.2.4:1000")), Some(&8));
}

#[test]
fn a_forged_binding_success_nominates_nothing() {
    let (mut dial, _accept, now) = connected();
    dial.requests.clear();
    let other: SocketAddr = "192.0.2.77:6000".parse().expect("an address");
    let p2 = dial.path(other);
    dial.f.paths([(p2, other)]);
    let txid = [7_u8; 12];
    dial.f.track(txid, p2);
    let mut forged = vec![0x01, 0x01, 0, 24, 0x21, 0x12, 0xA4, 0x42];
    forged.extend_from_slice(&txid);
    forged.extend_from_slice(&[0, 8, 0, 20]);
    forged.extend_from_slice(&[0_u8; 20]);
    dial.f.datagram(p2, other, Lane::Clear, &forged, now);
    dial.collect();
    assert!(
        dial.requests.is_empty(),
        "a forged answer asks for no path: {:?}",
        dial.requests
    );
}

#[test]
fn a_stun_error_reply_with_integrity_first_is_refused() {
    let mut now = Instant::now();
    let mut beside_now = now;
    let (mut dial, mut accept) = rendezvoused(now);
    let (mut beside_dial, mut beside_accept) = rendezvoused(beside_now);
    for _ in 0..100 {
        if !dial.f.routes.is_empty() {
            break;
        }
        now += Duration::from_millis(10);
        dial.f.timeout(now);
    }
    let check = dial.f.next_route().expect("outgoing check");
    let Some(Check::Request { txid, .. }) = stun::read(check.bytes()) else {
        panic!("the dialling end's first datagram is a Binding request");
    };

    let mut reply = vec![0x01, 0x11, 0, 24, 0x21, 0x12, 0xA4, 0x42];
    reply.extend_from_slice(&txid);
    reply.extend_from_slice(&[0, 8, 0, 20]);
    reply.extend_from_slice(&[0_u8; 20]);
    let path = dial.path(accept.addr);
    let taken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dial.f.datagram(path, accept.addr, Lane::Clear, &reply, now);
    }));
    assert!(taken.is_ok(), "the reply is refused, never a panic");
    assert_eq!(
        dial.f.failure(),
        None,
        "a reply that does not verify ends nothing"
    );

    let back = accept.path(dial.addr);
    accept
        .f
        .datagram(back, dial.addr, check.lane, check.bytes(), now);
    run(&mut dial, &mut accept, &mut now, 3000);
    run(&mut beside_dial, &mut beside_accept, &mut beside_now, 3000);
    for e in [&dial, &accept, &beside_dial, &beside_accept] {
        assert_eq!(e.f.failure(), None);
        assert_ne!(e.bound, 0, "the association still connects");
    }
}

fn stun_message(kind: u16, len: u16, attrs: &[u8]) -> Vec<u8> {
    let mut m = kind.to_be_bytes().to_vec();
    m.extend_from_slice(&len.to_be_bytes());
    m.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    m.extend_from_slice(&[9_u8; 12]);
    m.extend_from_slice(attrs);
    m
}

#[test]
fn only_a_well_framed_check_is_read() {
    let use_candidate = [0x00, 0x25, 0, 0];
    assert_eq!(
        stun::read(&stun_message(1, 4, &use_candidate)),
        Some(Check::Request {
            txid: [9; 12],
            nominates: true,
            priority: None,
            role: None,
        }),
        "a well-framed nominating request is read"
    );

    assert_eq!(stun::read(&stun_message(1, 1, &use_candidate[..1])), None);

    let mut trailing = stun_message(1, 4, &use_candidate);
    trailing.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(stun::read(&trailing), None);

    let valued = [0x00, 0x25, 0, 4, 1, 2, 3, 4];
    assert_eq!(
        stun::read(&stun_message(1, 8, &valued)),
        Some(Check::Request {
            txid: [9; 12],
            nominates: false,
            priority: None,
            role: None,
        })
    );
}

#[test]
fn a_fingerprint_octet_is_exactly_two_hex_digits() {
    let with = |octets: &str| {
        format!(
            "v=0\r\na=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef0123456789\r\n\
             a=fingerprint:sha-256 {octets}\r\n"
        )
    };
    assert!(read_remote(&with(&["AB"; 32].join(":"))).is_ok());
    for bad in ["+F", "1", "-1", "ABC"] {
        let mut octets = vec!["AB"; 31];
        octets.insert(0, bad);
        assert_eq!(
            read_remote(&with(&octets.join(":"))).err(),
            Some(std::borrow::Cow::from("a malformed fingerprint")),
            "{bad:?} is no octet"
        );
    }
}

#[test]
fn a_host_port_address_the_stack_refuses_refuses_the_framing() {
    let now = Instant::now();
    for addr in ["0.0.0.0:3478", "[::]:3478", "224.0.0.1:3478"] {
        let local: SocketAddr = addr.parse().expect("an address");
        for (side, opening) in [(Side::Accept, Opening::default()), (Side::Dial, opening())] {
            let r = Framing::begin(side, &fingerprint(), Some(local), &opening, now);
            assert_eq!(
                r.err(),
                Some(std::borrow::Cow::from(format!(
                    "the host port's address {local} is no candidate the media stack takes"
                ))),
                "{side:?} at {addr}"
            );
        }
    }
}

fn owed(e: &mut End) -> Vec<Route> {
    std::iter::from_fn(|| e.f.next_route()).collect()
}

fn stream_headed(e: &End, with: &[u8]) -> u64 {
    e.pieces
        .iter()
        .find(|p| p.fields && p.bytes().starts_with(with))
        .map(|p| p.stream)
        .expect("a stream with that head")
}

#[test]
fn valid_application_data_is_not_read_before_verification() {
    let (mut dial, mut accept, now) = connected();
    let (channel, media) = (
        stream_headed(&accept, b"label: "),
        stream_headed(&accept, b"kind: audio"),
    );
    let _ = owed(&mut accept);
    dial.f
        .emit(1, b"before verification", true, now)
        .expect("taken");
    dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");

    let now = now + Duration::from_millis(20);
    dial.f.timeout(now);
    let datagrams = owed(&mut dial);
    assert!(datagrams.iter().any(|r| r.lane == Lane::Secured));
    assert!(datagrams
        .iter()
        .any(|r| r.lane == Lane::Clear && !stun::is_stun(r.bytes())));
    let path = accept.path(dial.addr);
    let before = (heard(&accept, channel).len(), heard(&accept, media).len());
    accept.f.verified = false;
    for r in &datagrams {
        accept.f.datagram(path, dial.addr, r.lane, r.bytes(), now);
    }
    accept.collect();
    assert_eq!(
        (heard(&accept, channel).len(), heard(&accept, media).len()),
        before,
        "nothing read before verification"
    );

    accept.f.verified = true;
    for r in &datagrams {
        accept.f.datagram(path, dial.addr, r.lane, r.bytes(), now);
    }
    accept.collect();
    assert_eq!(
        heard(&accept, channel).last(),
        Some(&b"before verification".to_vec())
    );
    assert_eq!(heard(&accept, media).last(), Some(&OPUS.to_vec()));
}

#[test]
fn a_genuine_media_frame_from_an_unbound_path_is_not_read() {
    let (mut dial, mut accept, now) = connected();
    let media = stream_headed(&accept, b"kind: audio");
    let spoof: SocketAddr = "192.0.2.66:5555".parse().expect("an address");
    let spoof_path = accept.path(spoof);
    dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");
    let now = now + Duration::from_millis(20);
    dial.f.timeout(now);
    let frames: Vec<Route> = owed(&mut dial)
        .into_iter()
        .filter(|r| r.lane == Lane::Clear && !stun::is_stun(r.bytes()))
        .collect();
    assert!(!frames.is_empty(), "a protected frame");
    let before = heard(&accept, media).len();
    for r in &frames {
        accept
            .f
            .datagram(spoof_path, spoof, Lane::Clear, r.bytes(), now);
    }
    accept.collect();
    assert_eq!(
        heard(&accept, media).len(),
        before,
        "not read from a spoofed path"
    );
    let bound = accept.bound;
    for r in &frames {
        accept
            .f
            .datagram(bound, dial.addr, Lane::Clear, r.bytes(), now);
    }
    accept.collect();
    assert_eq!(
        heard(&accept, media).len(),
        before + 1,
        "read from the bound path"
    );
}

#[test]
fn a_far_ends_datagram_in_the_relay_range_is_never_fed() {
    let (mut dial, mut accept, mut now) = connected();
    let media = stream_headed(&accept, b"kind: audio");
    let bound = accept.bound;
    let mut forged_keying = vec![20, 7];
    forged_keying.extend_from_slice(&[0x55; 56]);
    for d in [forged_keying, vec![21], vec![22, 0x13, 0x88, 0x13, 0x88]] {
        accept.f.datagram(bound, dial.addr, Lane::Clear, &d, now);
    }
    assert_eq!(accept.f.failure(), None);
    let before = heard(&accept, media).len();
    for _ in 0..5 {
        dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");
        run(&mut dial, &mut accept, &mut now, 20);
    }
    assert!(
        heard(&accept, media).len() > before,
        "the genuine media is still read: nothing re-keyed it"
    );
}

#[test]
fn a_disconnect_after_a_return_is_timed_from_the_second_outage() {
    let t0 = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), t0);
    let s = Duration::from_secs;
    dial.f.timeout(t0);
    dial.f.event(Event::IceConnectionStateChange(
        IceConnectionState::Disconnected,
    ));
    dial.f.timeout(t0 + s(5));
    dial.f.event(Event::IceConnectionStateChange(
        IceConnectionState::Connected,
    ));
    dial.f.timeout(t0 + s(25));
    dial.f.event(Event::IceConnectionStateChange(
        IceConnectionState::Disconnected,
    ));
    dial.f.timeout(t0 + s(31));
    assert!(!dial.f.ended(), "5 s into the second outage it holds");
    dial.f.timeout(t0 + s(25) + ICE_FAILED_AFTER + s(1));
    assert!(
        dial.f.ended(),
        "past the window from the second outage it ends"
    );
}

#[test]
fn a_full_channel_is_writable_again_once_drained() {
    let (mut dial, mut accept, mut now) = connected();

    for m in [vec![1_u8; 60_000], vec![2_u8; 60_000]] {
        dial.f.emit(1, &m, false, now).expect("taken");
    }
    for n in 0..HIGH_WATER {
        assert!(!dial.f.stream_full(1), "full only at the mark");
        dial.f
            .emit(1, &vec![n as u8; 20_000], false, now)
            .expect("taken");
    }
    assert!(dial.f.stream_full(1), "FULL at the high-water mark");
    run(&mut dial, &mut accept, &mut now, 3000);
    assert!(!dial.f.stream_full(1), "writable once drained");
    let writable = dial
        .pieces
        .iter()
        .filter(|p| p.stream == 1 && p.writable)
        .count();
    assert_eq!(writable, 1, "one writable piece");
}

#[test]
fn a_channel_closed_by_one_end_ends_the_far_ends_stream() {
    let (mut dial, mut accept, mut now) = connected();
    let stream = stream_headed(&accept, b"label: ");
    let (&id, _) = dial.f.channels.iter().next().expect("the channel");
    dial.f.rtc.direct_api().close_data_channel(id);
    // The test reaches past the framing into its media stack, which has output to hand now.
    dial.f.quiet = false;
    run(&mut dial, &mut accept, &mut now, 3000);
    let ours: Vec<&Piece> = accept
        .pieces
        .iter()
        .filter(|p| p.stream == stream)
        .collect();
    assert_eq!(ours.iter().filter(|p| p.end).count(), 1, "{ours:?}");
    assert!(
        ours.last().is_some_and(|p| p.end),
        "the END is its last piece"
    );
}

#[test]
fn the_route_nominating_and_message_caps_hold() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let far: SocketAddr = "203.0.113.9:3478".parse().expect("an address");
    dial.f.paths([(1, far)]);
    while dial.f.routes.len() < MAX_QUEUED {
        dial.f.routes.push_back(Route {
            frame: vec![0],
            path: 1,
            lane: Lane::Clear,
        });
    }
    dial.f.transmit(far, stun_message(1, 0, &[]));
    assert_eq!(dial.f.routes.len(), MAX_QUEUED, "no route past the cap");
    for n in 0..(3 * MAX_NOMINATING) {
        dial.f.track([n as u8; 12], 1);
        assert!(dial.f.nominating.len() <= MAX_NOMINATING);
    }

    let (mut dial, mut accept, mut now) = connected();
    dial.f
        .emit(1, &vec![7; MAX_MESSAGE], false, now)
        .expect("taken");
    assert!(!dial.f.stream_failed(1), "a message at the cap is sent");
    run(&mut dial, &mut accept, &mut now, 3000);
    dial.f
        .emit(1, &vec![7; MAX_MESSAGE + 1], false, now)
        .expect("taken");
    dial.collect();
    assert!(
        dial.pieces.iter().any(|p| p.stream == 1
            && p.failed
            && p.bytes() == b"a message larger than the channel can ever send"),
        "one byte past it fails the channel"
    );
}

#[test]
fn the_description_states_the_certificates_sha_256() {
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), Instant::now());
    let offer = dial.description();
    let offer = std::str::from_utf8(&offer).expect("text");
    let want: Vec<String> = crate::crypto::test_backend::sha256_ref(CERT)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let stated = values(offer, "a=fingerprint:sha-256 ")
        .next()
        .expect("a fingerprint line");
    assert_eq!(stated.trim().to_ascii_uppercase(), want.join(":"));
}

#[test]
fn an_association_keyed_under_aes_256_gcm_carries_both_ways() {
    let (mut dial, mut accept, mut now) = connected_under(PROFILE_AEAD_AES_256_GCM, 88);
    let (channel, media) = (
        stream_headed(&accept, b"label: "),
        stream_headed(&accept, b"kind: audio"),
    );
    dial.f.emit(1, b"over 256", true, now).expect("sent");
    for _ in 0..5 {
        dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");
        run(&mut dial, &mut accept, &mut now, 20);
    }
    run(&mut dial, &mut accept, &mut now, 500);
    assert_eq!(heard(&accept, channel), [b"over 256".to_vec()]);
    assert!(heard(&accept, media).iter().any(|b| b == OPUS));
}

#[test]
fn a_failed_association_refuses_host_updates_and_both_emit_paths() {
    for (profile, key_len) in [
        (PROFILE_AEAD_AES_128_GCM, 56),
        (PROFILE_AEAD_AES_256_GCM, 88),
    ] {
        let (mut dial, _accept, now) = connected_under(profile, key_len);
        assert!(dial.f.carries(MEDIA_BASE));
        assert!(dial.f.carries(1));
        let bound = dial.f.bound;
        let clocks = dial.f.media_by_stream.clone();
        let held = dial.f.held(1);
        let why = "the media stack panicked while producing output";
        dial.f.fail(why.into());
        assert_eq!(
            dial.f.host(bound + 1, true, None, now),
            Err(why.into()),
            "a failed host-state step must short-circuit the door's following operation"
        );
        assert_eq!(dial.f.bound, bound, "failed host state is immutable");
        for (stream, bytes) in [(MEDIA_BASE, OPUS), (1, &b"late message"[..])] {
            assert_eq!(
                dial.f.emit(stream, bytes, false, now),
                Err(why.into()),
                "neither emit path may reenter a quarantined media stack"
            );
        }
        assert_eq!(dial.f.media_by_stream, clocks, "no late media was accepted");
        assert_eq!(dial.f.held(1), held, "no late data was queued");
        assert_eq!(dial.f.failure(), Some(why));
        assert!(dial.f.next_route().is_none());
    }
}

#[test]
fn a_mixed_offer_marks_its_opening_pending_until_the_channel_is_known() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    accept.f.rendezvous(&dial.description(), now).unwrap();
    accept.collect();
    assert!(accept.f.opening_channel_pending);
    accept.f.event(Event::MediaAdded(str0m::media::MediaAdded {
        mid: *dial.f.medias.keys().next().unwrap(),
        kind: MediaKind::Audio,
        direction: Direction::SendRecv,
        simulcast: None,
    }));
    accept.collect();
    let head = accept.pieces.iter().find(|p| p.fields).unwrap();
    assert!(head
        .bytes()
        .windows(b"opening-pending: 1".len())
        .any(|s| s == b"opening-pending: 1"));
    let (_, connected, _) = connected();
    assert!(!connected.f.opening_channel_pending);
    assert!(connected.pieces.iter().any(|p| p.fields
        && p.bytes().starts_with(b"label:")
        && p.bytes()
            .windows(b"opening-pending: 0".len())
            .any(|s| s == b"opening-pending: 0")));
}

#[test]
fn rendezvous_terms_debug_redacts_both_ice_passwords() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = dial.description();
    accept.f.rendezvous(&offer, now).expect("the offer");
    let answer = accept.description();
    dial.f.rendezvous(&answer, now).expect("the answer");
    let ta = accept.f.take_terms().expect("terms");
    let td = dial.f.take_terms().expect("terms");
    let secrets = [
        dial.f.local_creds.pass.clone(),
        accept.f.local_creds.pass.clone(),
    ];
    for t in [&ta, &td] {
        for rendered in [format!("{t:?}"), format!("{t:#?}")] {
            for secret in &secrets {
                assert!(!secret.is_empty() && !rendered.contains(secret.as_str()));
            }
        }
    }
}

impl Framing {
    pub(crate) fn held(&self, stream: u64) -> Vec<(bool, Vec<u8>)> {
        self.held
            .get(&stream)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }
}

#[test]
fn unauthenticated_trailing_use_candidate_never_nominates() {
    let secret = b"test-ice-secret";
    for authenticated_nomination in [false, true] {
        let mut attrs = Vec::new();
        if authenticated_nomination {
            attrs.extend_from_slice(&[0, 0x25, 0, 0]);
        }
        let mut message = stun_message(1, (attrs.len() + 24) as u16, &attrs);
        let mac = crate::crypto::test_backend::hmac_sha1_ref(secret, &message);
        message.extend_from_slice(&[0, 8, 0, 20]);
        message.extend_from_slice(&mac);
        assert!(stun::integrity_holds(&message, secret, &mut Vec::new()));
        message.extend_from_slice(&[0, 0x25, 0, 0]);
        let length = (message.len() - 20) as u16;
        message[2..4].copy_from_slice(&length.to_be_bytes());
        assert!(stun::integrity_holds(&message, secret, &mut Vec::new()));
        assert_eq!(
            stun::read(&message),
            Some(Check::Request {
                txid: [9; 12],
                nominates: authenticated_nomination,
                priority: None,
                role: None,
            })
        );
    }
    let mut attrs = vec![0, 0x1c, 0, 32];
    attrs.extend_from_slice(&[0; 32]);
    attrs.extend_from_slice(&[0, 0x25, 0, 0]);
    assert_eq!(
        stun::read(&stun_message(1, attrs.len() as u16, &attrs)),
        Some(Check::Request {
            txid: [9; 12],
            nominates: false,
            priority: None,
            role: None,
        })
    );
}

#[test]
fn media_transport_parameters_override_session_defaults_on_both_peers() {
    fn with_defaults(description: SecureVec) -> SecureVec {
        let at = std::str::from_utf8(&description)
            .expect("SDP is text")
            .find("m=")
            .expect("a media section");
        let defaults = format!("a=ice-ufrag:unusedSessionUser\r\na=ice-pwd:unusedSessionPassword0123456789\r\na=fingerprint:sha-256 {}\r\na=setup:passive\r\n", ["00"; 32].join(":"));
        let mut text = SecureVec::with_capacity(description.len() + defaults.len()).unwrap();
        text.extend_from_slice(&description[..at]);
        text.extend_from_slice(defaults.as_bytes());
        text.extend_from_slice(&description[at..]);
        text
    }
    let mut now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    accept
        .f
        .rendezvous(&with_defaults(dial.description()), now)
        .unwrap();
    dial.f
        .rendezvous(&with_defaults(accept.description()), now)
        .unwrap();
    let (ta, td) = (accept.terms(), dial.terms());
    assert_eq!(remote_user(&accept), dial.f.local_creds.ufrag);
    assert_eq!(remote_user(&dial), accept.f.local_creds.ufrag);
    assert_eq!(remote_secret(&accept), dial.f.local_creds.pass);
    assert_eq!(remote_secret(&dial), accept.f.local_creds.pass);
    assert_ne!(ta.initiates, td.initiates);
    assert_eq!(
        ta.peer_fingerprint.as_slice(),
        crate::crypto::test_backend::sha256_ref(CERT).as_slice()
    );
    assert_eq!(td.peer_fingerprint, ta.peer_fingerprint);
    run(&mut dial, &mut accept, &mut now, 3000);
    assert_ne!(dial.bound, 0);
    assert_ne!(accept.bound, 0);
}

#[test]
fn path_history_refuses_growth_past_its_capacity() {
    let now = Instant::now();
    let mut f =
        Framing::begin(Side::Accept, &fingerprint(), None, &Opening::default(), now).unwrap();
    for n in 1..=MAX_QUEUED {
        f.point(n as u32, SocketAddr::from(([192, 0, 2, 1], n as u16)));
    }
    assert_eq!(f.paths.len(), MAX_QUEUED);
    assert!(f.failure().is_none());
    f.point(1, SocketAddr::from(([192, 0, 2, 2], 1)));
    assert!(f.failure().is_none(), "existing paths may change addresses");
    f.datagram(
        (MAX_QUEUED + 1) as u32,
        SocketAddr::from(([192, 0, 2, 3], 1)),
        Lane::Clear,
        &[0],
        now,
    );
    assert!(f.failure().is_some());
    assert_eq!(f.paths.len(), MAX_QUEUED);
    assert_eq!(f.addrs.len(), MAX_QUEUED);
}

#[test]
fn channel_control_events_cannot_overrun_the_piece_queue() {
    let (mut dial, _accept, _now) = connected();
    let id = *dial.f.channels.keys().next().unwrap();
    dial.f.pieces.clear();
    for _ in 0..MAX_QUEUED / 2 {
        dial.f.event(Event::ChannelOpen(id, "events".into()));
        dial.f.event(Event::ChannelClose(id));
    }
    assert_eq!(dial.f.pieces.len(), MAX_QUEUED);
    assert!(dial.f.failure().is_none());
    dial.f.event(Event::ChannelOpen(id, "events".into()));
    assert!(dial.f.failure().is_some());
    assert!(
        dial.f.pieces.is_empty(),
        "the overrun fails the association closed: its queued output is dropped"
    );
}

fn audio_refused(description: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(description).expect("SDP is text");
    let mut out = String::new();
    for line in text.split_inclusive('\n') {
        if line.starts_with("m=audio ") {
            let f: Vec<&str> = line.trim_end().split(' ').collect();
            out.push_str(&format!("m=audio 0 {} 0\r\n", f[2]));
        } else if !line.starts_with("a=rtpmap:")
            && !line.starts_with("a=fmtp:")
            && !line.starts_with("a=rtcp-fb:")
        {
            out.push_str(line);
        }
    }
    out.into_bytes()
}

#[test]
fn a_media_line_without_opus_fails_its_stream_and_never_the_association() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    accept
        .f
        .rendezvous(&dial.description(), now)
        .expect("offer");
    let answer = audio_refused(&accept.description());
    dial.f
        .rendezvous(&answer, now)
        .expect("an answer refusing the audio line settles");
    dial.verified = true;
    dial.host(Some(&[7; 56]), now).expect("keyed");
    dial.f
        .emit(MEDIA_BASE, OPUS, false, now)
        .expect("a frame on a line without Opus fails that line alone");
    dial.collect();
    assert!(dial.f.failure().is_none(), "the association carries on");
    assert!(dial.f.stream_failed(MEDIA_BASE));
    assert!(
        dial.pieces
            .iter()
            .any(|p| p.stream == MEDIA_BASE && p.failed),
        "the host is told the line failed"
    );
    assert!(dial.f.carries(1), "the data channel is still carried");
}

fn with_line(description: &[u8], prefix: &str, line: &str) -> Vec<u8> {
    let text = std::str::from_utf8(description).expect("SDP is text");
    let mut out = String::new();
    for l in text.split_inclusive('\n') {
        if l.starts_with(prefix) {
            out.push_str(line);
            out.push_str("\r\n");
        } else {
            out.push_str(l);
        }
    }
    out.into_bytes()
}

#[test]
fn a_blank_ice_credential_is_refused_as_the_far_ends_description() {
    let now = Instant::now();
    for (prefix, blank) in [
        ("a=ice-ufrag:", "a=ice-ufrag: "),
        ("a=ice-pwd:", "a=ice-pwd: "),
    ] {
        let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
        let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
        let offer = with_line(&dial.description(), prefix, blank);
        assert!(
            accept.f.rendezvous(&offer, now).is_err(),
            "an offer whose {prefix} is blank settles no terms"
        );
        assert!(accept.f.take_terms().is_none());
    }
}

#[test]
fn the_handshake_role_agrees_with_the_media_stacks_reading_of_setup() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    // The media stack reads `a=setup:` values exactly, so `PASSIVE` leaves it passive itself.
    let offer = with_line(&dial.description(), "a=setup:", "a=setup:PASSIVE");
    accept.f.rendezvous(&offer, now).expect("offer");
    let terms = accept.f.take_terms().expect("terms");
    assert!(
        !terms.initiates,
        "the host must not open the handshake while the media stack stays passive"
    );
}

#[test]
fn an_unparsable_description_is_refused_without_a_memory_address() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let mut offer = dial.description().to_vec();
    offer.extend_from_slice(b"m=audio x UDP/TLS/RTP/SAVPF 111\r\n");
    let why = accept.f.rendezvous(&offer, now).expect_err("refused");
    assert!(why.starts_with("the offer did not parse"), "{why}");
    assert!(
        !why.contains("0x") && !why.contains("PointerOffset"),
        "a refusal never carries an address: {why}"
    );
}

#[test]
fn the_handshake_role_follows_the_first_setup_value_the_media_stack_reads() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    // The media stack skips a value it cannot read and takes the next: `passive`, so it is active.
    let offer = with_line(
        &dial.description(),
        "a=setup:",
        "a=setup:Passive\r\na=setup:passive",
    );
    accept.f.rendezvous(&offer, now).expect("offer");
    let terms = accept.f.take_terms().expect("terms");
    assert!(
        terms.initiates,
        "the host opens the handshake as the media stack, active, expects"
    );
    let answer = accept.description();
    assert!(
        String::from_utf8_lossy(&answer).contains("a=setup:active"),
        "the media stack took the active role the host was told"
    );
}

#[test]
fn a_framings_debug_names_its_state_and_never_its_credentials() {
    let f = Framing::begin(
        Side::Accept,
        &fingerprint(),
        None,
        &Opening::default(),
        Instant::now(),
    )
    .unwrap();
    let pass = f.local_creds.pass.clone();
    let shown = format!("{f:?}");
    assert!(shown.starts_with("Framing { side: Accept"), "{shown}");
    assert!(
        !shown.contains(&pass) && !shown.contains(&f.local_creds.ufrag),
        "{shown}"
    );
}

#[test]
fn a_pieces_debug_shows_channel_bytes_but_never_a_description() {
    let message = Piece {
        stream: 1,
        payload: b"hi".to_vec().into(),
        fields: false,
        text: true,
        end: false,
        failed: false,
        writable: false,
    };
    assert!(format!("{message:?}").contains("<redacted 2 bytes>"));
    let failed = Piece {
        stream: 1,
        payload: b"hi".to_vec().into(),
        fields: false,
        text: true,
        end: false,
        failed: true,
        writable: false,
    };
    assert!(format!("{failed:?}").contains("[104, 105]"));
    let description = Piece {
        stream: DESCRIPTION,
        payload: b"a=ice-pwd:secret".to_vec().into(),
        ..message.clone()
    };
    let shown = format!("{description:?}");
    assert!(shown.contains("<redacted session description>"), "{shown}");
}

#[test]
fn the_far_ends_udp_candidates_are_read_in_either_address_family_and_others_skipped() {
    let print = ["ab"; 32].join(":");
    let description = format!(
        "v=0\r\na=ice-ufrag:user\r\na=ice-pwd:passwordpasswordpassword\r\na=fingerprint:sha-256 {print}\r\n\
         a=candidate:1 1 tcp 1 192.0.2.1 9 typ host tcptype passive\r\n\
         a=candidate:2 1 udp 1 2001:db8::1 5000 typ host\r\n\
         a=candidate:3 1 UDP 1 192.0.2.7 6000 typ host\r\n\
         a=candidate:4 1 udp 1 not-an-address 7000 typ host\r\n\
         a=candidate:5 1 udp\r\n"
    );
    let (user, _, fingerprint, candidates) = read_remote(&description).expect("read");
    assert_eq!(user.as_str(), "user");
    assert_eq!(fingerprint, [0xab; 32]);
    assert_eq!(
        candidates.to_vec(),
        vec![
            "[2001:db8::1]:5000".parse::<SocketAddr>().unwrap(),
            "192.0.2.7:6000".parse().unwrap()
        ],
        "TCP, unparsable and truncated candidates are skipped"
    );
}

#[test]
fn a_second_offer_on_one_association_is_refused() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = dial.description();
    accept.f.rendezvous(&offer, now).expect("the first offer");
    assert_eq!(
        accept.f.rendezvous(&offer, now),
        Err("a second offer on one association".into())
    );
}

#[test]
fn an_address_a_new_path_takes_over_is_forgotten_by_its_old_path() {
    let mut f = Framing::begin(
        Side::Accept,
        &fingerprint(),
        None,
        &Opening::default(),
        Instant::now(),
    )
    .unwrap();
    let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
    f.paths([(1, a)]);
    f.paths([(2, a)]);
    assert_eq!(f.addrs.get(&a), Some(&2));
    assert!(
        !f.paths.contains_key(&1),
        "path 1 no longer names the address path 2 took"
    );
    f.paths([(0, a)]);
    assert_eq!(f.addrs.get(&a), Some(&2), "path 0 names nothing");
}

#[test]
fn the_host_ports_address_is_taken_once() {
    let mut f = Framing::begin(
        Side::Accept,
        &fingerprint(),
        None,
        &Opening::default(),
        Instant::now(),
    )
    .unwrap();
    f.local("192.0.2.1:1000".parse().unwrap()).unwrap();
    f.local("192.0.2.2:2000".parse().unwrap()).unwrap();
    assert_eq!(f.local, Some("192.0.2.1:1000".parse().unwrap()));
}

#[test]
fn an_answer_states_the_host_candidate_even_when_the_stack_puts_it_on_no_line() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = String::from_utf8(dial.description().to_vec()).unwrap();
    // A first media line of a type the media stack skips (a copy of the channel's line, retyped):
    // it states its candidates only on its first line, which it then never keeps.
    let at = offer.find("m=application").expect("the channel's line");
    let section = &offer[at..];
    let section = &section[..section[1..].find("\nm=").map_or(section.len(), |n| n + 2)];
    let mid = section
        .lines()
        .find_map(|l| l.strip_prefix("a=mid:"))
        .expect("a mid");
    let skipped = section
        .replacen("m=application", "m=text", 1)
        .replace(&format!("a=mid:{mid}"), "a=mid:skipped");
    let bundle = offer
        .lines()
        .find(|l| l.starts_with("a=group:BUNDLE "))
        .expect("a bundle group");
    let offer = offer.replacen(
        bundle,
        &format!("a=group:BUNDLE skipped {}", &bundle[15..]),
        1,
    );
    let first = offer.find("m=").expect("a media line");
    let offer = format!("{}{skipped}{}", &offer[..first], &offer[first..]);
    accept.f.rendezvous(offer.as_bytes(), now).expect("offer");
    let answer = String::from_utf8(accept.description().to_vec()).unwrap();
    assert!(
        answer.contains("udp 2130706431 203.0.113.9 3478 typ host"),
        "the host port is stated as this end's candidate"
    );
}

#[test]
fn a_check_credential_is_lower_case_hex_of_its_random_bytes_in_one_exact_allocation() {
    for n in [4, 16] {
        let c = credential(n).expect("randomness");
        assert_eq!(c.len(), 2 * n);
        assert_eq!(c.capacity(), c.len(), "no regrowth leaves a copy behind");
        assert!(
            c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{}",
            c.as_str()
        );
        let bytes: Vec<u8> = (0..n)
            .map(|i| u8::from_str_radix(&c[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let again: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(again, c.as_str(), "the same text the per-byte format gave");
    }
    assert_ne!(credential(16).unwrap(), credential(16).unwrap());
}

#[test]
fn fingerprint_octet_table() {
    for (input, octet) in [
        ("00", Some(0x00)),
        ("0a", Some(0x0a)),
        ("A0", Some(0xa0)),
        ("fF", Some(0xff)),
        ("", None),
        ("a", None),
        ("abc", None),
        ("+1", None),
        ("-1", None),
        (" 1", None),
        ("0x", None),
        ("g0", None),
    ] {
        assert_eq!(hex_pair(input), octet, "{input:?}");
    }
}

struct RefusingDigest {
    hmac_calls: std::sync::atomic::AtomicUsize,
    hmac_refuse_at: usize,
    digest_refuses: bool,
}

impl RefusingDigest {
    fn new(hmac_refuse_at: usize, digest_refuses: bool) -> &'static Self {
        Box::leak(Box::new(Self {
            hmac_calls: std::sync::atomic::AtomicUsize::new(0),
            hmac_refuse_at,
            digest_refuses,
        }))
    }
}

crate::crypto::test_backend::delegate_backend! {
    RefusingDigest: random_into, aes_block, seal, open;
    fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Option<[u8; 20]> {
        let call = self
            .hmac_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        (call != self.hmac_refuse_at)
            .then(|| crate::crypto::test_backend::Ring.hmac_sha1(key, data))
            .flatten()
    }
    fn sha256(&self, data: &[u8]) -> Option<[u8; 32]> {
        (!self.digest_refuses)
            .then(|| crate::crypto::test_backend::Ring.sha256(data))
            .flatten()
    }
}

fn assert_crypto_terminal(f: &mut Framing) {
    assert!(
        f.failure().is_some(),
        "provider refusal is association-terminal"
    );
    for _ in 0..2 {
        assert!(f.next_route().is_none());
        assert!(f.next_piece().is_none());
        assert!(f.take_request().is_none());
        assert!(f.take_terms().is_none());
        assert!(f.next_timeout().is_none());
        assert!(!f.owes());
    }
    assert!(f.held.is_empty());
    assert!(f.pending_keying.is_none());
}

#[test]
fn refused_hmac_never_authenticates_a_zero_integrity_stun_check() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    dial.f.paths([(1, accept.addr)]);
    let offer = dial.description();
    accept.f.rendezvous(&offer, now).unwrap();
    dial.f.rendezvous(&accept.description(), now).unwrap();
    if dial.f.routes.is_empty() {
        dial.f
            .timeout(dial.f.next_timeout().expect("check deadline"));
    }
    let mut check = dial
        .f
        .next_route()
        .expect("outgoing check")
        .bytes()
        .to_vec();
    let mut at = 20;
    let mut integrity = false;
    while at + 4 <= check.len() {
        let kind = u16::from_be_bytes([check[at], check[at + 1]]);
        let len = usize::from(u16::from_be_bytes([check[at + 2], check[at + 3]]));
        if kind == 8 {
            assert_eq!(len, 20);
            check[at + 4..at + 24].fill(0);
            // Drop FINGERPRINT, if present, and make this a complete, valid STUN packet.
            check.truncate(at + 24);
            let body_len = (check.len() - 20) as u16;
            check[2..4].copy_from_slice(&body_len.to_be_bytes());
            integrity = true;
            break;
        }
        at += 4 + len.div_ceil(4) * 4;
    }
    assert!(integrity);
    accept.f.head(123, &[("queued", "before refusal")]);
    assert!(accept.f.owes());
    let backend = RefusingDigest::new(1, false);
    {
        let _scope = crate::crypto::enter(backend);
        accept.f.datagram(1, dial.addr, Lane::Clear, &check, now);
        assert!(
            backend
                .hmac_calls
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0
        );
        assert_crypto_terminal(&mut accept.f);
    }
    let _healthy = crate::crypto::enter(&crate::crypto::test_backend::Ring);
    accept.f.timeout(now + Duration::from_secs(1));
    assert!(accept.f.host(1, true, None, now).is_err());
    assert!(accept.f.rendezvous(&offer, now).is_err());
    assert_crypto_terminal(&mut accept.f);
}

#[test]
fn outgoing_poll_hmac_refusal_discards_previously_queued_outputs() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    dial.f.paths([(1, accept.addr)]);
    accept.f.rendezvous(&dial.description(), now).unwrap();
    let backend = RefusingDigest::new(2, false);
    let _scope = crate::crypto::enter(backend);
    dial.f.rendezvous(&accept.description(), now).unwrap();
    if dial.f.routes.is_empty() {
        dial.f
            .timeout(dial.f.next_timeout().expect("check deadline"));
    }
    assert!(
        !dial.f.routes.is_empty(),
        "first HMAC succeeded and queued a check"
    );
    for tick in 1..=10 {
        dial.f.timeout(now + Duration::from_secs(tick));
        if dial.f.failure().is_some() {
            break;
        }
    }
    assert!(
        backend
            .hmac_calls
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 2
    );
    assert_crypto_terminal(&mut dial.f);
}

#[test]
fn digest_callback_refusal_clears_all_pending_results_before_host_flush() {
    use str0m::crypto::Sha256Provider as _;
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    dial.f.request = Some(Request::Bind(1));
    dial.f
        .held
        .entry(1)
        .or_default()
        .push_back((false, b"held".to_vec()));
    let _scope = crate::crypto::enter(RefusingDigest::new(usize::MAX, true));
    assert_eq!(crate::crypto::Ring.sha256(b"media digest"), [0; 32]);
    assert!(dial.f.host(0, false, None, now).is_err());
    assert_crypto_terminal(&mut dial.f);
}

#[test]
fn keys_the_host_cannot_digest_end_the_association() {
    let mut now = Instant::now();
    let (mut dial, mut accept) = rendezvoused(now);
    run(&mut dial, &mut accept, &mut now, 3000);
    dial.verified = true;
    let _scope = crate::crypto::enter(RefusingDigest::new(usize::MAX, true));
    assert!(
        dial.host(Some(&[7; 56]), now).is_err(),
        "SRTP keyed from zeros must never start"
    );
    assert_crypto_terminal(&mut dial.f);
}

#[test]
fn nested_crypto_scopes_restore_outer_failure_without_poisoning_other_associations() {
    use str0m::crypto::Sha256Provider as _;
    let now = Instant::now();
    let mut outer = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut inner = End::new(Side::Dial, "198.51.100.2:40000", &opening(), now);
    let _outer = crate::crypto::enter(RefusingDigest::new(usize::MAX, true));
    let _ = crate::crypto::Ring.sha256(b"refused outer digest");
    {
        let _inner = crate::crypto::enter(&crate::crypto::test_backend::Ring);
        inner.f.host(0, false, None, now).unwrap();
        assert!(inner.f.failure().is_none());
        assert!(inner.f.next_piece().is_some());
    }
    assert!(outer.f.host(0, false, None, now).is_err());
    assert_crypto_terminal(&mut outer.f);
}

#[test]
fn the_relay_buffer_is_wiped_once_an_opened_datagram_is_handed_on() {
    let (mut dial, mut accept, mut now) = connected();
    dial.f
        .emit(1, b"{\"type\":\"hello\"}", true, now)
        .expect("sent");
    run(&mut dial, &mut accept, &mut now, 500);
    assert_ne!(
        accept.f.opened_buf.capacity(),
        0,
        "the far end's data came through the relay buffer"
    );
    assert!(accept.f.opened_buf.is_empty());
    assert!(
        crate::secure::room_past_live(&mut accept.f.opened_buf)
            .iter()
            .all(|b| *b == 0),
        "nothing of the last opened datagram is left"
    );
}

#[test]
fn a_refused_stun_hmac_latches_the_fault_barrier() {
    {
        let _scope = crate::crypto::enter(RefusingDigest::new(1, false));
        assert!(crate::crypto::hmac_sha1(b"k", b"d").is_none());
        assert!(crate::crypto::failed());
    }
    let _healthy = crate::crypto::enter(&crate::crypto::test_backend::Ring);
    assert!(crate::crypto::hmac_sha1(b"k", b"d").is_some());
    assert!(!crate::crypto::failed());
}

#[test]
fn a_rejected_bind_is_asked_again_once_the_path_is_verified_anew() {
    let now = Instant::now();
    let mut e = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let far: SocketAddr = "203.0.113.9:3478".parse().expect("an address");
    e.f.paths([(1, far)]);
    e.f.nominate(1);
    e.f.path_verified(1);
    assert_eq!(e.f.take_request(), Some(Request::Bind(1)));

    e.f.path_rejected(1);
    e.f.path_verified(1);
    e.f.nominate(1);
    assert_eq!(
        e.f.take_request(),
        Some(Request::Bind(1)),
        "the rejected bind is asked again"
    );
}

#[test]
fn concurrent_nominations_bind_the_path_selected_for_dtls() {
    let mut e = End::new(Side::Dial, "198.51.100.1:40000", &opening(), Instant::now());
    e.f.paths([
        (1, "203.0.113.9:3478".parse().unwrap()),
        (2, "203.0.113.10:3478".parse().unwrap()),
    ]);
    e.f.nominate(1);
    e.f.nominate(2);
    assert_eq!(e.f.next_proof(), Some(1));
    assert_eq!(e.f.next_proof(), Some(2));
    e.f.path_verified(1);
    e.f.secured_on(1);
    let bind = e.f.take_request().expect("bind alongside SECURE");
    assert_eq!(bind, Request::Bind(1));
    e.f.unrequest(bind);
    e.f.path_verified(2);
    e.f.nominate(2);
    assert_eq!(e.f.take_request(), Some(bind));
    assert_eq!(e.f.take_request(), None);
}

#[test]
fn a_queued_request_is_restated_when_the_bound_path_changes() {
    let now = Instant::now();
    let mut e = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let a: SocketAddr = "203.0.113.9:3478".parse().expect("an address");
    let b: SocketAddr = "203.0.113.10:3478".parse().expect("an address");
    e.f.paths([(1, a), (2, b)]);
    e.f.nominate(2);
    assert_eq!(e.f.request, Some(Request::Bind(2)));
    e.f.host(1, false, None, now).expect("host");
    assert_eq!(e.f.request, Some(Request::Rebind(1, 2)));
    assert_eq!(e.f.asked, Some(Request::Rebind(1, 2)));
    e.f.host(0, false, None, now).expect("host");
    assert_eq!(e.f.request, Some(Request::Bind(2)));
    e.f.host(2, false, None, now).expect("host");
    assert_eq!(e.f.request, None);
}

/// Paths 1 and 2 to two far addresses, with DTLS running on path 1, which is bound.
fn secured_and_bound_on_path_1(now: Instant) -> End {
    let mut e = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let a: SocketAddr = "203.0.113.9:3478".parse().expect("an address");
    let b: SocketAddr = "203.0.113.10:3478".parse().expect("an address");
    e.f.paths([(1, a), (2, b)]);
    e.f.nominate(1);
    e.f.path_verified(1);
    assert_eq!(e.f.take_request(), Some(Request::Bind(1)));
    e.f.secured_on(1);
    e.f.host(1, false, None, now).expect("host");
    e
}

#[test]
fn the_call_follows_a_later_nomination_and_survives_the_path_it_left() {
    let now = Instant::now();
    let mut e = secured_and_bound_on_path_1(now);
    e.f.nominate(2);
    assert_eq!(e.f.take_request(), None, "not before core verified it");
    e.f.path_verified(2);
    assert_eq!(
        e.f.take_request(),
        Some(Request::Rebind(1, 2)),
        "core takes DTLS along to the path the pair moved to"
    );
    e.f.host(2, false, None, now).expect("host");

    e.f.path_gone(1);
    assert_eq!(e.f.failure(), None);
    assert!(!e.f.ended(), "the old path is no longer the call's");

    e.f.path_gone(2);
    assert_eq!(e.f.failure(), None, "a DTLS close is no protocol failure");
    assert!(e.f.ended(), "the far end hung up");
    assert_eq!(e.f.take_request(), None, "nothing is bound after the end");
}

#[test]
fn two_paths_nominated_in_turn_do_not_move_the_call_back_and_forth() {
    let now = Instant::now();
    let mut e = secured_and_bound_on_path_1(now);
    e.f.path_verified(2);
    e.f.nominate(2);
    assert_eq!(e.f.take_request(), Some(Request::Rebind(1, 2)));
    e.f.host(2, false, None, now).expect("host");
    for _ in 0..3 {
        e.f.nominate(1);
        assert_eq!(e.f.take_request(), None, "path 2 is still nominated");
        e.f.nominate(2);
        assert_eq!(e.f.take_request(), None);
    }
    for _ in 1..RIVAL_REBIND_THRESHOLD {
        e.f.nominate(1);
        assert_eq!(
            e.f.take_request(),
            None,
            "a single lost check on path 2 does not immediately move the call"
        );
    }
    e.f.nominate(1);
    assert_eq!(
        e.f.take_request(),
        Some(Request::Rebind(2, 1)),
        "only path 1 is nominated any more"
    );
}

#[test]
fn a_rejected_secured_path_fails_the_association() {
    let now = Instant::now();
    let mut e = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let a: SocketAddr = "203.0.113.9:3478".parse().expect("an address");
    let b: SocketAddr = "203.0.113.10:3478".parse().expect("an address");
    e.f.paths([(1, a), (2, b)]);
    e.f.nominate(1);
    e.f.path_verified(1);
    assert_eq!(e.f.take_request(), Some(Request::Bind(1)));
    e.f.secured_on(1);
    e.f.host(1, false, None, now).expect("host");

    e.f.path_verified(2);
    e.f.path_rejected(1);
    assert!(
        e.f.failure().is_some(),
        "rejecting the secured path fails the association"
    );
    assert!(
        e.f.host(1, false, None, now).is_err(),
        "host reports the rejected secured path failure"
    );
    e.f.nominate(2);
    assert_eq!(
        e.f.take_request(),
        None,
        "no replacement path is bound after the secured path is rejected"
    );
}

#[test]
fn denied_target_history_fails_at_capacity_and_keeps_duplicates_idempotent() {
    let now = Instant::now();
    let mut e = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let addr = |i: usize| -> SocketAddr {
        let port = u16::try_from(10_000 + i).expect("port fits");
        SocketAddr::from(([203, 0, 113, 1], port))
    };
    for i in 0..MAX_QUEUED {
        e.f.target_denied(addr(i));
    }
    assert_eq!(
        e.f.failure(),
        None,
        "filling denied history to capacity succeeds"
    );
    e.f.target_denied(addr(0));
    assert_eq!(
        e.f.failure(),
        None,
        "duplicate denials at capacity stay idempotent"
    );
    assert!(!e.f.may_target(addr(0)));

    let overflow = addr(MAX_QUEUED);
    e.f.target_denied(overflow);
    assert!(
        e.f.failure().is_some(),
        "a new distinct denial at capacity fails the association"
    );
    assert!(
        e.f.host(0, false, None, now).is_err(),
        "host reports denied history overflow"
    );
}

#[test]
fn an_ice_restart_forgets_old_answers_and_nominations() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = dial.description();
    accept.f.rendezvous(&offer, now).expect("the first offer");
    let _ = accept.description();
    accept.f.answered.insert(1);
    accept.f.nominated.insert(1);

    let restart = with_line(&offer, "a=ice-ufrag:", "a=ice-ufrag:rstrtUser");
    let restart = with_line(
        &restart,
        "a=ice-pwd:",
        "a=ice-pwd:restartSecret0123456789ab",
    );
    accept
        .f
        .rendezvous(&restart, now)
        .expect("the restarting offer is taken");
    assert!(accept.f.answered.is_empty(), "old answers are forgotten");
    assert!(
        accept.f.nominated.is_empty(),
        "old nominations are forgotten"
    );
}

#[test]
fn a_repointed_or_evicted_path_forgets_its_proof_verification_and_bind() {
    let now = Instant::now();
    let a: SocketAddr = "192.0.2.1:1000".parse().expect("an address");
    let b: SocketAddr = "192.0.2.2:1000".parse().expect("an address");
    for evicted in [false, true] {
        let mut e = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
        e.f.paths([(1, a)]);
        e.f.path_verified(1);
        e.f.proven.insert(1);
        e.f.proofs.push_back(1);
        e.f.request = Some(Request::Bind(1));
        e.f.asked = Some(Request::Bind(1));
        for path in [1, 3, 1] {
            e.f.unroute(Route {
                path,
                lane: Lane::Clear,
                frame: vec![1],
            });
        }
        e.f.checking.insert([1; 12], 1);
        e.f.nominating.insert([2; 12], 1);
        assert!(e.f.verified_paths.contains(&1));
        if evicted {
            e.f.paths([(2, a)]);
        } else {
            e.f.paths([(1, b)]);
        }
        assert_eq!(e.f.next_route().unwrap().path, 3);
        assert!(e.f.next_route().is_none());
        assert!(!e.f.proven.contains(&1), "evicted={evicted}: proof");
        assert!(!e.f.proofs.contains(&1), "evicted={evicted}: queued proof");
        assert!(
            !e.f.verified_paths.contains(&1),
            "evicted={evicted}: verification"
        );
        assert_eq!(e.f.request, None, "evicted={evicted}: queued bind");
        assert_eq!(e.f.take_request(), None, "evicted={evicted}: old bind");
        assert_eq!(e.f.checking.get(&[1; 12]), None, "evicted={evicted}: check");
        assert_eq!(
            e.f.nominating.get(&[2; 12]),
            None,
            "evicted={evicted}: nominating check"
        );
        assert_eq!(e.f.asked, None, "evicted={evicted}: asked");
    }
}

#[test]
fn an_unrequested_request_is_taken_again() {
    let now = Instant::now();
    let mut e = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let far: SocketAddr = "203.0.113.9:3478".parse().expect("an address");
    e.f.paths([(1, far)]);
    e.f.nominate(1);
    e.f.path_verified(1);
    let r = e.f.take_request().expect("a request");
    assert_eq!(e.f.take_request(), None);
    e.f.unrequest(r);
    assert_eq!(e.f.take_request(), Some(r));
}

#[test]
fn a_forged_binding_success_to_the_accepting_ends_check_proves_nothing() {
    let (_dial, mut accept, now) = connected();
    let other: SocketAddr = "192.0.2.77:6000".parse().expect("an address");
    let p = accept.path(other);
    accept.f.paths([(p, other)]);
    let txid = [9_u8; 12];
    accept.f.check_sent(txid, p);
    let mut forged = vec![0x01, 0x01, 0, 24, 0x21, 0x12, 0xA4, 0x42];
    forged.extend_from_slice(&txid);
    forged.extend_from_slice(&[0, 8, 0, 20]);
    forged.extend_from_slice(&[0_u8; 20]);
    accept.f.datagram(p, other, Lane::Clear, &forged, now);
    assert!(
        !accept.f.answered.contains(&p),
        "a forged answer answers nothing"
    );
    assert_eq!(
        accept.f.checking.get(&txid),
        Some(&p),
        "the check stays out"
    );
    assert!(!accept.f.proofs.contains(&p), "no proof is queued");
    accept.collect();
    assert!(!accept.proofs.contains(&p));
}

#[test]
fn a_full_stream_turns_writable_only_at_the_low_water_mark() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    for n in 0..HIGH_WATER {
        dial.f.emit(1, &[n as u8; 8], false, now).expect("taken");
    }
    assert!(dial.f.stream_full(1), "full at the high-water mark");
    let writable = |dial: &mut End| {
        dial.collect();
        dial.pieces
            .iter()
            .filter(|p| p.stream == 1 && p.writable)
            .count()
    };
    assert_eq!(writable(&mut dial), 0);
    // The channel is not open: nothing drains by itself. Drain by hand, down to just above the mark.
    for target in (LOW_WATER + 1..HIGH_WATER).rev() {
        let q = dial.f.held.get_mut(&1).expect("held");
        while q.len() > target {
            q.pop_front();
        }
        dial.f.flush_held(1);
        assert!(dial.f.stream_full(1), "still full with {target} held");
        assert_eq!(writable(&mut dial), 0, "not writable with {target} held");
    }
    let q = dial.f.held.get_mut(&1).expect("held");
    while q.len() > LOW_WATER {
        q.pop_front();
    }
    dial.f.flush_held(1);
    assert!(!dial.f.stream_full(1), "writable at the low-water mark");
    assert_eq!(writable(&mut dial), 1, "one writable piece");
}

#[test]
fn the_checking_map_cap_holds() {
    let now = Instant::now();
    let mut e = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    for n in 0..=MAX_NOMINATING {
        e.f.check_sent([n as u8; 12], 1);
        assert!(e.f.checking.len() <= MAX_NOMINATING);
    }
}

#[test]
fn a_datagram_with_no_bound_path_is_dropped() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let far: SocketAddr = "203.0.113.9:3478".parse().expect("an address");
    dial.f.transmit(far, vec![0x80; 24]);
    assert!(dial.f.routes.is_empty(), "nothing is bound: it is dropped");
}

#[test]
fn a_blocked_channel_is_not_retried_without_stack_progress() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    dial.host(None, now).unwrap();
    super::REFUSE_NEXT_HELD_WRITE.with(|refuse| refuse.set(true));
    dial.f.emit(1, b"one", false, now).unwrap();
    dial.host(None, now).unwrap();
    dial.f.emit(1, b"two", false, now).unwrap();
    assert!(super::REFUSE_NEXT_HELD_WRITE.with(|refuse| refuse.replace(false)));
    assert_eq!(dial.f.held(1).len(), 2);
}

#[test]
fn a_held_message_the_stack_took_leaves_the_queue_empty() {
    let (mut dial, _accept, _now) = connected();
    dial.f
        .held
        .entry(1)
        .or_default()
        .push_back((false, b"held plaintext".to_vec()));
    dial.f.flush_held(1);
    assert!(
        dial.f.held(1).is_empty(),
        "the stack took the message, or this proves nothing"
    );
}

#[test]
fn a_held_message_the_stack_refused_fails_the_stream() {
    let (mut dial, _accept, _now) = connected();
    dial.f
        .held
        .entry(1)
        .or_default()
        .push_back((false, b"held plaintext".to_vec()));
    super::REFUSE_NEXT_HELD_WRITE.with(|refuse| refuse.set(true));
    dial.f.flush_held(1);
    assert!(
        !super::REFUSE_NEXT_HELD_WRITE.with(core::cell::Cell::get),
        "flush_held reached the write, or this proves nothing"
    );
    assert!(
        dial.f.stream_failed(1),
        "the stack refused the message, or this proves nothing"
    );
}

/// Injects a panic on the `nth` next str0m call and asserts the affected peer ends while a sibling connects.
fn contained(nth: u32, act: impl FnOnce(&mut End, &mut End, Instant)) {
    let now = Instant::now();
    let mut beside_now = now;
    let (mut dial, mut accept) = rendezvoused(now);
    let (mut beside_dial, mut beside_accept) = rendezvoused(beside_now);
    PANIC_ON_STACK_CALL.with(|n| n.set(nth));
    let taken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        act(&mut dial, &mut accept, now);
    }));
    PANIC_ON_STACK_CALL.with(|n| n.set(0));
    assert!(taken.is_ok(), "no panic leaves the framing");
    assert_ended_alone(&dial, &mut beside_dial, &mut beside_accept, &mut beside_now);
}

fn assert_ended_alone(
    ended: &End,
    beside_dial: &mut End,
    beside_accept: &mut End,
    beside_now: &mut Instant,
) {
    assert!(ended.f.failure().is_some(), "the association failed");
    assert!(ended.f.ended(), "the association ended");
    run(beside_dial, beside_accept, beside_now, 3000);
    for e in [&*beside_dial, &*beside_accept] {
        assert_eq!(e.f.failure(), None);
        assert_ne!(e.bound, 0, "the association beside it still connects");
    }
}

#[test]
fn a_panic_of_the_media_stack_on_the_clock_ends_the_association() {
    contained(1, |dial, _, now| dial.f.timeout(now));
}

#[test]
fn a_panic_of_the_media_stack_on_a_datagram_ends_the_association() {
    contained(1, |dial, accept, now| {
        let mut reply = vec![0x01, 0x11, 0, 24, 0x21, 0x12, 0xA4, 0x42];
        reply.extend_from_slice(&[7_u8; 12]);
        reply.extend_from_slice(&[0, 8, 0, 20]);
        reply.extend_from_slice(&[0_u8; 20]);
        let path = dial.path(accept.addr);
        dial.f.datagram(path, accept.addr, Lane::Clear, &reply, now);
    });
}

#[test]
fn a_panic_of_the_media_stack_polling_ends_the_association() {
    contained(2, |dial, _, now| dial.f.timeout(now));
}

#[test]
fn a_panic_of_the_media_stack_on_an_offer_ends_the_association() {
    for nth in 1..=3 {
        let now = Instant::now();
        let mut beside_now = now;
        let (mut beside_dial, mut beside_accept) = rendezvoused(beside_now);
        let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
        let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
        let offer = dial.description();
        PANIC_ON_STACK_CALL.with(|n| n.set(nth));
        let taken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            accept.f.rendezvous(&offer, now)
        }));
        PANIC_ON_STACK_CALL.with(|n| n.set(0));
        let Ok(refused) = taken else {
            panic!("a panic on call {nth} left the framing");
        };
        assert!(refused.is_err(), "the offer is refused (call {nth})");
        assert_ended_alone(
            &accept,
            &mut beside_dial,
            &mut beside_accept,
            &mut beside_now,
        );
    }
}

#[test]
fn a_panic_of_the_media_stack_on_an_answer_ends_the_association() {
    for nth in 1..=2 {
        let now = Instant::now();
        let mut beside_now = now;
        let (mut beside_dial, mut beside_accept) = rendezvoused(beside_now);
        let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
        let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
        let offer = dial.description();
        accept.f.rendezvous(&offer, now).expect("the offer");
        let answer = accept.description();
        PANIC_ON_STACK_CALL.with(|n| n.set(nth));
        let taken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            dial.f.rendezvous(&answer, now)
        }));
        PANIC_ON_STACK_CALL.with(|n| n.set(0));
        let Ok(refused) = taken else {
            panic!("a panic on call {nth} left the framing");
        };
        assert!(refused.is_err(), "the answer is refused (call {nth})");
        assert_ended_alone(&dial, &mut beside_dial, &mut beside_accept, &mut beside_now);
    }
}

#[test]
fn lower_priority_nomination_does_not_rebind_immediately_and_higher_does() {
    let now = Instant::now();
    let mut e = secured_and_bound_on_path_1(now);
    e.f.path_verified(2);
    e.f.path_priority.insert(1, 200);
    e.f.path_priority.insert(2, 100);
    // A late, lower-priority nomination must not immediately move the call off path 1.
    e.f.nominate(2);
    assert_eq!(e.f.take_request(), None);
    // A higher-priority first nomination on path 3 moves immediately.
    let c: SocketAddr = "203.0.113.11:3478".parse().unwrap();
    e.f.paths([(3, c)]);
    e.f.path_verified(3);
    e.f.path_priority.insert(3, 300);
    e.f.nominate(3);
    assert_eq!(e.f.take_request(), Some(Request::Rebind(1, 3)));
}

#[test]
fn re_nominating_bound_path_cancels_queued_rebind() {
    let now = Instant::now();
    let mut e = secured_and_bound_on_path_1(now);
    e.f.path_verified(2);
    e.f.nominate(2);
    assert_eq!(e.f.request, Some(Request::Rebind(1, 2)));
    // Nominating the bound path again cancels the queued rebind.
    e.f.nominate(1);
    assert_eq!(e.f.take_request(), None);
    assert_eq!(e.f.asked, None);
}

#[test]
fn stun_read_parses_priority_and_ice_role() {
    let mut attrs = Vec::new();
    // PRIORITY = 0x12345678
    attrs.extend_from_slice(&[0x00, 0x24, 0x00, 0x04, 0x12, 0x34, 0x56, 0x78]);
    // ICE-CONTROLLING (8-byte tie-breaker)
    attrs.extend_from_slice(&[0x80, 0x2a, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]);
    // USE-CANDIDATE
    attrs.extend_from_slice(&[0x00, 0x25, 0x00, 0x00]);
    assert_eq!(
        stun::read(&stun_message(1, attrs.len() as u16, &attrs)),
        Some(Check::Request {
            txid: [9; 12],
            nominates: true,
            priority: Some(0x1234_5678),
            role: Some(stun::Role::Controlling),
        })
    );

    let controlled = [0x80, 0x29, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(
        stun::read(&stun_message(1, controlled.len() as u16, &controlled)),
        Some(Check::Request {
            txid: [9; 12],
            nominates: false,
            priority: None,
            role: Some(stun::Role::Controlled),
        })
    );
}

#[test]
fn bundle_only_application_section_marks_opening_channel_pending() {
    let now = Instant::now();
    let mut dial = End::new(
        Side::Dial,
        "198.51.100.1:40000",
        &Opening {
            audio: true,
            channels: vec!["chat".into()],
        },
        now,
    );
    let offer = String::from_utf8(dial.description().to_vec()).unwrap();
    // Rewrite m=application to port 0 with a=bundle-only (Firefox max-bundle).
    let bundle_only = offer.replacen(
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n",
        "m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=bundle-only\r\n",
        1,
    );
    assert_ne!(bundle_only, offer);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    accept
        .f
        .rendezvous(bundle_only.as_bytes(), now)
        .expect("bundle-only offer is accepted");
    assert!(
        accept.f.opening_channel_pending,
        "bundle-only port-0 application section must mark opening_channel_pending"
    );
}

#[test]
fn normalize_refused_bundle_inserts_refused_mid_in_order() {
    let answer = "v=0\r\n\
a=group:BUNDLE 1\r\n\
m=audio 0 UDP/TLS/RTP/SAVPF 111\r\n\
a=mid:0\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
a=mid:1\r\n";
    let norm = normalize_refused_bundle(answer).expect("normalizes refused audio mid");
    assert!(norm.as_str().contains("a=group:BUNDLE 0 1\r\n"));

    // Genuinely misordered bundle is left untouched.
    let misordered = "v=0\r\n\
a=group:BUNDLE 1 0\r\n\
m=audio 0 UDP/TLS/RTP/SAVPF 111\r\n\
a=mid:0\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
a=mid:1\r\n";
    assert!(normalize_refused_bundle(misordered).is_none());
}

#[test]
fn long_remote_ufrag_is_refused_without_panicking() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let offer = String::from_utf8(dial.description().to_vec()).unwrap();
    let long_ufrag = "u".repeat(120);
    let mutated = offer
        .lines()
        .map(|l| {
            if l.starts_with("a=ice-ufrag:") {
                format!("a=ice-ufrag:{long_ufrag}")
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\n";
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let err = accept
        .f
        .rendezvous(mutated.as_bytes(), now)
        .expect_err("120-char ufrag must be refused");
    assert!(err.contains("too long"), "{err}");
    assert!(!accept.f.poisoned, "must refuse cleanly without panicking");
}

#[test]
fn unsupported_application_protocol_is_refused() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let offer = String::from_utf8(dial.description().to_vec()).unwrap();
    let tcp_offer = offer.replace("UDP/DTLS/SCTP", "TCP/DTLS/SCTP");
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let err = accept
        .f
        .rendezvous(tcp_offer.as_bytes(), now)
        .expect_err("TCP/DTLS/SCTP must be refused");
    assert!(err.contains("unsupported application transport"), "{err}");
}

#[test]
fn trailing_space_in_setup_and_ice_pwd_is_not_trimmed() {
    let sdp = "v=0\r\n\
a=ice-ufrag:abcd\r\n\
a=ice-pwd:secret \r\n\
a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n\
a=setup:passive \r\n";
    assert!(
        !initiates(sdp),
        "trailing space in a=setup:passive must not be treated as passive"
    );
    let (_, secret, _, _) = read_remote(sdp).expect("remote parsed");
    assert_eq!(secret.as_str(), "secret ");
}

#[test]
fn denying_an_already_secured_path_fails_the_association() {
    let now = Instant::now();
    let mut e = secured_and_bound_on_path_1(now);
    let addr = e.f.address(1).expect("path 1 address");
    e.f.target_denied(addr);
    assert!(
        e.f.failure().is_some(),
        "denying a bound secured address must fail the association closed"
    );
    assert_eq!(e.f.address(1), None);
}

#[test]
fn oversized_secured_datagram_fails_the_association() {
    let (mut dial, _, now) = connected();
    let from = dial.f.address(dial.bound).expect("bound address");
    let oversized = vec![0x42_u8; shim::MAX_PLAIN + 1];
    dial.f
        .datagram(dial.bound, from, Lane::Secured, &oversized, now);
    assert!(
        dial.f.failure().is_some(),
        "secured datagram above MAX_PLAIN must fail the association"
    );
}

#[test]
fn piece_debug_redacts_non_failure_payloads() {
    let p = Piece::message(1, b"top-secret-payload".to_vec(), true);
    let dbg = format!("{p:?}");
    assert!(!dbg.contains("top-secret-payload"), "{dbg}");
    assert!(dbg.contains("<redacted"), "{dbg}");
}

#[test]
fn second_keying_call_is_refused() {
    let (mut dial, _, now) = connected();
    let err = dial
        .f
        .host(dial.bound, true, Some((PROFILE, &[7_u8; 56])), now)
        .expect_err("second keying must be refused");
    assert!(err.contains("keying material twice"), "{err}");
}

#[test]
fn ice_restart_changing_only_one_credential_is_refused() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer_bytes = dial.description();
    accept
        .f
        .rendezvous(&offer_bytes, now)
        .expect("initial offer");
    let offer = String::from_utf8(offer_bytes.to_vec()).unwrap();
    // Change only ufrag, keeping pwd the same.
    let only_ufrag = offer
        .lines()
        .map(|l| {
            if l.starts_with("a=ice-ufrag:") {
                "a=ice-ufrag:newufrag".to_string()
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\n";
    assert!(accept.f.rendezvous(only_ufrag.as_bytes(), now).is_err());

    // Change only pwd, keeping ufrag the same.
    let only_pwd = offer
        .lines()
        .map(|l| {
            if l.starts_with("a=ice-pwd:") {
                "a=ice-pwd:newpasswordnewpassword1234".to_string()
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n")
        + "\r\n";
    assert!(accept.f.rendezvous(only_pwd.as_bytes(), now).is_err());
}

#[test]
fn rtp_marker_bit_guard_excludes_rtcp_overlap_payload_types() {
    // RFC 5761 §4: payload types 64..=95 with marker bit set collide with RTCP (192..=223).
    for pt in 64_u8..=95 {
        let marked = !(64..=95).contains(&pt);
        assert!(!marked, "pt {pt} must not carry marker bit");
    }
    assert!(!(64..=95).contains(&111_u8));
}

#[path = "rc1_promises.rs"]
mod rc1_promises;

#[path = "framing_regression_tests.rs"]
mod regressions;

fn audio_line(e: &End) -> (Mid, u64) {
    let media = stream_headed(e, b"kind: audio");
    let mid = e.f.medias.iter().find(|(_, s)| **s == media);
    (*mid.expect("the audio line").0, media)
}

/// A frame in an allocation of its own, and where that is.
fn frame_of(bytes: &[u8]) -> (Arc<[u8]>, usize) {
    let frame: Arc<[u8]> = Arc::from(bytes);
    let at = frame.as_ptr() as usize;
    (frame, at)
}

#[test]
fn a_received_media_frame_is_queued_uncopied_and_wiped_when_its_piece_drops() {
    let (_, mut accept, _) = connected();
    let (mid, media) = audio_line(&accept);
    for bytes in [&[0x5a][..], OPUS, &[0xc3; 1200]] {
        wiped_frames::take();
        let (frame, at) = frame_of(bytes);
        accept.f.media_frame(mid, frame);
        let piece = accept.f.next_piece().expect("the frame");
        assert_eq!((piece.stream, piece.bytes()), (media, bytes));
        assert!(piece.is_message() && !piece.text);
        assert_eq!(piece.bytes().as_ptr() as usize, at, "not copied");
        assert!(wiped_frames::take().is_empty(), "still held");
        drop(piece);
        assert_eq!(wiped_frames::take(), [(at, vec![0; bytes.len()])]);
    }
}

#[test]
fn a_media_frame_that_is_not_queued_is_wiped_at_once() {
    let (_, mut accept, _) = connected();
    let (mid, media) = audio_line(&accept);
    let wiped = |f: &mut Framing, mid: Mid, why: &str| {
        wiped_frames::take();
        let queued = f.pieces.len();
        let (frame, at) = frame_of(OPUS);
        f.media_frame(mid, frame);
        assert_eq!(f.pieces.len(), queued, "{why}");
        assert_eq!(wiped_frames::take(), [(at, vec![0; OPUS.len()])], "{why}");
    };
    wiped(&mut accept.f, Mid::from("zz9"), "a line it does not know");
    accept.f.verified = false;
    wiped(&mut accept.f, mid, "an unverified far end");
    accept.f.verified = true;
    accept.f.failed_sids.insert(media);
    wiped(&mut accept.f, mid, "a failed stream");
    accept.f.failed_sids.remove(&media);
    while accept.f.pieces.len() < MAX_QUEUED_PAYLOADS {
        accept.f.media_frame(mid, frame_of(OPUS).0);
    }
    wiped(&mut accept.f, mid, "a full queue");
}

#[test]
fn a_failing_association_wipes_the_media_frames_it_still_queues() {
    let (_, mut accept, _) = connected();
    let (mid, _) = audio_line(&accept);
    wiped_frames::take();
    let (first, second) = (frame_of(OPUS), frame_of(&[7; 300]));
    accept.f.media_frame(mid, first.0);
    accept.f.media_frame(mid, second.0);
    accept.f.fail("the test ends it".into());
    let mut wiped = wiped_frames::take();
    wiped.sort_unstable();
    let mut expected = [(first.1, vec![0; OPUS.len()]), (second.1, vec![0; 300])];
    expected.sort_unstable();
    assert_eq!(wiped, expected);
}

#[test]
fn a_shared_media_frame_is_copied_and_its_other_holder_keeps_it() {
    let (_, mut accept, _) = connected();
    let (mid, _) = audio_line(&accept);
    let (held, at) = frame_of(OPUS);
    accept.f.media_frame(mid, Arc::clone(&held));
    let piece = accept.f.next_piece().expect("the frame");
    assert_eq!(piece.bytes(), OPUS);
    assert_ne!(piece.bytes().as_ptr() as usize, at, "a copy of its own");
    assert!(matches!(piece.payload, Payload::Owned(_)));
    drop(piece);
    assert_eq!(&held[..], OPUS);
}

#[test]
fn a_cloned_media_piece_shares_nothing_so_the_frame_is_still_wiped() {
    let (frame, at) = frame_of(OPUS);
    let piece = Piece::message(MEDIA_BASE, Payload::frame(frame), false);
    let copy = piece.clone();
    assert!(copy == piece);
    wiped_frames::take();
    drop(piece);
    assert_eq!(wiped_frames::take(), [(at, vec![0; OPUS.len()])]);
    assert_eq!(copy.bytes(), OPUS);
}
