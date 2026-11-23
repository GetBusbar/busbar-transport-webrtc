// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The session against core's side of IF §8.7: what `begin`, `event`, `timer` and `emit` answer, read back as
//! the records core reads. The writer is an owned `Reply`, so no host is needed; the media stack runs on the
//! unit tests' crypto module.

use busbar_plugin_abi::types::{Bytes, Status, Str};

use super::*;

const FINGERPRINT: &str =
    "sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";
const FINGERPRINT_BYTES: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
];
const OTHER_FINGERPRINT: &str =
    "sha-256 FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00";

/// One record read back: its tag and body.
type Rec = (u16, Vec<u8>);

fn records(out: &Reply) -> Vec<Rec> {
    Records::new(out.as_bytes())
        .map(|r| {
            let r = r.expect("well framed");
            (r.tag, r.body.to_vec())
        })
        .collect()
}

fn tags(out: &Reply) -> Vec<u16> {
    records(out).into_iter().map(|(t, _)| t).collect()
}

fn find(out: &Reply, wanted: u16) -> Vec<Rec> {
    records(out)
        .into_iter()
        .filter(|(t, _)| *t == wanted)
        .collect()
}

/// A dialling session's opening: PAIR* of `media` and `channel`.
fn head(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut w = Reply::new();
    for (n, v) in pairs {
        w.put_pair(generic::PAIR, n, v.as_bytes()).expect("fits");
    }
    w.as_bytes().to_vec()
}

fn conn<'a>(flags: u32, head: &'a [u8], fingerprint: &'a str, local: &'a str) -> ConnInfo<'a> {
    ConnInfo {
        role: tp::ROLE_DATAGRAM,
        flags,
        alpn: Str::new(""),
        sni: Str::new(""),
        peer: Str::new(""),
        local: Str::new(local),
        tls_peer_cert: Bytes::new(&[]),
        leftover: Bytes::new(&[]),
        head: Bytes::new(head),
        local_fingerprint: Str::new(fingerprint),
        mono_ns: 1,
    }
}

fn accept_at(local: &str, fingerprint: &str) -> (Session, Reply) {
    let mut out = Reply::new();
    let s = Session::begin(
        &conn(tp::CONN_ACCEPT, &[], fingerprint, local),
        Instant::now(),
        1_000,
        &mut out,
    )
    .expect("an accepting session begins");
    (s, out)
}

fn dial_at(local: &str, fingerprint: &str) -> (Session, Reply) {
    let opening = head(&[("media", "audio"), ("channel", "chat")]);
    let mut out = Reply::new();
    let s = Session::begin(
        &conn(tp::CONN_DIAL, &opening, fingerprint, local),
        Instant::now(),
        1_000,
        &mut out,
    )
    .expect("a dialling session begins");
    (s, out)
}

/// The four texts of an ICE_TERMS record, and its flags.
fn terms(rec: &Rec) -> (u32, Vec<String>) {
    let whole = {
        let mut w = Reply::new();
        w.put(tag::ICE_TERMS, &rec.1).expect("fits");
        w
    };
    let first = Records::new(whole.as_bytes()).next_rec().unwrap().unwrap();
    let (pod, tail) = first
        .pod_tail::<tp::IceTermsRec>()
        .expect("an ICE_TERMS body");
    let texts = Records::new(tail)
        .map(|t| {
            let t = t.expect("framed");
            assert_eq!(t.tag, generic::TEXT);
            t.text().expect("text").to_string()
        })
        .collect();
    (pod.flags, texts)
}

fn text_of(rec: &Rec) -> String {
    String::from_utf8(rec.1.clone()).expect("text")
}

fn event_path(path: u32, flags: u32, addr: &str) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod_tail(
        tag::EVENT_PATH,
        &tp::PathRec { path, flags },
        addr.as_bytes(),
    )
    .expect("fits");
    w.as_bytes().to_vec()
}

fn event_text(text: &str) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_text(generic::TEXT, text).expect("fits");
    w.as_bytes().to_vec()
}

fn is_refused(r: Result<Session, Fail>, code: u32) -> bool {
    matches!(r, Err(f) if f.status() == Status::REFUSED && f.code() == code)
}

#[test]
fn an_accepting_session_begins_with_its_local_ice_terms_and_nothing_else_to_say() {
    let (_, out) = accept_at("127.0.0.1:50000", FINGERPRINT);
    let all = records(&out);
    assert_eq!(all[0].0, tag::ICE_TERMS, "the terms lead the answer");
    let (flags, texts) = terms(&all[0]);
    assert_eq!(flags, 0, "a lite accepting end is not controlling");
    assert_eq!(texts.len(), 4);
    assert!(
        !texts[0].is_empty() && !texts[1].is_empty(),
        "local user and secret"
    );
    assert!(
        texts[2].is_empty() && texts[3].is_empty(),
        "the far end is unknown yet"
    );
    assert!(
        find(&out, tag::RENDEZVOUS).is_empty(),
        "an accepting end answers an offer, it makes none"
    );
    assert!(
        tags(&out)
            .iter()
            .all(|t| matches!(*t, tag::ICE_TERMS | tag::WAKE_AT)),
        "{:?}",
        tags(&out)
    );
}

#[test]
fn a_dialling_session_offers_with_core_s_fingerprint_and_holds_its_streams_for_a_later_answer() {
    let (mut dial, out) = dial_at("198.51.100.1:40000", FINGERPRINT);
    let all = records(&out);
    assert_eq!(all[0].0, tag::ICE_TERMS);
    let (flags, texts) = terms(&all[0]);
    assert_eq!(flags, tp::ICE_CONTROLLING, "a dialling end controls");
    assert!(texts[2].is_empty() && texts[3].is_empty());
    let offer = text_of(&find(&out, tag::RENDEZVOUS)[0]);
    let stated: Vec<&str> = offer
        .lines()
        .filter(|l| l.starts_with("a=fingerprint:"))
        .collect();
    assert!(!stated.is_empty());
    assert!(
        stated
            .iter()
            .all(|l| l.trim_end() == format!("a=fingerprint:{FINGERPRINT}")),
        "every fingerprint line is core's: {stated:?}"
    );
    assert!(
        offer.contains("m=audio") && offer.contains("m=application"),
        "{offer}"
    );
    // The host port is this end's one candidate. `Framing::local` hands it to the media stack, whose
    // offer states it on its first bundled line under the foundation it computes (an opaque token,
    // RFC 8839 §5.1), so `with_candidate` adds no second line: every other field is exact. Its priority is
    // the stack's too: type preference 126 (host), local preference 65534 (str0m's
    // `default_local_preference`: the first IPv4 host candidate; 65535 is the first IPv6 one), component 1.
    let candidates: Vec<Vec<&str>> = offer
        .lines()
        .filter_map(|l| l.trim_end().strip_prefix("a=candidate:"))
        .map(|v| v.split_whitespace().collect())
        .collect();
    assert_eq!(candidates.len(), 1, "one candidate line: {offer}");
    let c = &candidates[0];
    assert!(
        c.len() >= 8
            && !c[0].is_empty()
            && c[0]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'),
        "{c:?}"
    );
    assert_eq!(
        c[1..8],
        [
            "1",
            "udp",
            "2130706175",
            "198.51.100.1",
            "40000",
            "typ",
            "host"
        ],
        "{offer}"
    );
    assert!(
        find(&out, tag::STREAM_HEAD).is_empty(),
        "no stream record rides the begin answer"
    );

    let mut next = Reply::new();
    dial.timer(2_000, &mut next).expect("timer");
    let heads = find(&next, tag::STREAM_HEAD);
    assert!(
        !heads.is_empty(),
        "the held stream heads follow: {:?}",
        tags(&next)
    );
    let first = Records::new(next.as_bytes())
        .find_map(|r| r.ok().filter(|r| r.tag == tag::STREAM_HEAD))
        .expect("a head");
    let (rec, tail) = first.pod_tail::<tp::StreamHead>().expect("a head record");
    assert_eq!(
        rec.stream,
        crate::framing::MEDIA_BASE,
        "the audio line is the first media stream"
    );
    let pairs: Vec<(String, String)> = Records::new(tail)
        .map(|p| {
            let (n, v) = p.unwrap().pair().expect("a pair");
            (n.to_string(), String::from_utf8(v.to_vec()).unwrap())
        })
        .collect();
    assert!(
        pairs.contains(&("kind".into(), "audio".into())),
        "{pairs:?}"
    );
    assert!(
        pairs.contains(&("codec".into(), "opus".into())),
        "{pairs:?}"
    );
}

#[test]
fn a_session_core_cannot_use_is_refused_naming_why() {
    let opening = head(&[("channel", "chat")]);
    let mut out = Reply::new();
    let mut run = |c: ConnInfo<'_>| Session::begin(&c, Instant::now(), 1, &mut out);

    let mut stream_role = conn(tp::CONN_ACCEPT, &[], FINGERPRINT, "127.0.0.1:1");
    stream_role.role = tp::ROLE_SERVER;
    assert!(
        is_refused(run(stream_role), refused::R_UNSUPPORTED),
        "a datagram framer only"
    );
    assert!(is_refused(
        run(conn(0, &[], FINGERPRINT, "127.0.0.1:1")),
        refused::R_INVALID
    ));
    assert!(is_refused(
        run(conn(
            tp::CONN_ACCEPT | tp::CONN_DIAL,
            &opening,
            FINGERPRINT,
            "127.0.0.1:1"
        )),
        refused::R_INVALID
    ));
    assert!(is_refused(
        run(conn(tp::CONN_ACCEPT, &[], "", "127.0.0.1:1")),
        refused::R_CONFIG
    ));
    assert!(is_refused(
        run(conn(tp::CONN_ACCEPT, &[], FINGERPRINT, "nowhere")),
        refused::R_INVALID
    ));
    assert!(is_refused(
        run(conn(tp::CONN_DIAL, &[], FINGERPRINT, "127.0.0.1:1")),
        refused::R_CONFIG
    ));
    let video = head(&[("media", "video")]);
    assert!(is_refused(
        run(conn(tp::CONN_DIAL, &video, FINGERPRINT, "127.0.0.1:1")),
        refused::R_UNSUPPORTED
    ));
    let unnamed = head(&[("channel", "")]);
    assert!(is_refused(
        run(conn(tp::CONN_DIAL, &unnamed, FINGERPRINT, "127.0.0.1:1")),
        refused::R_CONFIG
    ));
}

/// The far end's offer reaches an accepting session, which answers the way core needs it: the full ICE terms
/// first, then the description, then the far end's candidates.
#[test]
fn an_offer_is_answered_with_terms_then_description_then_candidates() {
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer_terms = terms(&find(&offer_out, tag::ICE_TERMS)[0]);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);

    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let mut out = Reply::new();
    accept
        .event(tp::EV_RENDEZVOUS, &event_text(&offer), 2_000, &mut out)
        .expect("the offer is taken");
    let order = tags(&out);
    let at = |t: u16| {
        order
            .iter()
            .position(|x| *x == t)
            .unwrap_or_else(|| panic!("{t:#x} in {order:?}"))
    };
    assert!(at(tag::ICE_TERMS) < at(tag::RENDEZVOUS), "{order:?}");
    assert!(
        at(tag::RENDEZVOUS) < at(tag::ICE_CANDIDATE) || at(tag::ICE_TERMS) < at(tag::ICE_CANDIDATE),
        "{order:?}"
    );

    let (flags, texts) = terms(&find(&out, tag::ICE_TERMS)[0]);
    assert_eq!(flags, 0);
    assert_eq!(
        texts[2], offer_terms.1[0],
        "the far end's user is the offerer's local user"
    );
    assert_eq!(
        texts[3], offer_terms.1[1],
        "and its secret the offerer's local secret"
    );

    let answer = text_of(&find(&out, tag::RENDEZVOUS)[0]);
    assert!(
        answer
            .lines()
            .any(|l| l.trim_end() == format!("a=fingerprint:{FINGERPRINT}")),
        "{answer}"
    );
    let candidates = find(&out, tag::ICE_CANDIDATE);
    assert_eq!(
        candidates.iter().map(text_of).collect::<Vec<_>>(),
        ["1 1 udp 2130706430 198.51.100.1 40000 typ host"]
    );
}

/// DTLS is requested on the first verified path, once, with the far end's own digest and the role its
/// description left this end.
#[test]
fn dtls_is_requested_once_on_the_first_verified_path_with_the_far_ends_digest() {
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let mut out = Reply::new();
    accept
        .event(tp::EV_RENDEZVOUS, &event_text(&offer), 2_000, &mut out)
        .expect("the offer is taken");
    assert!(
        find(&out, tag::SECURE).is_empty(),
        "no path is verified yet"
    );

    let mut out = Reply::new();
    accept
        .event(
            tp::EV_PATH,
            &event_path(1, tp::PATH_NEW | tp::PATH_VERIFIED, "198.51.100.1:40000"),
            3_000,
            &mut out,
        )
        .expect("a verified path");
    let secure = find(&out, tag::SECURE);
    assert_eq!(secure.len(), 1);
    let rec = {
        let mut w = Reply::new();
        w.put(tag::SECURE, &secure[0].1).unwrap();
        w
    };
    let first = Records::new(rec.as_bytes()).next_rec().unwrap().unwrap();
    let (s, digest) = first.pod_tail::<tp::SecureRec>().expect("a SECURE body");
    assert_eq!((s.path, s.alg, s.digest_len), (1, tp::FP_SHA256, 32));
    assert_eq!(
        s.role,
        tp::DTLS_SERVER,
        "an actpass offer leaves the answerer passive"
    );
    let want = {
        let mut fp = [0_u8; 32];
        for (i, b) in OTHER_FINGERPRINT["sha-256 ".len()..].split(':').enumerate() {
            fp[i] = u8::from_str_radix(b, 16).unwrap();
        }
        fp
    };
    assert_eq!(digest, want, "the far end's digest, not core's own");
    assert_ne!(want, FINGERPRINT_BYTES);

    let mut again = Reply::new();
    accept
        .event(
            tp::EV_PATH,
            &event_path(2, tp::PATH_NEW | tp::PATH_VERIFIED, "198.51.100.3:41000"),
            4_000,
            &mut again,
        )
        .expect("a second verified path");
    assert!(
        find(&again, tag::SECURE).is_empty(),
        "DTLS is asked for once"
    );
}

#[test]
fn keying_before_a_verified_path_ends_the_association() {
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    accept
        .event(
            tp::EV_RENDEZVOUS,
            &event_text(&offer),
            2_000,
            &mut Reply::new(),
        )
        .expect("the offer is taken");
    let mut keying = Reply::new();
    keying
        .put_pod_tail(
            tag::EVENT_KEYING,
            &tp::KeyingRec {
                path: 1,
                profile: crate::framing::PROFILE_AEAD_AES_128_GCM,
            },
            &[7_u8; 56],
        )
        .unwrap();
    let r = accept.event(tp::EV_KEYING, keying.as_bytes(), 3_000, &mut Reply::new());
    let fail = r.expect_err("keying with no verified path");
    assert_eq!(fail.status(), Status::FAILED);
    assert_eq!(fail.code(), failed::F_PROTOCOL);
}

#[test]
fn an_event_core_never_sends_is_refused() {
    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let r = accept.event(99, &event_text("x"), 2_000, &mut Reply::new());
    assert_eq!(r.expect_err("an unknown event").code(), refused::R_INVALID);
    let r = accept.event(tp::EV_PATH, &[], 2_000, &mut Reply::new());
    assert_eq!(
        r.expect_err("no argument record").code(),
        refused::R_INVALID
    );
    let bad = event_path(1, tp::PATH_NEW, "not an address");
    let r = accept.event(tp::EV_PATH, &bad, 2_000, &mut Reply::new());
    assert_eq!(r.expect_err("a bad address").code(), refused::R_INVALID);
}

#[test]
fn the_goodbye_carries_datagrams_only() {
    let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
    let mut out = Reply::new();
    dial.emit(0, tp::E_CLOSE, tp::CR_DRAIN, &[], 2_000, &mut out)
        .expect("E_CLOSE");
    assert!(
        tags(&out)
            .iter()
            .all(|t| matches!(*t, tag::SEND_TO | tag::CLOSE)),
        "{:?}",
        tags(&out)
    );
}

#[test]
fn a_revoked_close_ends_the_association_at_once_with_datagrams_only() {
    let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
    let mut out = Reply::new();
    dial.emit(0, tp::E_CLOSE, tp::CR_REVOKED, &[], 2_000, &mut out)
        .expect("E_CLOSE");
    let got = tags(&out);
    assert!(
        got.iter().all(|t| matches!(*t, tag::SEND_TO | tag::CLOSE)),
        "{got:?}"
    );
    assert_eq!(got.last().copied(), Some(tag::CLOSE), "{got:?}");
}

#[test]
fn a_refusal_is_answered_on_a_stream_this_session_serves_and_judged_for_its_status() {
    let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
    // The dialled data channel is stream 1.
    dial.emit(
        1,
        tp::E_REFUSE,
        503,
        &[b"overloaded"],
        2_000,
        &mut Reply::new(),
    )
    .expect("a refusal on a served stream");
    let out_of_range = dial.emit(1, tp::E_REFUSE, 200, &[b""], 2_000, &mut Reply::new());
    assert_eq!(
        out_of_range.expect_err("a status outside 400..=599").code(),
        refused::R_INVALID
    );
    let nowhere = dial.emit(77, tp::E_REFUSE, 500, &[b""], 2_000, &mut Reply::new());
    assert_eq!(
        nowhere.expect_err("an unknown stream").code(),
        refused::R_INVALID
    );
    let unknown = dial.emit(1, 1 << 8, 0, &[b""], 2_000, &mut Reply::new());
    assert_eq!(
        unknown.expect_err("an unknown piece").code(),
        refused::R_UNSUPPORTED
    );
}

#[test]
fn a_body_flag_core_never_writes_is_refused_and_an_oversized_message_fails_its_stream_alone() {
    let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
    let bad = dial.emit(1, tp::E_BODY, 1 << 9, &[b"x"], 2_000, &mut Reply::new());
    assert_eq!(bad.expect_err("a stray flag").status(), Status::FAILED);

    let big = vec![0_u8; MAX_MESSAGE + 1];
    let mut out = Reply::new();
    dial.emit(
        1,
        tp::E_BODY,
        tp::MSG_BINARY | tp::MSG_FIN,
        &[&big],
        3_000,
        &mut out,
    )
    .expect("the stream fails, the association does not");
    let resets = find(&out, tag::STREAM_RESET);
    assert_eq!(resets.len(), 1, "{:?}", tags(&out));
}

/// A piece of the framing's, mutated into the kind a test needs.
fn piece(stream: u64, bytes: &[u8], mutate: impl FnOnce(&mut Piece)) -> Piece {
    let mut p = Piece {
        stream,
        bytes: bytes.to_vec(),
        fields: false,
        text: false,
        end: false,
        failed: false,
        writable: false,
    };
    mutate(&mut p);
    p
}

/// The one record `p` becomes.
fn written(p: &Piece) -> Reply {
    let mut w = Reply::new();
    put_piece(&mut w, p).expect("fits");
    w
}

fn first(w: &Reply) -> busbar_plugin_abi::records::Rec<'_> {
    Records::new(w.as_bytes()).next_rec().unwrap().unwrap()
}

#[test]
fn the_pieces_become_the_records_core_reads() {
    let text = written(&piece(3, b"hi", |p| p.text = true));
    assert_eq!(first(&text).tag, tag::STREAM_BODY);
    let (b, tail) = first(&text).pod_tail::<tp::StreamBody>().unwrap();
    assert_eq!(
        (b.stream, b.flags, tail),
        (3, tp::MSG_TEXT | tp::MSG_FIN, &b"hi"[..])
    );

    let binary = written(&piece(4, &[1, 2, 3], |_| {}));
    let (b, tail) = first(&binary).pod_tail::<tp::StreamBody>().unwrap();
    assert_eq!(
        (b.flags, tail),
        (tp::MSG_BINARY | tp::MSG_FIN, &[1_u8, 2, 3][..])
    );

    let end = written(&piece(5, b"", |p| p.end = true));
    assert_eq!(first(&end).tag, tag::STREAM_END);
    assert_eq!(first(&end).pod::<tp::StreamFlow>().unwrap().stream, 5);
    let writable = written(&piece(6, b"", |p| p.writable = true));
    assert_eq!(first(&writable).tag, tag::STREAM_WRITABLE);
    let reset = written(&piece(7, b"why", |p| p.failed = true));
    assert_eq!(first(&reset).tag, tag::STREAM_RESET);
    let reset = first(&reset).pod::<tp::StreamReset>().unwrap();
    assert_eq!((reset.stream, reset.code), (7, RESET_FAILED));
    let description = written(&piece(DESCRIPTION, b"v=0", |_| {}));
    assert_eq!(
        first(&description).tag,
        tag::RENDEZVOUS,
        "stream 0 is the description"
    );
    assert_eq!(first(&description).body, b"v=0");

    let fields = written(&piece(8, b"label: chat\r\nopening-pending: 0\r\n", |p| {
        p.fields = true
    }));
    assert_eq!(first(&fields).tag, tag::STREAM_HEAD);
    let (head, tail) = first(&fields).pod_tail::<tp::StreamHead>().unwrap();
    assert_eq!(head.stream, 8);
    let pairs: Vec<(String, Vec<u8>)> = Records::new(tail)
        .map(|r| {
            let (n, v) = r.unwrap().pair().unwrap();
            (n.to_string(), v.to_vec())
        })
        .collect();
    assert_eq!(
        pairs,
        [
            ("label".to_string(), b"chat".to_vec()),
            ("opening-pending".to_string(), b"0".to_vec())
        ]
    );
}

#[test]
fn the_instance_reads_no_settings() {
    for ok in [&b""[..], b"{}", b" { } ", b"null", b"\n"] {
        assert!(no_settings(ok), "{ok:?}");
    }
    for bad in [&br#"{"a":1}"#[..], b"[]", b"1", b"{ \"x\": null }"] {
        assert!(!no_settings(bad), "{bad:?}");
    }
}

/// A crypto module whose random draws are a known stream, each draw kept as it is handed out: the
/// host's `random_into` as MemIo records it (C-WEBRTC-ICE-RESTART). Every other primitive is the
/// unit tests' own.
struct Recorder {
    state: std::sync::Mutex<u64>,
    draws: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl crypto::Backend for Recorder {
    fn random_into(&self, buf: &mut [u8]) -> bool {
        let mut s = self.state.lock().unwrap();
        for b in buf.iter_mut() {
            // splitmix64: a fixed, well-spread stream, so a match below is never luck.
            *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *b = (z ^ (z >> 31)) as u8;
        }
        self.draws.lock().unwrap().push(buf.to_vec());
        true
    }
    fn hmac_sha1(&self, key: &[u8], data: &[u8]) -> Option<[u8; 20]> {
        crypto::Backend::hmac_sha1(&crypto::test_backend::Ring, key, data)
    }
    fn sha256(&self, data: &[u8]) -> Option<[u8; 32]> {
        crypto::Backend::sha256(&crypto::test_backend::Ring, data)
    }
    fn aes_block(&self, key: &[u8], block: &[u8; 16], out: &mut [u8; 16]) -> bool {
        crypto::Backend::aes_block(&crypto::test_backend::Ring, key, block, out)
    }
    fn seal(&self, k: &[u8], n: &[u8; 12], aad: &[u8], p: &[u8], out: &mut Vec<u8>) -> bool {
        crypto::Backend::seal(&crypto::test_backend::Ring, k, n, aad, p, out)
    }
    fn open(&self, k: &[u8], n: &[u8; 12], aad: &[u8], s: &[u8], out: &mut Vec<u8>) -> bool {
        crypto::Backend::open(&crypto::test_backend::Ring, k, n, aad, s, out)
    }
}

impl Recorder {
    fn leaked() -> &'static Recorder {
        Box::leak(Box::new(Recorder {
            state: std::sync::Mutex::new(0x5EED),
            draws: std::sync::Mutex::new(Vec::new()),
        }))
    }

    fn draws(&self) -> Vec<Vec<u8>> {
        self.draws.lock().unwrap().clone()
    }
}

/// The bytes of a lower-case hex credential.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Whether `run` lies inside one of `draws`.
fn within(draws: &[Vec<u8>], run: &[u8]) -> bool {
    draws.iter().any(|d| d.windows(run.len()).any(|w| w == run))
}

/// Whether `id` is what the media stack's id generator (str0m-proto `Id::random`) makes from
/// consecutive bytes of `stream`: one character per four bytes, `CHARS[floor(60 * f)]` with
/// `f = (u32_le >> 8) / 2^24` (the forks' `NonCryptographicRng::f32` over the installed fill).
fn drawn_id(stream: &[u8], id: &str) -> bool {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvxyzABCDEFGHIJKLMNOPQRSTUVXYZ0123456789";
    let id = id.as_bytes();
    let span = 4 * id.len();
    let ch = |w: &[u8]| {
        let x = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let f = (x >> 8) as f32 / 16_777_216.0;
        CHARS[(CHARS.len() as f32 * f).floor() as usize]
    };
    stream.len() >= span
        && (0..=stream.len() - span)
            .any(|at| (0..id.len()).all(|k| ch(&stream[at + 4 * k..]) == id[k]))
}

/// `offer` restarted the way a browser restarts ICE (RFC 8839 §4.4.1.1.1): a new check user and
/// secret on every line that states them, everything else as it was.
fn restarted(offer: &str, user: &str, secret: &str) -> String {
    offer
        .split_inclusive('\n')
        .map(|line| {
            if line.starts_with("a=ice-ufrag:") {
                format!("a=ice-ufrag:{user}\r\n")
            } else if line.starts_with("a=ice-pwd:") {
                format!("a=ice-pwd:{secret}\r\n")
            } else {
                line.to_string()
            }
        })
        .collect()
}

/// An accepting session that has answered `offer`, and that answer.
fn answered(offer: &str) -> (Session, Reply) {
    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let mut out = Reply::new();
    accept
        .event(tp::EV_RENDEZVOUS, &event_text(offer), 2_000, &mut out)
        .expect("the offer is taken");
    (accept, out)
}

/// C-WEBRTC-ICE-RESTART (a): the check user and secret a session begins with are bytes of the host's
/// own draws.
#[test]
fn c_webrtc_ice_restart_a_the_terms_a_session_begins_with_are_host_draws() {
    let host = Recorder::leaked();
    let _scope = crypto::enter(host);
    let (_, out) = accept_at("127.0.0.1:50000", FINGERPRINT);
    let (_, texts) = terms(&find(&out, tag::ICE_TERMS)[0]);
    let draws = host.draws();
    for text in [&texts[0], &texts[1]] {
        let run = unhex(text);
        assert!(run.len() >= 4, "{text}");
        assert!(
            within(&draws, &run),
            "{text} is not a run of the host's draws"
        );
    }
}

/// C-WEBRTC-ICE-RESTART (b): a re-offer with a new check user and secret restarts ICE. The answer
/// leads with ICE_TERMS, before anything else for that offer; the new local user and secret differ
/// from the old, are what the answer states, and come from the host's fill (byte for byte from its
/// recorded draws), never from a source of the media stack's own.
#[test]
fn c_webrtc_ice_restart_b_a_restart_is_answered_with_new_host_drawn_terms_before_anything_else() {
    let host = Recorder::leaked();
    let _scope = crypto::enter(host);
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (mut accept, first) = answered(&offer);
    let (_, before) = terms(&find(&first, tag::ICE_TERMS)[0]);

    let restart = restarted(&offer, "rstrtUser", "restartSecret0123456789ab");
    let mut out = Reply::new();
    accept
        .event(tp::EV_RENDEZVOUS, &event_text(&restart), 3_000, &mut out)
        .expect("a restarting offer is taken");
    let all = records(&out);
    assert_eq!(
        all.first().map(|r| r.0),
        Some(tag::ICE_TERMS),
        "the new terms lead the answer: {:?}",
        tags(&out)
    );
    assert_eq!(find(&out, tag::ICE_TERMS).len(), 1, "{:?}", tags(&out));
    let (flags, after) = terms(&all[0]);
    assert_eq!(flags, 0, "a lite accepting end is not controlling");
    assert_ne!(after[0], before[0], "a new local user");
    assert_ne!(after[1], before[1], "a new local secret");
    assert_eq!(after[2], "rstrtUser", "the far end's new user");
    assert_eq!(after[3], "restartSecret0123456789ab", "and its new secret");

    let answer = text_of(&find(&out, tag::RENDEZVOUS)[0]);
    assert!(
        answer
            .lines()
            .any(|l| l.trim_end() == format!("a=ice-ufrag:{}", after[0])),
        "the answer states the new user: {answer}"
    );
    assert!(
        answer
            .lines()
            .any(|l| l.trim_end() == format!("a=ice-pwd:{}", after[1])),
        "the answer states the new secret"
    );
    assert!(!answer.contains(&before[1]), "the old secret is gone");
    assert!(
        answer
            .lines()
            .any(|l| l.trim_end() == format!("a=fingerprint:{FINGERPRINT}")),
        "core's certificate still"
    );

    // The fill's refills are the large draws; together they are the stream the media stack drew from.
    let stream: Vec<u8> = host
        .draws()
        .into_iter()
        .filter(|d| d.len() >= 1024)
        .flatten()
        .collect();
    assert!(
        drawn_id(&stream, &after[0]),
        "the new user is the host's draws"
    );
    assert!(
        drawn_id(&stream, &after[1]),
        "the new secret is the host's draws"
    );
}

/// A second offer that does not restart ICE stays refused, and one that restarts it but changes the
/// far end's certificate or the media lines is refused: DTLS and the mirrored streams carry over.
#[test]
fn a_restart_that_changes_the_certificate_or_the_media_lines_is_refused() {
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let restart = restarted(&offer, "rstrtUser", "restartSecret0123456789ab");

    let (mut same, _) = answered(&offer);
    let mut out = Reply::new();
    let again = same.event(tp::EV_RENDEZVOUS, &event_text(&offer), 3_000, &mut out);
    assert!(
        matches!(&again, Err(f) if f.status() == Status::FAILED && f.code() == failed::F_PROTOCOL && f.text() == "a second offer on one association"),
        "{again:?}"
    );

    let (mut moved, _) = answered(&offer);
    let other = restart.replace(
        &OTHER_FINGERPRINT[8..],
        "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB",
    );
    assert_ne!(other, restart, "the certificate line is rewritten");
    let mut out = Reply::new();
    let r = moved.event(tp::EV_RENDEZVOUS, &event_text(&other), 3_000, &mut out);
    assert!(
        matches!(&r, Err(f) if f.status() == Status::FAILED && f.text().contains("certificate")),
        "{r:?}"
    );

    let (mut grown, _) = answered(&offer);
    let lines = restart.replacen("m=audio ", "m=video ", 1);
    assert_ne!(lines, restart, "the media line is rewritten");
    let mut out = Reply::new();
    let r = grown.event(tp::EV_RENDEZVOUS, &event_text(&lines), 3_000, &mut out);
    assert!(
        matches!(&r, Err(f) if f.status() == Status::FAILED && f.text().contains("media lines")),
        "{r:?}"
    );
}
