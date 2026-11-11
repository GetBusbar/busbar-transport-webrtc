// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::records::{tag as generic, Records, Reply, Writer};
use busbar_plugin_sdk::transport::{self as tp, tag, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Status, Str};

use super::*;

fn begin_raw(
    c: &ConnInfo<'_>,
    anchor: Instant,
    now_ns: u64,
    w: &mut Reply,
) -> Result<Session, Fail> {
    Session::begin(&Conn::of(c), anchor, now_ns, w)
}

trait RawEvent {
    fn event_raw(&mut self, ev: u32, arg: &[u8], now_ns: u64, w: &mut Reply) -> Result<(), Fail>;
}
impl RawEvent for Session {
    fn event_raw(&mut self, ev: u32, arg: &[u8], now_ns: u64, w: &mut Reply) -> Result<(), Fail> {
        self.event(Event::decode(ev, arg), now_ns, w)
    }
}

const FINGERPRINT: &str =
    "sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";
const FINGERPRINT_BYTES: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
];
const OTHER_FINGERPRINT: &str =
    "sha-256 FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00";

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
    let s = begin_raw(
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
    let s = begin_raw(
        &conn(tp::CONN_DIAL, &opening, fingerprint, local),
        Instant::now(),
        1_000,
        &mut out,
    )
    .expect("a dialling session begins");
    (s, out)
}

fn text_of(rec: &Rec) -> String {
    String::from_utf8(rec.1.clone()).expect("text")
}

/// Retired check-credential record tags that must never be emitted.
const RETIRED_CHECK_TAGS: [u16; 2] = [0x0110, 0x0111];

fn names_check_credentials(out: &Reply) -> bool {
    tags(out).iter().any(|t| RETIRED_CHECK_TAGS.contains(t))
}

fn targets(out: &Reply) -> Vec<String> {
    find(out, tag::PATH_TARGET).iter().map(text_of).collect()
}

fn creds(description: &str) -> (String, String) {
    let value = |prefix: &str| {
        description
            .lines()
            .find_map(|l| l.trim_end().strip_prefix(prefix))
            .unwrap_or_else(|| panic!("{prefix} in {description}"))
            .to_string()
    };
    (value("a=ice-ufrag:"), value("a=ice-pwd:"))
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
fn an_accepting_session_begins_with_nothing_to_say_but_its_wake() {
    let (_, out) = accept_at("127.0.0.1:50000", FINGERPRINT);
    assert!(!names_check_credentials(&out), "{:?}", tags(&out));
    assert!(
        find(&out, tag::RENDEZVOUS).is_empty(),
        "an accepting end answers an offer, it makes none"
    );
    assert!(
        tags(&out).iter().all(|t| *t == tag::WAKE_AT),
        "{:?}",
        tags(&out)
    );
}

#[test]
fn a_dialling_session_offers_with_core_s_fingerprint_and_holds_its_streams_for_a_later_answer() {
    let (mut dial, out) = dial_at("198.51.100.1:40000", FINGERPRINT);
    assert!(!names_check_credentials(&out), "{:?}", tags(&out));
    assert!(
        targets(&out).is_empty(),
        "no far address is known before the answer"
    );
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
    // str0m computes RFC 8839 §5.1 foundation and host priority (IPv4 local pref 65534).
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
    let mut run = |c: ConnInfo<'_>| begin_raw(&c, Instant::now(), 1, &mut out);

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
    let duplicate = head(&[("media", "audio"), ("media", "audio")]);
    assert!(is_refused(
        run(conn(tp::CONN_DIAL, &duplicate, FINGERPRINT, "127.0.0.1:1")),
        refused::R_UNSUPPORTED
    ));
    let video = head(&[("media", "video")]);
    assert!(is_refused(
        run(conn(tp::CONN_DIAL, &video, FINGERPRINT, "127.0.0.1:1")),
        refused::R_UNSUPPORTED
    ));
}

#[test]
fn an_offer_is_answered_with_its_description_and_one_path_target_per_far_address() {
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);

    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let mut out = Reply::new();
    accept
        .event_raw(tp::EV_RENDEZVOUS, &event_text(&offer), 2_000, &mut out)
        .expect("the offer is taken");
    assert!(!names_check_credentials(&out), "{:?}", tags(&out));
    let answer = text_of(&find(&out, tag::RENDEZVOUS)[0]);
    assert!(
        answer
            .lines()
            .any(|l| l.trim_end() == format!("a=fingerprint:{FINGERPRINT}")),
        "{answer}"
    );
    assert_eq!(targets(&out), ["198.51.100.1:40000"]);

    let (mut dial, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (_, answer_out) = answered(&offer);
    let answer = text_of(&find(&answer_out, tag::RENDEZVOUS)[0]);
    let mut out = Reply::new();
    dial.event_raw(tp::EV_RENDEZVOUS, &event_text(&answer), 3_000, &mut out)
        .expect("the answer is taken");
    assert!(!names_check_credentials(&out), "{:?}", tags(&out));
    assert_eq!(targets(&out), ["198.51.100.2:50000"]);
}

fn dialled_with_answer() -> (Session, String) {
    let (mut dial, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (_, answer_out) = answered(&offer);
    let answer = text_of(&find(&answer_out, tag::RENDEZVOUS)[0]);
    let mut out = Reply::new();
    dial.event_raw(tp::EV_RENDEZVOUS, &event_text(&answer), 2_000, &mut out)
        .expect("the answer is taken");
    let far = targets(&out).pop().expect("a far address");
    (dial, far)
}

fn sends(out: &Reply) -> Vec<(u32, Vec<u8>)> {
    find(out, tag::SEND_TO)
        .iter()
        .map(|(t, body)| {
            let rec = busbar_plugin_sdk::records::Rec { tag: *t, body };
            let (to, bytes) = rec.pod_tail::<tp::SendTo>().expect("a SEND_TO body");
            (to.path, bytes.to_vec())
        })
        .collect()
}

fn tick(s: &mut Session, now: &mut u64, ms: u64) -> (Vec<(u32, Vec<u8>)>, Vec<String>) {
    let (mut sent, mut named) = (Vec::new(), Vec::new());
    for _ in 0..ms / 10 {
        *now += 10_000_000;
        let mut out = Reply::new();
        s.timer(*now, &mut out).expect("timer");
        assert!(!names_check_credentials(&out), "{:?}", tags(&out));
        sent.extend(sends(&out));
        named.extend(targets(&out));
    }
    (sent, named)
}

#[test]
fn checks_go_only_to_the_path_core_made_and_a_denied_target_is_dropped() {
    let (mut made, far) = dialled_with_answer();
    let mut out = Reply::new();
    made.event_raw(
        tp::EV_PATH,
        &event_path(4, tp::PATH_NEW, &far),
        3_000,
        &mut out,
    )
    .expect("a new path");
    let mut now = 3_000;
    let (mut sent, _) = tick(&mut made, &mut now, 2_000);
    sent.extend(sends(&out));
    assert!(!sent.is_empty(), "the media stack checks the made path");
    assert!(
        sent.iter()
            .all(|(path, bytes)| *path == 4 && crate::stun::is_stun(bytes)),
        "checks on path 4 only, before anything is verified"
    );

    let (mut denied, far) = dialled_with_answer();
    let mut out = Reply::new();
    denied
        .event_raw(
            tp::EV_PATH,
            &event_path(4, tp::PATH_NEW, &far),
            2_500,
            &mut out,
        )
        .expect("path made before denial");
    let mut out = Reply::new();
    denied
        .event_raw(
            tp::EV_PATH,
            &event_path(0, tp::PATH_DENIED, &far),
            3_000,
            &mut out,
        )
        .expect("a denial is taken");
    assert!(sends(&out).is_empty());
    let mut now = 3_000;
    let (sent, named) = tick(&mut denied, &mut now, 3_000);
    assert!(
        sent.is_empty(),
        "no datagram for a denied candidate: {sent:?}"
    );
    assert!(named.is_empty(), "a denied address is never named again");
}

struct Core {
    s: Session,
    addr: &'static str,
    paths: Vec<String>,
    heard: Vec<String>,
    proven: Vec<u32>,
    verified: Vec<u32>,
    bound: u32,
    secured: Option<u32>,
    wake: Option<u64>,
    wire: Vec<(String, Vec<u8>)>,
}

impl Core {
    fn new(s: Session, addr: &'static str) -> Core {
        Core {
            s,
            addr,
            paths: Vec::new(),
            heard: Vec::new(),
            proven: Vec::new(),
            verified: Vec::new(),
            bound: 0,
            secured: None,
            wake: None,
            wire: Vec::new(),
        }
    }

    fn make(&mut self, addr: &str) -> (u32, bool) {
        match self.paths.iter().position(|a| a == addr) {
            Some(i) => (i as u32 + 1, false),
            None => {
                self.paths.push(addr.to_string());
                (self.paths.len() as u32, true)
            }
        }
    }

    fn addr_of(&self, path: u32) -> String {
        self.paths[path as usize - 1].clone()
    }

    fn serve(&mut self, out: &Reply, now: u64) {
        let mut pending = vec![records(out)];
        while let Some(recs) = pending.pop() {
            for (t, body) in recs {
                assert!(!RETIRED_CHECK_TAGS.contains(&t), "a retired record {t:#x}");
                let rec = busbar_plugin_sdk::records::Rec {
                    tag: t,
                    body: &body,
                };
                let mut reply = Reply::new();
                match t {
                    tag::PATH_TARGET => {
                        let addr = rec.text().expect("text").to_string();
                        let (path, _) = self.make(&addr);
                        let ev = event_path(path, tp::PATH_NEW, &addr);
                        self.s
                            .event_raw(tp::EV_PATH, &ev, now, &mut reply)
                            .expect("PATH_NEW");
                    }
                    tag::SEND_TO => {
                        let (to, bytes) = rec.pod_tail::<tp::SendTo>().expect("SEND_TO");
                        assert!(
                            to.path != 0 && (to.path as usize) <= self.paths.len(),
                            "a datagram to a path core made: {}",
                            to.path
                        );
                        if to.flags & tp::DG_SECURED == 0 {
                            let dest = self.addr_of(to.path);
                            self.wire.push((dest, bytes.to_vec()));
                        }
                        continue;
                    }
                    tag::PATH_PROVEN => {
                        let r = rec.pod::<tp::PathReqRec>().expect("PATH_PROVEN");
                        assert_eq!(r.from, 0);
                        let addr = self.addr_of(r.path);
                        assert!(
                            self.heard.contains(&addr),
                            "a proof for an address core heard from: {addr}"
                        );
                        self.proven.push(r.path);
                        if !self.verified.contains(&r.path) {
                            self.verified.push(r.path);
                        }
                        let ev = event_path(r.path, tp::PATH_VERIFIED, &addr);
                        self.s
                            .event_raw(tp::EV_PATH, &ev, now, &mut reply)
                            .expect("PATH_VERIFIED");
                    }
                    tag::PATH_BIND | tag::PATH_REBIND => {
                        let r = rec.pod::<tp::PathReqRec>().expect("PATH_BIND");
                        assert!(
                            self.verified.contains(&r.path),
                            "core binds a verified path only: {}",
                            r.path
                        );
                        self.bound = r.path;
                        let ev = event_path(r.path, tp::PATH_BOUND, &self.addr_of(r.path));
                        self.s
                            .event_raw(tp::EV_PATH, &ev, now, &mut reply)
                            .expect("PATH_BOUND");
                    }
                    tag::SECURE => {
                        let (s, _) = rec.pod_tail::<tp::SecureRec>().expect("SECURE");
                        assert!(
                            self.verified.contains(&s.path),
                            "DTLS on a verified path only"
                        );
                        self.secured = Some(s.path);
                        continue;
                    }
                    tag::WAKE_AT => {
                        self.wake = Some(rec.pod::<tp::WakeAt>().expect("WAKE_AT").mono_ns);
                        continue;
                    }
                    _ => continue,
                }
                pending.push(records(&reply));
            }
        }
    }

    fn deliver(&mut self, from: &str, bytes: &[u8], now: u64) {
        let (path, new) = self.make(from);
        if !self.heard.iter().any(|a| a == from) {
            self.heard.push(from.to_string());
        }
        if new {
            let mut out = Reply::new();
            let ev = event_path(path, tp::PATH_NEW, from);
            self.s
                .event_raw(tp::EV_PATH, &ev, now, &mut out)
                .expect("PATH_NEW");
            self.serve(&out, now);
        }
        let mut out = Reply::new();
        self.s
            .datagram(path, 0, bytes, now, &mut out)
            .expect("a datagram");
        self.serve(&out, now);
    }

    fn timer(&mut self, now: u64) {
        if self.wake.is_some_and(|t| t <= now) {
            self.wake = None;
            let mut out = Reply::new();
            self.s.timer(now, &mut out).expect("timer");
            self.serve(&out, now);
        }
    }
}

#[test]
fn the_media_stacks_checks_prove_the_path_core_then_binds_and_secures() {
    let (dial, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let (mut d, mut a) = (
        Core::new(dial, "198.51.100.1:40000"),
        Core::new(accept, "198.51.100.2:50000"),
    );
    let mut now = 2_000_u64;
    d.serve(&offer_out, now);
    let mut out = Reply::new();
    a.s.event_raw(tp::EV_RENDEZVOUS, &event_text(&offer), now, &mut out)
        .expect("the offer is taken");
    let answer = text_of(&find(&out, tag::RENDEZVOUS)[0]);
    a.serve(&out, now);
    let mut out = Reply::new();
    d.s.event_raw(tp::EV_RENDEZVOUS, &event_text(&answer), now, &mut out)
        .expect("the answer is taken");
    d.serve(&out, now);
    assert_eq!(a.paths, ["198.51.100.1:40000"], "the offer's address");
    assert_eq!(d.paths, ["198.51.100.2:50000"], "the answer's address");

    for _ in 0..500 {
        now += 10_000_000;
        d.timer(now);
        a.timer(now);
        loop {
            let (from_d, from_a) = (std::mem::take(&mut d.wire), std::mem::take(&mut a.wire));
            if from_d.is_empty() && from_a.is_empty() {
                break;
            }
            for (to, bytes) in from_d {
                if to == a.addr {
                    a.deliver(d.addr, &bytes, now);
                }
            }
            for (to, bytes) in from_a {
                if to == d.addr {
                    d.deliver(a.addr, &bytes, now);
                }
            }
        }
        if d.bound != 0 && a.bound != 0 && d.secured.is_some() && a.secured.is_some() {
            break;
        }
    }
    for c in [&d, &a] {
        assert!(
            !c.proven.is_empty(),
            "{}: the media stack's passed check is proven to core",
            c.addr
        );
        assert_ne!(c.bound, 0, "{}: the proven path is bound", c.addr);
        assert!(c.proven.contains(&c.bound), "{}", c.addr);
        assert_eq!(c.secured, Some(c.bound), "{}: DTLS on that path", c.addr);
    }
}

#[test]
fn dtls_is_requested_once_on_the_first_verified_path_with_the_far_ends_digest() {
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let mut out = Reply::new();
    accept
        .event_raw(tp::EV_RENDEZVOUS, &event_text(&offer), 2_000, &mut out)
        .expect("the offer is taken");
    assert!(
        find(&out, tag::SECURE).is_empty(),
        "no path is verified yet"
    );

    let mut out = Reply::new();
    accept
        .event_raw(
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
        .event_raw(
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
        .event_raw(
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
    let r = accept.event_raw(tp::EV_KEYING, keying.as_bytes(), 3_000, &mut Reply::new());
    let fail = r.expect_err("keying with no verified path");
    assert_eq!(fail.status(), Status::FAILED);
    assert_eq!(fail.code(), failed::F_PROTOCOL);
}

#[test]
fn an_event_core_never_sends_is_refused() {
    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let r = accept.event_raw(99, &event_text("x"), 2_000, &mut Reply::new());
    assert_eq!(r.expect_err("an unknown event").code(), refused::R_INVALID);
    let r = accept.event_raw(tp::EV_PATH, &[], 2_000, &mut Reply::new());
    assert_eq!(
        r.expect_err("no argument record").code(),
        refused::R_INVALID
    );
    let bad = event_path(1, tp::PATH_NEW, "not an address");
    let r = accept.event_raw(tp::EV_PATH, &bad, 2_000, &mut Reply::new());
    assert_eq!(r.expect_err("a bad address").code(), refused::R_INVALID);
}

#[test]
fn a_final_datagram_that_does_not_fit_fails_the_goodbye() {
    let (mut dial, far) = dialled_with_answer();
    dial.f.paths([(1, far.parse().unwrap())]);
    let mut now = 3_000;
    let queued = (0..200).find_map(|_| {
        now += 10_000_000;
        let at = dial.at(now);
        dial.f.timeout(at);
        dial.f.next_route()
    });
    dial.f
        .unroute(queued.expect("a pending connectivity check"));
    let mut out = busbar_plugin_sdk::records::Fixed::new(&mut []);
    let err = dial
        .emit(0, tp::E_CLOSE, tp::CR_NORMAL, &[], now, &mut out)
        .expect_err("no room for the final datagram");
    assert_eq!(err.status(), Status::FAILED);
    assert_eq!(err.code(), failed::F_LIMIT);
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
fn resetting_the_dialled_audio_line_discards_its_deferred_head() {
    let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
    let mut out = Reply::new();
    dial.emit(
        crate::framing::MEDIA_BASE,
        tp::E_RESET,
        0,
        &[],
        2_000,
        &mut out,
    )
    .expect("reset a known line");
    dial.timer(3_000, &mut out).expect("next answer");
    assert!(find(&out, tag::STREAM_HEAD).is_empty());
}

#[test]
fn a_refusal_is_answered_on_a_stream_this_session_serves_and_judged_for_its_status() {
    let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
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

#[test]
fn a_partial_message_for_a_stream_that_failed_is_released() {
    let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
    dial.emit(
        1,
        tp::E_BODY,
        tp::MSG_BINARY,
        &[b"part"],
        2_000,
        &mut Reply::new(),
    )
    .expect("a first piece is gathered");
    assert!(
        dial.gathering.contains_key(&1),
        "the piece is held until its last"
    );
    dial.f.fail_stream(1, "the far end failed the channel");
    dial.timer(3_000, &mut Reply::new())
        .expect("the clock runs");
    assert!(
        dial.gathering.is_empty(),
        "the failed stream's partial message is released"
    );
}

fn piece(stream: u64, bytes: &[u8], mutate: impl FnOnce(&mut Piece)) -> Piece {
    let mut p = Piece {
        stream,
        payload: bytes.to_vec().into(),
        fields: false,
        text: false,
        end: false,
        failed: false,
        writable: false,
    };
    mutate(&mut p);
    p
}

fn written(p: &Piece) -> Reply {
    let mut w = Reply::new();
    put_piece(&mut w, p).expect("fits");
    w
}

fn first(w: &Reply) -> busbar_plugin_sdk::records::Rec<'_> {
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

    let mixed_fields = written(&piece(
        9,
        b"kind: audio\ncodec: opus\r\nignored-no-sep\r\nbad-utf8: \xffval\r\n",
        |p| p.fields = true,
    ));
    assert_eq!(first(&mixed_fields).tag, tag::STREAM_HEAD);
    let (head, tail) = first(&mixed_fields).pod_tail::<tp::StreamHead>().unwrap();
    assert_eq!(head.stream, 9);
    let mixed_pairs: Vec<(String, Vec<u8>)> = Records::new(tail)
        .map(|r| {
            let (n, v) = r.unwrap().pair().unwrap();
            (n.to_string(), v.to_vec())
        })
        .collect();
    assert_eq!(
        mixed_pairs,
        [
            ("kind".to_string(), b"audio".to_vec()),
            ("codec".to_string(), b"opus".to_vec()),
            ("bad-utf8".to_string(), "\u{fffd}val".as_bytes().to_vec()),
        ]
    );
}

#[test]
fn the_instance_reads_no_settings() {
    for ok in [&b""[..], b"{}", b" { } ", b"\t{\r\n} "] {
        assert!(no_settings(ok), "{ok:?}");
    }
    for bad in [
        &br#"{"a":1}"#[..],
        b"[]",
        b"1",
        b"{ \"x\": null }",
        b"null",
        b"n u l l",
        b"\n",
        b"{\x0c}",
    ] {
        assert!(!no_settings(bad), "{bad:?}");
    }
}

/// Deterministic splitmix64 RNG backend recording every `random_into` draw.
struct Recorder {
    state: std::sync::Mutex<u64>,
    draws: std::sync::Mutex<Vec<Vec<u8>>>,
}

crypto::test_backend::delegate_backend! {
    Recorder: hmac_sha1, sha256, aes_block, seal, open;
    fn random_into(&self, buf: &mut [u8]) -> bool {
        let mut s = self.state.lock().unwrap();
        for b in buf.iter_mut() {
            *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *b = (z ^ (z >> 31)) as u8;
        }
        self.draws.lock().unwrap().push(buf.to_vec());
        true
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

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn within(draws: &[Vec<u8>], run: &[u8]) -> bool {
    draws.iter().any(|d| d.windows(run.len()).any(|w| w == run))
}

/// Matches `str0m_proto::Id::random` (`CHARS[floor(60 * ((u32_le >> 8) / 2^24))]`) over `stream`.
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

fn answered(offer: &str) -> (Session, Reply) {
    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let mut out = Reply::new();
    accept
        .event_raw(tp::EV_RENDEZVOUS, &event_text(offer), 2_000, &mut out)
        .expect("the offer is taken");
    (accept, out)
}

#[test]
fn c_webrtc_ice_restart_a_the_terms_a_session_begins_with_are_host_draws() {
    let host = Recorder::leaked();
    let _scope = crypto::enter(host);
    let (_, out) = dial_at("198.51.100.1:40000", FINGERPRINT);
    assert!(!names_check_credentials(&out), "{:?}", tags(&out));
    let (user, secret) = creds(&text_of(&find(&out, tag::RENDEZVOUS)[0]));
    let draws = host.draws();
    for text in [&user, &secret] {
        let run = unhex(text);
        assert!(run.len() >= 4, "{text}");
        assert!(
            within(&draws, &run),
            "{text} is not a run of the host's draws"
        );
    }
}

#[test]
fn c_webrtc_ice_restart_b_a_restart_is_answered_with_new_host_drawn_terms_before_anything_else() {
    let host = Recorder::leaked();
    let _scope = crypto::enter(host);
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (mut accept, first) = answered(&offer);
    let before = creds(&text_of(&find(&first, tag::RENDEZVOUS)[0]));

    let restart = restarted(&offer, "rstrtUser", "restartSecret0123456789ab");
    let mut out = Reply::new();
    accept
        .event_raw(tp::EV_RENDEZVOUS, &event_text(&restart), 3_000, &mut out)
        .expect("a restarting offer is taken");
    assert!(!names_check_credentials(&out), "{:?}", tags(&out));
    let answer = text_of(&find(&out, tag::RENDEZVOUS)[0]);
    let after = creds(&answer);
    assert_ne!(after.0, before.0, "a new local user");
    assert_ne!(after.1, before.1, "a new local secret");
    assert!(!answer.contains(&before.1), "the old secret is gone");
    assert!(
        !answer.contains("restartSecret0123456789ab"),
        "the far end's secret is never restated"
    );
    assert!(
        answer
            .lines()
            .any(|l| l.trim_end() == format!("a=fingerprint:{FINGERPRINT}")),
        "core's certificate still"
    );

    // Filter to the 4 KiB refill draws consumed by the media stack.
    let stream: Vec<u8> = host
        .draws()
        .into_iter()
        .filter(|d| d.len() >= 1024)
        .flatten()
        .collect();
    assert!(
        drawn_id(&stream, &after.0),
        "the new user is the host's draws"
    );
    assert!(
        drawn_id(&stream, &after.1),
        "the new secret is the host's draws"
    );
}

#[test]
fn a_restart_that_changes_the_certificate_or_the_media_lines_is_refused() {
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let restart = restarted(&offer, "rstrtUser", "restartSecret0123456789ab");

    let (mut same, _) = answered(&offer);
    let mut out = Reply::new();
    let again = same.event_raw(tp::EV_RENDEZVOUS, &event_text(&offer), 3_000, &mut out);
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
    let r = moved.event_raw(tp::EV_RENDEZVOUS, &event_text(&other), 3_000, &mut out);
    assert!(
        matches!(&r, Err(f) if f.status() == Status::FAILED && f.text().contains("certificate")),
        "{r:?}"
    );

    let (mut grown, _) = answered(&offer);
    let lines = restart.replacen("m=audio ", "m=video ", 1);
    assert_ne!(lines, restart, "the media line is rewritten");
    let mut out = Reply::new();
    let r = grown.event_raw(tp::EV_RENDEZVOUS, &event_text(&lines), 3_000, &mut out);
    assert!(
        matches!(&r, Err(f) if f.status() == Status::FAILED && f.text().contains("media lines")),
        "{r:?}"
    );
}

#[test]
fn a_session_writes_no_taken_and_taken_none_writes_one_zero() {
    let (mut dial, begin) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    assert!(find(&begin, tag::TAKEN).is_empty(), "begin states no TAKEN");
    for now in [2_000_u64, 3_000, 50_000_000] {
        let mut out = Reply::new();
        dial.timer(now, &mut out).expect("timer");
        assert!(
            find(&out, tag::TAKEN).is_empty(),
            "TAKEN is the trait method's: {:?}",
            tags(&out)
        );
    }
    let mut out = Reply::new();
    crate::webrtc::taken_none(&mut out).expect("fits");
    let taken = find(&out, tag::TAKEN);
    assert_eq!(taken.len(), 1, "{:?}", tags(&out));
    assert_eq!(taken[0].1, [0_u8; 8], "TAKEN 0, reserved word 0");
}

#[test]
fn with_no_timer_due_the_wake_is_exactly_the_far_future() {
    let opening = head(&[("channel", "a"), ("channel", "b")]);
    let mut out = Reply::new();
    let mut dial = begin_raw(
        &conn(tp::CONN_DIAL, &opening, FINGERPRINT, "198.51.100.2:50000"),
        Instant::now(),
        1_000,
        &mut out,
    )
    .expect("a dialling session begins");
    let mut next = Reply::new();
    dial.emit(
        1,
        tp::E_BODY,
        tp::MSG_TEXT | tp::MSG_FIN,
        &[b"early"],
        2_000,
        &mut next,
    )
    .expect("a message held for a channel not yet open");
    let wakes: Vec<u64> = Records::new(next.as_bytes())
        .filter_map(|r| r.ok().filter(|r| r.tag == tag::WAKE_AT))
        .map(|r| r.pod::<tp::WakeAt>().expect("WAKE_AT").mono_ns)
        .collect();
    assert_eq!(wakes, [u64::MAX], "{:?}", tags(&next));
}

fn secured_on_path_1_with_path_2_verified() -> Session {
    let (_, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (mut accept, _) = answered(&offer);
    let mut out = Reply::new();
    accept
        .event_raw(
            tp::EV_PATH,
            &event_path(1, tp::PATH_NEW | tp::PATH_VERIFIED, "198.51.100.1:40000"),
            3_000,
            &mut out,
        )
        .expect("first verified path");
    assert_eq!(
        find(&out, tag::SECURE).len(),
        1,
        "SECURE requested on path 1"
    );
    accept
        .event_raw(
            tp::EV_PATH,
            &event_path(2, tp::PATH_NEW | tp::PATH_VERIFIED, "198.51.100.3:41000"),
            4_000,
            &mut Reply::new(),
        )
        .expect("a second verified path");
    accept
}

#[test]
fn rejecting_the_secured_path_fails_the_session() {
    let mut accept = secured_on_path_1_with_path_2_verified();
    let mut after = Reply::new();
    let fail = accept
        .event_raw(
            tp::EV_PATH,
            &event_path(1, tp::PATH_REJECTED, "198.51.100.1:40000"),
            5_000,
            &mut after,
        )
        .expect_err("core refused the far end's certificate");
    assert_eq!(fail.status(), Status::FAILED);
    assert_eq!(fail.code(), failed::F_PROTOCOL);
    assert!(
        find(&after, tag::PATH_BIND).is_empty() && find(&after, tag::PATH_REBIND).is_empty(),
        "no unsecured replacement bind is emitted"
    );
}

#[test]
fn an_address_denied_before_it_is_described_is_never_named() {
    let (mut dial, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (_, answer_out) = answered(&offer);
    let answer = text_of(&find(&answer_out, tag::RENDEZVOUS)[0]);
    dial.event_raw(
        tp::EV_PATH,
        &event_path(0, tp::PATH_DENIED, "198.51.100.2:50000"),
        1_500,
        &mut Reply::new(),
    )
    .expect("a denial is taken");
    let mut out = Reply::new();
    dial.event_raw(tp::EV_RENDEZVOUS, &event_text(&answer), 2_000, &mut out)
        .expect("the answer is taken");
    assert!(targets(&out).is_empty(), "{:?}", targets(&out));
}

fn records_in(bytes: &[u8]) -> Vec<Rec> {
    Records::new(bytes)
        .map(|r| {
            let r = r.expect("well framed");
            (r.tag, r.body.to_vec())
        })
        .collect()
}

/// Answers with one record of each kind, first into every room and then without a limit: whatever the first answer
/// held, no record is lost and none is written twice.
#[test]
fn every_queued_record_is_answered_exactly_once_whatever_the_room() {
    for room in (0..=512).step_by(8) {
        let (mut dial, far) = dialled_with_answer();
        dial.f.paths([(1, far.parse().unwrap())]);
        let mut now = 3_000;
        let check = (0..200)
            .find_map(|_| {
                now += 10_000_000;
                let at = dial.at(now);
                dial.f.timeout(at);
                dial.f.next_route()
            })
            .expect("a pending connectivity check");
        dial.answer(&mut Reply::new(), Mode::Other, now, None)
            .expect("the stream heads leave first");

        dial.f.paths([(7, "203.0.113.7:7000".parse().unwrap())]);
        dial.f.path_verified(7);
        dial.f.unproof(7);
        dial.f.unroute(check);
        dial.f.unrequest(Request::Bind(7));
        dial.f.unpiece(piece(1, b"message", |_| {}));
        dial.f.unterms(Terms {
            initiates: true,
            peer_fingerprint: [1; 32],
            candidates: vec!["203.0.113.8:8000".parse().unwrap()],
        });

        let mut buf = vec![0_u8; room];
        let mut tight = busbar_plugin_sdk::records::Fixed::new(&mut buf);
        let mut seen = Vec::new();
        if dial.answer(&mut tight, Mode::Other, now, None).is_ok() {
            seen = records_in(tight.as_bytes());
        }
        let mut rest = Reply::new();
        dial.answer(&mut rest, Mode::Other, now, None)
            .expect("the rest fits");
        seen.extend(records(&rest));
        for (what, wanted) in [
            ("far address", tag::PATH_TARGET),
            ("proof", tag::PATH_PROVEN),
            ("check", tag::SEND_TO),
            ("bind", tag::PATH_BIND),
            ("message", tag::STREAM_BODY),
        ] {
            let times = seen.iter().filter(|(t, _)| *t == wanted).count();
            assert_eq!(times, 1, "the {what} at room {room}");
        }
    }
}

#[test]
fn denied_targets_fail_the_session_at_capacity_while_duplicates_stay_idempotent() {
    let (mut accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let mut now = 2_000_u64;
    for i in 0..crate::framing::MAX_QUEUED {
        now += 100;
        let addr = format!("203.0.113.1:{}", 10_000 + i);
        accept
            .event_raw(
                tp::EV_PATH,
                &event_path(0, tp::PATH_DENIED, &addr),
                now,
                &mut Reply::new(),
            )
            .expect("denied target within capacity");
    }
    now += 100;
    accept
        .event_raw(
            tp::EV_PATH,
            &event_path(0, tp::PATH_DENIED, "203.0.113.1:10000"),
            now,
            &mut Reply::new(),
        )
        .expect("duplicate denial at capacity stays idempotent");
    now += 100;
    let overflow = format!("203.0.113.1:{}", 10_000 + crate::framing::MAX_QUEUED);
    let fail = accept
        .event_raw(
            tp::EV_PATH,
            &event_path(0, tp::PATH_DENIED, &overflow),
            now,
            &mut Reply::new(),
        )
        .expect_err("new distinct denial at capacity fails the session");
    assert_eq!(fail.status(), Status::FAILED);
    assert_eq!(fail.code(), failed::F_PROTOCOL);
}

/// Grows the answer room until the whole answer fits: every shorter room must keep the queued proof.
#[test]
fn a_stream_full_that_cannot_fit_rolls_the_answer_back() {
    let mut fitted = false;
    for room in (0..=1024).step_by(8) {
        let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
        dial.timer(2_000, &mut Reply::new()).expect("drain heads");
        let at = dial.at(3_000);
        for _ in 0..64 {
            dial.f.emit(1, b"x", false, at).expect("held");
        }
        assert!(dial.f.stream_full(1), "the channel is at its high water");
        dial.f.unproof(7);

        let mut buf = vec![0_u8; room];
        let mut out = busbar_plugin_sdk::records::Fixed::new(&mut buf);
        let answer = dial.emit(
            1,
            tp::E_BODY,
            tp::MSG_BINARY | tp::MSG_FIN,
            &[b"y"],
            3_000,
            &mut out,
        );
        if answer.is_ok() {
            fitted = true;
            break;
        }
        assert_eq!(
            dial.f.next_proof(),
            Some(7),
            "the failed answer kept its proof at room {room}"
        );
    }
    assert!(fitted, "the answer fits a room of 1024 bytes");
}

#[test]
fn a_reset_that_cannot_fit_is_retained_for_the_next_answer() {
    let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
    dial.timer(2_000, &mut Reply::new()).expect("drain heads");
    dial.f.fail_stream(1, "channel failed");

    let mut tiny = busbar_plugin_sdk::records::Fixed::new(&mut []);
    let err = dial.timer(3_000, &mut tiny).expect_err("no room");
    assert_eq!(err.code(), failed::F_LIMIT);

    let mut out = Reply::new();
    dial.timer(4_000, &mut out).expect("retry");
    assert_eq!(find(&out, tag::STREAM_RESET).len(), 1);
}

#[test]
fn a_call_long_after_the_plugin_opened_runs_on_real_time() {
    let idle = Duration::from_secs(5 * 60 * 60);
    let zero = Instant::now().checked_sub(idle).expect("five hours back");
    let now_ns = u64::try_from(idle.as_nanos()).expect("fits");
    let s = begin_raw(
        &conn(tp::CONN_ACCEPT, &[], FINGERPRINT, "127.0.0.1:50000"),
        zero,
        now_ns,
        &mut Reply::new(),
    )
    .expect("begins");
    let behind = Instant::now().saturating_duration_since(s.at(now_ns));
    assert!(
        behind < Duration::from_secs(60),
        "{behind:?} behind: the media stack's own instants would lie in the future"
    );
}

#[test]
fn dtls_ends_the_session_where_it_runs_and_as_a_hang_up() {
    let mut accept = secured_on_path_1_with_path_2_verified();
    for path in [1, 2] {
        let bound = event_path(path, tp::PATH_BOUND, "198.51.100.3:41000");
        accept
            .event_raw(tp::EV_PATH, &bound, 5_000, &mut Reply::new())
            .expect("core binds what was asked");
    }
    let gone = |path, addr| event_path(path, tp::PATH_GONE, addr);
    let mut out = Reply::new();
    accept
        .event_raw(tp::EV_PATH, &gone(1, "198.51.100.1:40000"), 6_000, &mut out)
        .expect("DTLS left path 1 with the rebind");
    assert!(find(&out, tag::CLOSE).is_empty());

    let mut out = Reply::new();
    accept
        .event_raw(tp::EV_PATH, &gone(2, "198.51.100.3:41000"), 7_000, &mut out)
        .expect("a close_notify is no failure");
    let closes = find(&out, tag::CLOSE);
    assert_eq!(closes.len(), 1, "{:?}", tags(&out));
    let rec = busbar_plugin_sdk::records::Rec {
        tag: tag::CLOSE,
        body: &closes[0].1,
    };
    let close = rec.pod::<tp::CloseRec>().expect("a CLOSE body");
    assert_eq!(close.how, tp::CLOSE_GRACEFUL);
}

#[test]
fn a_dialled_channel_may_be_unnamed_but_not_longer_than_an_opening_carries() {
    let long = "x".repeat(1489);
    for (label, taken) in [("", true), (&long[..1488], true), (&long[..], false)] {
        let opening = head(&[("channel", label)]);
        let mut out = Reply::new();
        let begun = begin_raw(
            &conn(tp::CONN_DIAL, &opening, FINGERPRINT, "198.51.100.1:40000"),
            Instant::now(),
            1_000,
            &mut out,
        );
        if taken {
            assert!(begun.is_ok(), "a label of {} bytes", label.len());
            assert_eq!(find(&out, tag::RENDEZVOUS).len(), 1);
        } else {
            assert!(is_refused(begun, refused::R_CONFIG));
        }
    }
}

#[test]
fn a_message_that_leaves_no_room_to_close_the_answer_never_blocks_the_ones_behind_it() {
    const MESSAGE: usize = 1000;
    for slack in (0..=64).step_by(8) {
        let opening = head(&[("channel", "a"), ("channel", "b")]);
        let mut dial = begin_raw(
            &conn(tp::CONN_DIAL, &opening, FINGERPRINT, "198.51.100.1:40000"),
            Instant::now(),
            1_000,
            &mut Reply::new(),
        )
        .expect("a dialling session begins");
        dial.timer(2_000, &mut Reply::new()).expect("drain heads");
        dial.f.unpiece(piece(2, b"behind", |_| {}));
        dial.f.unpiece(piece(1, &[7; MESSAGE], |_| {}));

        // The record's header and fixed part, the message, and a little more.
        let room = 8 + 16 + MESSAGE + slack;
        let mut seen = Vec::new();
        for now in 3_000..3_008 {
            let mut buf = vec![0_u8; room];
            let mut out = busbar_plugin_sdk::records::Fixed::new(&mut buf);
            if dial.answer(&mut out, Mode::Other, now, None).is_ok() {
                seen.extend(records_in(out.as_bytes()));
            }
        }
        let delivered = |stream: u8, end: &[u8]| {
            seen.iter()
                .any(|(t, b)| *t == tag::STREAM_BODY && b[0] == stream && b.ends_with(end))
        };
        assert!(delivered(2, b"behind"), "blocked with {slack} bytes over");
        assert!(
            delivered(1, &[7; MESSAGE]) || seen.iter().any(|(t, _)| *t == tag::STREAM_RESET),
            "the large message is delivered or its stream reset, with {slack} bytes over"
        );
    }
}

#[test]
fn an_undeliverable_message_resets_its_stream_even_after_it_closed() {
    let (mut dial, _) = dial_at("198.51.100.1:40000", FINGERPRINT);
    dial.timer(2_000, &mut Reply::new()).expect("drain heads");
    const CLOSED: u64 = 5;
    dial.f.unpiece(piece(CLOSED, b"", |p| p.end = true));
    dial.f.unpiece(piece(CLOSED, b"after the gap", |_| {}));
    dial.f.unpiece(piece(CLOSED, &[7; 4096], |_| {}));
    let mut buf = vec![0_u8; 1024];
    let mut out = busbar_plugin_sdk::records::Fixed::new(&mut buf);
    dial.answer(&mut out, Mode::Other, 3_000, None)
        .expect("answered");
    let told: Vec<u16> = records_in(out.as_bytes())
        .into_iter()
        .map(|(t, _)| t)
        .filter(|t| *t != tag::WAKE_AT)
        .collect();
    assert_eq!(told, [tag::STREAM_RESET], "never a clean end with a gap");
}

#[test]
fn dial_channel_label_with_line_break_is_refused() {
    let opening = head(&[("channel", "bad\nlabel")]);
    let Err(err) = begin_raw(
        &conn(tp::CONN_DIAL, &opening, FINGERPRINT, "198.51.100.1:40000"),
        Instant::now(),
        1_000,
        &mut Reply::new(),
    ) else {
        panic!("line break in dial label must be refused");
    };
    assert_eq!(err.code(), refused::R_CONFIG);
}

#[test]
fn split_message_is_reassembled_and_delivered_on_open_channel() {
    let (dial, offer_out) = dial_at("198.51.100.1:40000", OTHER_FINGERPRINT);
    let offer = text_of(&find(&offer_out, tag::RENDEZVOUS)[0]);
    let (accept, _) = accept_at("198.51.100.2:50000", FINGERPRINT);
    let (mut d, mut a) = (
        Core::new(dial, "198.51.100.1:40000"),
        Core::new(accept, "198.51.100.2:50000"),
    );
    let mut now = 2_000_u64;
    d.serve(&offer_out, now);
    let mut out = Reply::new();
    a.s.event_raw(tp::EV_RENDEZVOUS, &event_text(&offer), now, &mut out)
        .expect("the offer is taken");
    let answer = text_of(&find(&out, tag::RENDEZVOUS)[0]);
    a.serve(&out, now);
    let mut out = Reply::new();
    d.s.event_raw(tp::EV_RENDEZVOUS, &event_text(&answer), now, &mut out)
        .expect("the answer is taken");
    d.serve(&out, now);

    // Drive ICE until both sides bind and request DTLS.
    for _ in 0..500 {
        now += 10_000_000;
        d.timer(now);
        a.timer(now);
        loop {
            let (from_d, from_a) = (std::mem::take(&mut d.wire), std::mem::take(&mut a.wire));
            if from_d.is_empty() && from_a.is_empty() {
                break;
            }
            for (to, bytes) in from_d {
                if to == a.addr {
                    a.deliver(d.addr, &bytes, now);
                }
            }
            for (to, bytes) in from_a {
                if to == d.addr {
                    d.deliver(a.addr, &bytes, now);
                }
            }
        }
        if d.bound != 0 && a.bound != 0 && d.secured.is_some() && a.secured.is_some() {
            break;
        }
    }

    // Complete DTLS keying on both ends so SCTP opens over secured datagrams.
    let mut d_queue: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut a_queue: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut received: Vec<Vec<u8>> = Vec::new();
    let collect_sends =
        |reply: &Reply, out_q: &mut Vec<(u32, Vec<u8>)>, bodies: &mut Vec<Vec<u8>>| {
            for (t, body) in records(reply) {
                let rec = busbar_plugin_sdk::records::Rec {
                    tag: t,
                    body: &body,
                };
                if t == tag::SEND_TO {
                    let (to, bytes) = rec.pod_tail::<tp::SendTo>().expect("SEND_TO");
                    out_q.push((to.flags, bytes.to_vec()));
                } else if t == tag::STREAM_BODY {
                    bodies.push(body);
                }
            }
        };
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
    let mut r = Reply::new();
    d.s.event_raw(tp::EV_KEYING, keying.as_bytes(), now, &mut r)
        .expect("dial keyed");
    collect_sends(&r, &mut d_queue, &mut Vec::new());
    let mut r = Reply::new();
    a.s.event_raw(tp::EV_KEYING, keying.as_bytes(), now, &mut r)
        .expect("accept keyed");
    collect_sends(&r, &mut a_queue, &mut received);

    let d_path = d.bound;
    let a_path = a.bound;

    // Send a split message in two pieces: "hel" (no FIN) then "lo!" (FIN).
    let mut out1 = Reply::new();
    d.s.emit(1, tp::E_BODY, tp::MSG_TEXT, &[b"hel"], now, &mut out1)
        .expect("first piece buffered");
    collect_sends(&out1, &mut d_queue, &mut Vec::new());
    assert!(
        d.s.gathering.contains_key(&1),
        "first piece must wait in gathering"
    );

    let mut out2 = Reply::new();
    d.s.emit(
        1,
        tp::E_BODY,
        tp::MSG_TEXT | tp::MSG_FIN,
        &[b"lo!"],
        now,
        &mut out2,
    )
    .expect("second piece completes message");
    collect_sends(&out2, &mut d_queue, &mut Vec::new());
    assert!(!d.s.gathering.contains_key(&1));

    // Exchange SCTP datagrams until accept receives the reassembled "hello!".
    for _ in 0..300 {
        now += 10_000_000;
        let mut rd = Reply::new();
        d.s.timer(now, &mut rd).expect("dial timer");
        collect_sends(&rd, &mut d_queue, &mut Vec::new());
        let mut ra = Reply::new();
        a.s.timer(now, &mut ra).expect("accept timer");
        collect_sends(&ra, &mut a_queue, &mut received);

        for (flags, bytes) in std::mem::take(&mut d_queue) {
            let mut reply = Reply::new();
            a.s.datagram(a_path, flags, &bytes, now, &mut reply)
                .expect("accept datagram");
            collect_sends(&reply, &mut a_queue, &mut received);
        }
        for (flags, bytes) in std::mem::take(&mut a_queue) {
            let mut reply = Reply::new();
            d.s.datagram(d_path, flags, &bytes, now, &mut reply)
                .expect("dial datagram");
            collect_sends(&reply, &mut d_queue, &mut Vec::new());
        }
        if received.iter().any(|b| b.ends_with(b"hello!")) {
            break;
        }
    }
    assert!(
        received.iter().any(|b| b.ends_with(b"hello!")),
        "far end must receive reassembled split message 'hello!'"
    );
}

#[test]
fn a_media_frames_record_is_the_one_its_copied_bytes_make() {
    use crate::framing::Payload;
    for bytes in [&[0xf8_u8, 1, 2, 3, 4][..], &[0xc3; 1200]] {
        let copied = piece(1 << 32, bytes, |_| {});
        let kept = piece(1 << 32, b"", |p| {
            p.payload = Payload::Frame(std::sync::Arc::from(bytes));
        });
        assert_eq!(written(&kept).as_bytes(), written(&copied).as_bytes());
    }
}
