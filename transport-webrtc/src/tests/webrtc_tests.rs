// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The session against core's side of IF §8.7: what `begin`, `event`, `timer` and `emit` answer, read back as
//! the records core reads. The writer is an owned `Reply`, so no host is needed; the media stack runs on the
//! unit tests' crypto module.

use busbar_plugin_sdk::records::{tag as generic, Records, Reply, Writer};
use busbar_plugin_sdk::transport::{self as tp, tag, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Status, Str};

use super::*;

/// `Session::begin` over a conn record, as core's call hands it.
fn begin_raw(
    c: &ConnInfo<'_>,
    anchor: Instant,
    now_ns: u64,
    w: &mut impl Sink,
) -> Result<Session, Fail> {
    Session::begin(&Conn::of(c), anchor, now_ns, w)
}

/// `Session::event` over an event code and its argument record, as core sends them.
trait RawEvent {
    fn event_raw(
        &mut self,
        ev: u32,
        arg: &[u8],
        now_ns: u64,
        w: &mut impl Sink,
    ) -> Result<(), Fail>;
}
impl RawEvent for Session {
    fn event_raw(
        &mut self,
        ev: u32,
        arg: &[u8],
        now_ns: u64,
        w: &mut impl Sink,
    ) -> Result<(), Fail> {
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

/// The two numbers the retired check-credential records held (D-MEDIA-GENERIC-PATH): core names no
/// connectivity-check protocol, so no answer may carry either.
const RETIRED_CHECK_TAGS: [u16; 2] = [0x0110, 0x0111];

/// Whether `out` carries a retired check-credential record.
fn names_check_credentials(out: &Reply) -> bool {
    tags(out).iter().any(|t| RETIRED_CHECK_TAGS.contains(t))
}

/// The PATH_TARGET texts of `out`, in order.
fn targets(out: &Reply) -> Vec<String> {
    find(out, tag::PATH_TARGET).iter().map(text_of).collect()
}

/// A description's check user and secret: its first `a=ice-ufrag:` and `a=ice-pwd:` values.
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

/// D-MEDIA-GENERIC-PATH: the session runs its own connectivity checks, so it hands core no check
/// credential; an accepting session has nothing to say before the offer but its wake.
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
    let unnamed = head(&[("channel", "")]);
    assert!(is_refused(
        run(conn(tp::CONN_DIAL, &unnamed, FINGERPRINT, "127.0.0.1:1")),
        refused::R_CONFIG
    ));
}

/// The far end's offer reaches an accepting session, which answers with its description and names each
/// far address the offer states as one PATH_TARGET (`ip:port`, which core judges with egress before any
/// path exists), and never a check credential.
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

    // The dialling end names the answerer's address the same way once the answer arrives.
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

/// A dialling session with the answer, and the far address it named.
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

/// The SEND_TO records of `out`: path and payload each.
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

/// Run `s`'s clock for `ms` in 10 ms steps from `now`, gathering what it sends and names.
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

/// The media stack's checks go only to a path core made for a target: to the path core answered
/// (EV_PATH(PATH_NEW)), and, for a target core denied (EV_PATH(PATH_DENIED)), nowhere, ever, and the
/// address is not named again.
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

/// Core's side of one session as these tests play it: the paths it made (id = index + 1), the
/// addresses it heard from, the paths it verified and bound, where DTLS was asked for, and the
/// datagrams it carries to the far end (destination address, bytes).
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

    /// The path for `addr`, made when there is none: its id and whether it is new.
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

    /// Act on one answer of the session as core does, and on the answers its events draw in turn.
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

    /// A datagram from `from` on the session's port: a new address makes a path (EV_PATH(PATH_NEW)
    /// first), then the session takes it.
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

/// D-MEDIA-GENERIC-PATH end to end, two sessions over a core that owns only the port, the path
/// judgement and DTLS: each names the other's address (PATH_TARGET), their media stacks run the
/// checks over the paths core made, each answers PATH_PROVEN for the pair its checks nominated (for an
/// address core heard from), asks to bind it only once core verified it, and asks for DTLS on it.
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

/// DTLS is requested on the first verified path, once, with the far end's own digest and the role its
/// description left this end.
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

/// A message part-gathered for a stream that then fails is released by the next answer, not held
/// until the session ends (no later piece for that stream may ever come).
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

/// A piece of the framing's, mutated into the kind a test needs.
fn piece(stream: u64, bytes: &[u8], mutate: impl FnOnce(&mut Piece)) -> Piece {
    let mut p = Piece {
        stream,
        payload: bytes.to_vec(),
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

/// A crypto module whose random draws are a known stream, each draw kept as it is handed out: the
/// host's `random_into` as MemIo records it (C-WEBRTC-ICE-RESTART). Every other primitive is the
/// unit tests' own.
struct Recorder {
    state: std::sync::Mutex<u64>,
    draws: std::sync::Mutex<Vec<Vec<u8>>>,
}

crypto::test_backend::delegate_backend! {
    Recorder: hmac_sha1, sha256, aes_block, seal, open;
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
        .event_raw(tp::EV_RENDEZVOUS, &event_text(offer), 2_000, &mut out)
        .expect("the offer is taken");
    (accept, out)
}

/// C-WEBRTC-ICE-RESTART (a): the check user and secret a session begins with (stated in its own
/// description, never handed to core) are bytes of the host's own draws.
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

/// C-WEBRTC-ICE-RESTART (b): a re-offer with a new check user and secret restarts ICE. The answer
/// states a new local user and secret that differ from the old, come from the host's fill (byte for
/// byte from its recorded draws), never from a source of the media stack's own, and are never handed
/// to core: the media stack runs the checks itself.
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

    // The fill's refills are the large draws; together they are the stream the media stack drew from.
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

/// A second offer that does not restart ICE stays refused, and one that restarts it but changes the
/// far end's certificate or the media lines is refused: DTLS and the mirrored streams carry over.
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

/// ROW 18 (interface move): a datagram session has no `ingest`; the one TAKEN of its `timer` answer, 0 (a timer
/// has no input), is the trait method's (`webrtc::taken_none`, first), so `Session` writes none, whether or not
/// the media stack has anything to say, and `begin`, `datagram` and `event` answers state none.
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

/// WAKE_AT is a deadline on the host's monotonic clock. With no timer due the media stack's deadline is its
/// own "never", an `Instant` a century past the first OS clock read it made, which as host nanoseconds is an
/// OS-derived value and no deadline at all. The session states the far future instead, exactly `u64::MAX`:
/// never omitted, since core keeps the last wake it was given, and this is what clears it.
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

#[test]
fn losing_or_rejecting_the_secured_path_fails_the_session() {
    for flag in [tp::PATH_GONE, tp::PATH_REJECTED] {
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
            .expect("replacement verified path");

        let mut after = Reply::new();
        let res = accept.event_raw(
            tp::EV_PATH,
            &event_path(1, flag, "198.51.100.1:40000"),
            5_000,
            &mut after,
        );
        let fail = res.expect_err("losing or rejecting the secured path fails the session");
        assert_eq!(fail.status(), Status::FAILED);
        assert_eq!(fail.code(), failed::F_PROTOCOL);
        assert!(
            find(&after, tag::PATH_BIND).is_empty() && find(&after, tag::PATH_REBIND).is_empty(),
            "no unsecured replacement bind is emitted"
        );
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
