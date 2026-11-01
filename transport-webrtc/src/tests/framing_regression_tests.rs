// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Calls that once died, stalled or misreported: one-way audio, late first calls, mixed offers and full queues.

use super::*;

/// [`connected`] with another opening, the offer edited on its way to the accepting end.
fn connected_with(opening: &Opening, edit: impl Fn(&[u8]) -> Vec<u8>) -> (End, End, Instant) {
    let mut now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", opening, now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = edit(&dial.description());
    accept.f.rendezvous(&offer, now).expect("the offer");
    let answer = accept.description();
    dial.f.rendezvous(&answer, now).expect("the answer");
    let _ = (accept.terms(), dial.terms());
    key_both(&mut dial, &mut accept, &mut now);
    (dial, accept, now)
}

fn key_both(dial: &mut End, accept: &mut End, now: &mut Instant) {
    run(dial, accept, now, 3000);
    assert!(dial.bound != 0 && accept.bound != 0, "both ends bound");
    for e in [&mut *dial, &mut *accept] {
        e.verified = true;
        e.host(Some(&[7; 56]), *now).expect("keyed");
    }
    run(dial, accept, now, 3000);
}

fn two_channels() -> Opening {
    Opening {
        channels: vec!["a".into(), "b".into()],
        audio: false,
    }
}

/// The RTP packets `e` sent from its `from`th datagram on.
fn rtp_sent(e: &End, from: usize) -> Vec<Vec<u8>> {
    e.sent[from..]
        .iter()
        .filter(|r| r.lane == Lane::Clear)
        .map(|r| r.bytes().to_vec())
        .filter(|b| b.len() >= 12 && b[0] >> 6 == 2 && !(192..=223).contains(&b[1]))
        .collect()
}

/// Send room the stack has left, over every channel.
fn free_room(e: &mut End) -> usize {
    let ids: Vec<ChannelId> = e.f.channels.keys().copied().collect();
    let buffered: usize = ids
        .into_iter()
        .map(|id| {
            e.f.rtc
                .channel(id)
                .map_or(0, |mut channel| channel.buffered_amount())
        })
        .sum();
    MAX_MESSAGE - buffered
}

/// Carries datagrams both ways for 3 s, without the dialling end's timer, and shows it to `after` after each one it
/// gets.
fn acknowledge(dial: &mut End, accept: &mut End, now: &mut Instant, after: impl Fn(&mut End)) {
    for _ in 0..300 {
        *now += Duration::from_millis(10);
        if accept.f.next_timeout().is_some_and(|t| t <= *now) {
            accept.f.timeout(*now);
        }
        loop {
            let (out, back) = (owed(dial), owed(accept));
            if out.is_empty() && back.is_empty() {
                break;
            }
            let (to_accept, to_dial) = (accept.path(dial.addr), dial.path(accept.addr));
            for r in out {
                accept
                    .f
                    .datagram(to_accept, dial.addr, r.lane, r.bytes(), *now);
            }
            for r in back {
                dial.f
                    .datagram(to_dial, accept.addr, r.lane, r.bytes(), *now);
                after(dial);
            }
        }
    }
}

#[test]
fn audio_for_a_caller_that_only_sends_costs_neither_the_call_nor_its_channel() {
    let (mut dial, mut accept, mut now) = connected_with(&opening(), |offer| {
        with_line(offer, "a=sendrecv", "a=sendonly")
    });
    let media = stream_headed(&accept, b"kind: audio");
    let channel = stream_headed(&accept, b"label: ");
    for _ in 0..3 {
        let _ = accept.f.emit(media, OPUS, false, now);
        run(&mut dial, &mut accept, &mut now, 20);
    }
    assert_eq!(accept.f.failure(), None, "the association carries on");
    assert!(!accept.f.stream_failed(media), "its audio is still heard");
    accept
        .f
        .emit(channel, b"result", true, now)
        .expect("the channel is open");
    dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");
    run(&mut dial, &mut accept, &mut now, 500);
    assert_eq!(heard(&dial, 1), [b"result".to_vec()]);
    assert_eq!(heard(&accept, media), [OPUS.to_vec()]);
}

/// `offer` with a video section before or after its own.
fn with_video(offer: &[u8], first: bool) -> Vec<u8> {
    let offer = std::str::from_utf8(offer).expect("SDP is text");
    let own = |prefix| values(offer, prefix).next().expect("the attribute");
    let video = format!(
        "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\nc=IN IP4 0.0.0.0\r\na=ice-ufrag:{}\r\na=ice-pwd:{}\r\n\
         a=fingerprint:{}\r\na=setup:{}\r\na=mid:vid\r\na=sendrecv\r\na=rtcp-mux\r\n\
         a=rtpmap:96 VP8/90000\r\na=rtpmap:97 H264/90000\r\n",
        own("a=ice-ufrag:"),
        own("a=ice-pwd:"),
        own("a=fingerprint:"),
        own("a=setup:"),
    );
    let mids = own("a=group:BUNDLE ");
    let (session, sections) = offer.split_at(offer.find("m=").expect("a media section"));
    let grouped = |all: String| session.replacen(mids, &all, 1);
    let edited = if first {
        format!("{}{video}{sections}", grouped(format!("vid {mids}")))
    } else {
        format!("{}{sections}{video}", grouped(format!("{mids} vid")))
    };
    edited.into_bytes()
}

#[test]
fn an_offered_video_line_is_refused_in_an_answer_a_browser_can_parse() {
    for first in [false, true] {
        let now = Instant::now();
        let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
        let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
        let offer = with_video(&dial.description(), first);
        accept.f.rendezvous(&offer, now).expect("the offer");
        let answer = String::from_utf8(accept.description().to_vec()).expect("text");

        let lines: Vec<&str> = values(&answer, "m=").collect();
        assert_eq!(lines.len(), 3, "one line per offered line: {answer}");
        for line in &lines {
            assert!(line.split_whitespace().count() >= 4, "no format: {line:?}");
        }
        let video = lines.iter().find(|l| l.starts_with("video "));
        assert_eq!(video, Some(&"video 0 UDP/TLS/RTP/SAVPF 96"));
        let group = values(&answer, "a=group:BUNDLE ").next().expect("a group");
        assert!(!group.contains("vid"), "a refused line is in no bundle");
        assert_eq!(group.split_whitespace().count(), 2);
        let audio = answer.split("\r\nm=").find(|s| s.starts_with("audio "));
        assert!(
            audio.is_some_and(|s| s.contains("a=candidate:")),
            "the first line in use states the candidate: {answer}"
        );
    }
}

#[test]
fn an_audio_line_without_opus_is_refused_and_not_announced() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = with_line(&dial.description(), "a=rtpmap:", "a=rtpmap:111 PCMU/8000");
    accept.f.rendezvous(&offer, now).expect("the offer");
    let answer = String::from_utf8(accept.description().to_vec()).expect("text");
    assert!(
        answer.contains("m=audio 0 UDP/TLS/RTP/SAVPF 111\r\n"),
        "{answer}"
    );
    // The media stack announces its lines once it is keyed.
    accept.verified = true;
    accept.host(Some(&[7; 56]), now).expect("keyed");
    assert!(
        accept.pieces.iter().all(|p| !p.fields),
        "no opus stream to announce: {:?}",
        accept.pieces
    );
}

#[test]
fn both_descriptions_advertise_the_message_size_the_transport_carries() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = dial.description();
    accept.f.rendezvous(&offer, now).expect("the offer");
    for description in [offer, accept.description()] {
        let text = std::str::from_utf8(&description).expect("text");
        let sizes: Vec<&str> = values(text, "a=max-message-size:").collect();
        assert_eq!(sizes, ["131072"]);
    }
}

#[test]
fn a_held_message_leaves_as_soon_as_an_acknowledgement_frees_its_room() {
    let (mut dial, mut accept, mut now) = connected();
    let stream = stream_headed(&accept, b"label: ");
    let sent = [vec![1_u8; 100_000], vec![2_u8; 100_000]];
    for message in &sent {
        dial.f.emit(1, message, false, now).expect("taken");
    }
    assert_eq!(dial.f.held(1).len(), 1, "the second waits for room");
    acknowledge(&mut dial, &mut accept, &mut now, |dial| {
        assert!(
            dial.f.held(1).is_empty() || free_room(dial) < 100_000,
            "there is room and the message still waits"
        );
    });
    accept.collect();
    assert_eq!(heard(&accept, stream), sent);
}

#[test]
fn a_smaller_message_never_passes_a_larger_one_that_waits_for_room() {
    let (mut dial, mut accept, mut now) = connected_with(&two_channels(), <[u8]>::to_vec);
    dial.f
        .emit(1, &vec![1; 100_000], false, now)
        .expect("taken");
    dial.f
        .emit(1, &vec![2; 100_000], false, now)
        .expect("taken");
    dial.f.emit(2, &vec![3; 40_000], false, now).expect("taken");
    assert_eq!((dial.f.held(1).len(), dial.f.held(2).len()), (1, 1));
    acknowledge(&mut dial, &mut accept, &mut now, |dial| {
        assert!(
            dial.f.held(1).is_empty() || !dial.f.held(2).is_empty(),
            "the freed room went to the message behind"
        );
    });
    assert!(dial.f.held(1).is_empty() && dial.f.held(2).is_empty());
}

#[test]
fn small_message_on_other_channel_does_not_bypass_large_held_message() {
    let (mut dial, mut accept, mut now) = connected_with(&two_channels(), <[u8]>::to_vec);
    // Fill send room so channel 1 has a large message held.
    dial.f
        .emit(1, &vec![1; 100_000], false, now)
        .expect("taken");
    dial.f
        .emit(1, &vec![2; 100_000], false, now)
        .expect("taken");
    assert_eq!(dial.f.held(1).len(), 1);
    // Even a tiny 1-byte message on channel 2 must be held while channel 1 is waiting.
    dial.f.emit(2, &[9], false, now).expect("taken");
    assert_eq!(
        dial.f.held(2).len(),
        1,
        "small message on channel 2 must wait behind held channel 1"
    );
    acknowledge(&mut dial, &mut accept, &mut now, |dial| {
        assert!(
            dial.f.held(1).is_empty() || !dial.f.held(2).is_empty(),
            "channel 2 must not drain ahead of channel 1"
        );
    });
    assert!(dial.f.held(1).is_empty() && dial.f.held(2).is_empty());
}

#[test]
fn a_refused_channel_closes_at_the_far_end_and_leaves_nothing_behind() {
    let (mut dial, mut accept, mut now) = connected();
    let stream = stream_headed(&accept, b"label: ");
    accept.f.refuse_stream(stream);
    accept.host(None, now).expect("host");
    run(&mut dial, &mut accept, &mut now, 3000);
    assert!(
        dial.pieces.iter().any(|p| p.stream == 1 && p.end),
        "the far end sees the channel close: {:?}",
        dial.pieces
    );
    assert!(accept.f.channels.is_empty() && accept.f.failed_sids.is_empty());
    assert_eq!(accept.f.failure(), None);
}

#[test]
fn channels_that_fail_together_each_say_so_and_the_association_carries_on() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &two_channels(), now);
    dial.collect();
    let data = |id, byte| {
        Event::ChannelData(str0m::channel::ChannelData {
            id,
            binary: true,
            data: vec![byte],
        })
    };
    (dial.f.verified, dial.f.keyed) = (true, true);
    let (a, b) = (dial.f.channel_by_stream[&1], dial.f.channel_by_stream[&2]);
    for _ in 0..MAX_QUEUED - 1 {
        dial.f.event(data(a, 0));
    }
    dial.f.event(data(a, 1));
    dial.f.event(data(b, 2));
    assert_eq!(dial.f.failure(), None, "only the channels fail");
    dial.collect();
    for stream in [1, 2] {
        let failures = dial
            .pieces
            .iter()
            .filter(|p| p.stream == stream && p.failed);
        assert_eq!(failures.count(), 1, "channel {stream} fails once");
    }
}

#[test]
fn refused_keys_end_the_association() {
    let now = Instant::now();
    for (profile, material) in [(0x0001, vec![7; 60]), (0x1234, vec![7; 56])] {
        let mut e = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
        let refused = e.f.host(0, true, Some((profile, &material[..])), now);
        assert!(refused.is_err());
        assert!(
            e.f.host(0, true, None, now).is_err(),
            "core exports no second set of keys: {profile:#x}"
        );
    }
}

/// The Binding success an ICE-lite end answers a check with.
fn lite_answer(txid: &[u8; 12], to: SocketAddr, secret: &str) -> Vec<u8> {
    let SocketAddr::V4(to) = to else {
        panic!("an IPv4 address");
    };
    let mut attrs = vec![0x00, 0x20, 0, 8, 0, 1];
    attrs.extend_from_slice(&(to.port() ^ 0x2112).to_be_bytes());
    attrs.extend_from_slice(&(u32::from(*to.ip()) ^ 0x2112_A442).to_be_bytes());
    let mut message = stun_message(0x0101, (attrs.len() + 24) as u16, &attrs);
    message[8..20].copy_from_slice(txid);
    let mac = crate::crypto::test_backend::hmac_sha1_ref(secret.as_bytes(), &message);
    message.extend_from_slice(&[0, 8, 0, 20]);
    message.extend_from_slice(&mac);
    message
}

#[test]
fn an_ice_lite_callers_path_is_nominated_and_bound_by_the_accepting_end() {
    let mut now = Instant::now();
    let mut lite = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let offer = String::from_utf8(lite.description().to_vec())
        .expect("text")
        .replacen("t=0 0\r\n", "t=0 0\r\na=ice-lite\r\n", 1);
    accept.f.rendezvous(offer.as_bytes(), now).expect("offer");
    let _ = accept.terms();
    for _ in 0..1000 {
        now += Duration::from_millis(10);
        if accept.f.next_timeout().is_some_and(|t| t <= now) {
            accept.f.timeout(now);
        }
        for r in owed(&mut accept) {
            let Some(Check::Request { txid, .. }) = stun::read(r.bytes()) else {
                continue;
            };
            let answer = lite_answer(&txid, accept.addr, &lite.f.local_creds.pass);
            accept
                .f
                .datagram(r.path, lite.addr, Lane::Clear, &answer, now);
        }
        accept.collect();
    }
    let path = accept.path(lite.addr);
    assert_eq!(accept.proofs, [path], "our own nominated check proves it");
    assert_eq!(accept.requests, [Request::Bind(path)]);
}

#[test]
fn a_label_no_mirrored_channel_could_carry_fails_its_channel_alone() {
    let now = Instant::now();
    for (len, carried) in [(1488, true), (1489, false)] {
        let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &opening(), now);
        let id = dial.f.channel_by_stream[&1];
        dial.collect();
        dial.pieces.clear();
        dial.f.event(Event::ChannelOpen(id, "x".repeat(len)));
        dial.collect();
        assert_eq!(dial.pieces.len(), 1);
        assert_eq!(dial.pieces[0].fields, carried, "a label of {len} bytes");
        assert_eq!(dial.pieces[0].failed, !carried, "a label of {len} bytes");
        assert_eq!(dial.f.failure(), None);
    }
}

#[test]
fn a_message_after_an_idle_gap_is_sent_once() {
    let (mut dial, _accept, now) = connected();
    let _ = owed(&mut dial);
    let later = now + Duration::from_secs(4);
    let message = b"after a pause";
    dial.f
        .host(dial.bound, true, None, later)
        .expect("nothing was due");
    dial.f.emit(1, message, true, later).expect("sent");
    dial.f.timeout(later + Duration::from_millis(10));
    let copies = owed(&mut dial)
        .iter()
        .filter(|r| r.lane == Lane::Secured)
        .filter(|r| r.bytes().windows(message.len()).any(|w| w == message))
        .count();
    assert_eq!(copies, 1, "its retransmission timer starts when it is sent");
}

#[test]
fn held_messages_stop_at_a_byte_limit_over_all_channels() {
    let now = Instant::now();
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &two_channels(), now);
    let message = vec![7_u8; MAX_MESSAGE];
    for _ in 0..50 {
        for stream in [1, 2] {
            dial.f.emit(stream, &message, false, now).expect("taken");
            let held: usize = [1, 2]
                .iter()
                .flat_map(|&s| dial.f.held(s))
                .map(|(_, bytes)| bytes.len())
                .sum();
            assert!(held <= 8 * 1024 * 1024, "{held} bytes held");
        }
    }
    assert!(dial.f.stream_failed(1), "the channel past the limit fails");
    assert!(!dial.f.stream_failed(2), "the other one does not");
    assert_eq!(dial.f.failure(), None);
}

#[test]
fn a_nomination_the_far_end_did_not_sign_is_not_remembered() {
    let (dial, mut accept, now) = connected();
    let mut forged = last_nomination(&dial);
    let mac_end = forged.len() - 9;
    forged[mac_end] ^= 0xFF;
    let txid: [u8; 12] = forged[8..20].try_into().expect("a transaction id");
    let bound = accept.bound;
    accept
        .f
        .datagram(bound, dial.addr, Lane::Clear, &forged, now);
    assert_eq!(
        accept.f.nominating.get(&txid),
        None,
        "the genuine check with this transaction id did not nominate"
    );
}

#[test]
fn a_burst_of_audio_costs_frames_and_never_the_line() {
    let (mut dial, mut accept, mut now) = connected();
    let media = stream_headed(&accept, b"kind: audio");
    for _ in 0..600 {
        dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("taken");
    }
    assert!(!dial.f.stream_failed(MEDIA_BASE), "the line is open");
    run(&mut dial, &mut accept, &mut now, 100);
    let before = heard(&accept, media).len();
    dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");
    run(&mut dial, &mut accept, &mut now, 100);
    assert!(heard(&accept, media).len() > before, "later audio arrives");
}

#[test]
fn audio_resumes_at_its_real_time_and_marks_the_talkspurt() {
    let (mut dial, mut accept, mut now) = connected();
    let from = dial.sent.len();
    for pause in [20, 10_000, 100] {
        dial.f.emit(MEDIA_BASE, OPUS, false, now).expect("a frame");
        run(&mut dial, &mut accept, &mut now, pause);
    }
    let stamps: Vec<(u32, bool)> = rtp_sent(&dial, from)
        .iter()
        .map(|p| {
            let at = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
            (at, p[1] & 0x80 != 0)
        })
        .collect();
    let [first, second, third] = stamps[..] else {
        panic!("three frames in three packets: {stamps:?}");
    };
    assert_eq!(second.0.wrapping_sub(first.0), 960, "the next 20 ms frame");
    assert_eq!(third.0.wrapping_sub(second.0), 480_000, "ten seconds later");
    assert_eq!((second.1, third.1), (false, true), "marked after the pause");
}

#[test]
fn an_opus_frame_larger_than_a_packet_is_dropped_whole() {
    let (mut dial, mut accept, mut now) = connected();
    let media = stream_headed(&accept, b"kind: audio");
    let from = dial.sent.len();
    let mut frame = vec![0x55_u8; 1920];
    frame[0] = 0xF8;
    dial.f
        .emit(MEDIA_BASE, &frame, false, now)
        .expect("dropped");
    run(&mut dial, &mut accept, &mut now, 40);
    assert_eq!(rtp_sent(&dial, from).len(), 0, "no part of it is sent");
    dial.f
        .emit(MEDIA_BASE, &frame[..1120], false, now)
        .expect("a frame that fits");
    run(&mut dial, &mut accept, &mut now, 40);
    assert_eq!(rtp_sent(&dial, from).len(), 1);
    assert_eq!(heard(&accept, media), [frame[..1120].to_vec()]);
}

#[test]
fn a_pre_negotiated_channel_does_not_hold_the_opening_back() {
    let mut now = Instant::now();
    let audio = Opening {
        channels: Vec::new(),
        audio: true,
    };
    let mut dial = End::new(Side::Dial, "198.51.100.1:40000", &audio, now);
    let mut accept = End::new(Side::Accept, "203.0.113.9:3478", &Opening::default(), now);
    let mut api = dial.f.rtc.sdp_api();
    api.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
    api.add_channel_with_config(str0m::channel::ChannelConfig {
        label: "events".into(),
        negotiated: Some(5),
        ..Default::default()
    });
    let (offer, pending) = api.apply().expect("an offer");
    dial.f.pending = Some(pending);
    accept
        .f
        .rendezvous(offer.to_sdp_string().as_bytes(), now)
        .expect("the offer");
    let answer = accept.description();
    dial.f.rendezvous(&answer, now).expect("the answer");
    let _ = (accept.terms(), dial.terms());
    key_both(&mut dial, &mut accept, &mut now);
    let media = stream_headed(&accept, b"kind: audio");
    run(&mut dial, &mut accept, &mut now, 3000);
    let completions = accept
        .pieces
        .iter()
        .filter(|p| p.stream == media && p.fields && p.bytes() == b"opening-pending: 0\r\n");
    assert_eq!(completions.count(), 1, "{:?}", accept.pieces);
}
