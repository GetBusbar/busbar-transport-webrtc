// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies the plugin's wire transcript byte-for-byte against `wire_golden.txt`.

mod golden;

use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::transport::{self as tp, ConnInfo, KeyingRec, PathRec};
use busbar_plugin_sdk::types::{Bytes, Str};
use golden::{transport, Act, Step, ACCEPT, DIAL};

const FINGERPRINT: &str =
    "sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

const OFFER: &str = "v=0\r\n\
o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE 0\r\n\
a=msid-semantic: WMS\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
c=IN IP4 0.0.0.0\r\n\
a=ice-ufrag:abcd\r\n\
a=ice-pwd:aaaaaaaaaaaaaaaaaaaaaaaa\r\n\
a=fingerprint:sha-256 FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00\r\n\
a=setup:actpass\r\n\
a=mid:0\r\n\
a=sctp-port:5000\r\n\
a=max-message-size:262144\r\n\
a=candidate:1 1 udp 2130706431 198.51.100.1 40000 typ host\r\n";

fn head(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut w = Reply::new();
    for (n, v) in pairs {
        w.put_pair(tag::PAIR, n, v.as_bytes()).unwrap();
    }
    w.as_bytes().to_vec()
}

fn conn<'a>(
    role: u32,
    flags: u32,
    head: &'a [u8],
    fingerprint: &'a str,
    local: &'a str,
) -> ConnInfo<'a> {
    ConnInfo {
        role,
        flags,
        alpn: Str::new(""),
        sni: Str::new(""),
        peer: Str::new(""),
        local: Str::new(local),
        tls_peer_cert: Bytes::EMPTY,
        leftover: Bytes::EMPTY,
        head: Bytes::new(head),
        local_fingerprint: Str::new(fingerprint),
        mono_ns: 1_000_000_000,
    }
}

fn event_path(path: u32, flags: u32, addr: &str) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod_tail(
        tp::tag::EVENT_PATH,
        &PathRec { path, flags },
        addr.as_bytes(),
    )
    .unwrap();
    w.as_bytes().to_vec()
}

fn event_keying(path: u32, profile: u32, material: &[u8]) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod_tail(
        tp::tag::EVENT_KEYING,
        &KeyingRec { path, profile },
        material,
    )
    .unwrap();
    w.as_bytes().to_vec()
}

fn event_text(text: &str) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_text(busbar_plugin_sdk::records::tag::TEXT, text)
        .unwrap();
    w.as_bytes().to_vec()
}

fn emit<'a>(stream: u64, pieces: u32, arg: u32, parts: &'a [&'a [u8]]) -> Step<'a> {
    Step::Emit {
        stream,
        pieces,
        arg,
        credit: 0,
        parts,
    }
}

/// RFC 7714 §14.2 `SRTP_AEAD_AES_128_GCM`.
const SRTP_AEAD_AES_128_GCM: u32 = 0x0007;

fn pair_acts() -> Vec<Act<'static>> {
    const FILL: &[&[u8]] = &[b"fill"];
    const HIGH_WATER: usize = 64;
    let mut acts: Vec<Act<'static>> = (0..HIGH_WATER)
        .map(|_| Act::Emit {
            end: DIAL,
            stream: 2,
            pieces: tp::E_BODY,
            arg: tp::MSG_BINARY | tp::MSG_FIN,
            parts: FILL,
        })
        .collect();
    acts.extend([
        Act::Settle(5_000),
        Act::Emit {
            end: DIAL,
            stream: 1,
            pieces: tp::E_BODY,
            arg: tp::MSG_TEXT | tp::MSG_FIN,
            parts: &[b"hello from the dialling end"],
        },
        Act::Emit {
            end: ACCEPT,
            stream: 1,
            pieces: tp::E_BODY,
            arg: tp::MSG_BINARY | tp::MSG_FIN,
            parts: &[b"hello from the accepting end"],
        },
        Act::Settle(1_000),
        Act::Remap("198.51.100.3:40001"),
        Act::Settle(20_000),
        Act::Emit {
            end: ACCEPT,
            stream: 2,
            pieces: tp::E_RESET,
            arg: 0,
            parts: &[],
        },
        Act::Emit {
            end: DIAL,
            stream: 1,
            pieces: tp::E_REFUSE,
            arg: 503,
            parts: &[b"busy"],
        },
        Act::Settle(2_000),
        Act::Emit {
            end: DIAL,
            stream: 0,
            pieces: tp::E_CLOSE,
            arg: tp::CR_NORMAL,
            parts: &[],
        },
        Act::Settle(5_000),
    ]);
    acts
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_transport_webrtc::PLUGIN;
    let local = "198.51.100.2:50000";
    let dial_head = head(&[("media", "audio"), ("channel", "chat")]);
    let channels = head(&[("channel", "a"), ("channel", "b")]);
    let video = head(&[("media", "video")]);
    let empty_label = head(&[("channel", "")]);
    let nothing = head(&[]);
    let offer = event_text(OFFER);
    let junk = event_text("this is not a session description");
    let found = event_path(1, tp::PATH_NEW, "198.51.100.1:40000");
    let verified = event_path(1, tp::PATH_NEW | tp::PATH_VERIFIED, "198.51.100.1:40000");
    let bound = event_path(1, tp::PATH_BOUND, "198.51.100.1:40000");
    let denied = event_path(0, tp::PATH_DENIED, "198.51.100.1:40000");
    let bad_addr = event_path(2, tp::PATH_NEW, "not an address");
    let gone = event_path(1, tp::PATH_GONE, "");
    let keying = event_keying(1, SRTP_AEAD_AES_128_GCM, &[7; 56]);
    let pair_opening = head(&[("channel", "chat"), ("channel", "bulk")]);
    let acts = pair_acts();
    let steps = [
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_ACCEPT,
            &[],
            FINGERPRINT,
            local,
        )),
        Step::Event {
            ev: tp::EV_RENDEZVOUS,
            arg: &offer,
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &found,
        },
        Step::Timer,
        Step::Datagram {
            path: 1,
            flags: 0,
            bytes: &[
                0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
            ],
        },
        Step::Datagram {
            path: 9,
            flags: 0,
            bytes: b"stray",
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &verified,
        },
        Step::Timer,
        Step::Event {
            ev: tp::EV_PATH,
            arg: &bound,
        },
        Step::Event {
            ev: tp::EV_KEYING,
            arg: &keying,
        },
        Step::Datagram {
            path: 1,
            flags: tp::DG_SECURED,
            bytes: &[0x80; 40],
        },
        emit(1, tp::E_BODY, tp::MSG_TEXT | tp::MSG_FIN, &[b"hello"]),
        emit(1, tp::E_BODY, tp::MSG_BINARY, &[b"he"]),
        emit(1, tp::E_BODY, tp::MSG_BINARY | tp::MSG_FIN, &[b"llo"]),
        emit(
            1,
            tp::E_HEAD | tp::E_BODY,
            tp::MSG_TEXT | tp::MSG_FIN,
            &[b"", b"set"],
        ),
        emit(1, tp::E_BODY, 0x100, &[b"x"]),
        emit(7, tp::E_BODY, tp::MSG_TEXT | tp::MSG_FIN, &[b"nowhere"]),
        emit(1, tp::E_HEAD | tp::E_END, 0, &[b"", b""]),
        emit(1, tp::E_REFUSE, 503, &[b"busy"]),
        emit(1, tp::E_REFUSE, 200, &[b"no"]),
        emit(1, tp::E_RESET, 0, &[]),
        emit(7, tp::E_RESET, 0, &[]),
        emit(1, tp::E_HEAD | tp::E_RESET, 0, &[b"", b""]),
        emit(1, tp::E_FLUSH, 0, &[]),
        Step::Event {
            ev: tp::EV_PATH,
            arg: &bad_addr,
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &gone,
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &denied,
        },
        Step::Event {
            ev: tp::EV_RENDEZVOUS,
            arg: &junk,
        },
        Step::Event {
            ev: tp::EV_RENDEZVOUS,
            arg: b"",
        },
        Step::Event {
            ev: 99,
            arg: &found,
        },
        Step::Event {
            ev: tp::EV_PATH,
            arg: &junk,
        },
        Step::Timer,
        emit(0, tp::E_CLOSE, tp::CR_NORMAL, &[]),
        Step::Timer,
        Step::Drop,
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &dial_head,
            FINGERPRINT,
            local,
        )),
        Step::Event {
            ev: tp::EV_RENDEZVOUS,
            arg: &junk,
        },
        Step::Event {
            ev: tp::EV_KEYING,
            arg: &keying,
        },
        Step::Timer,
        Step::Drop,
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &channels,
            FINGERPRINT,
            local,
        )),
        emit(1, tp::E_BODY, tp::MSG_TEXT | tp::MSG_FIN, &[b"early"]),
        emit(2, tp::E_BODY, tp::MSG_TEXT | tp::MSG_FIN, &[b"early"]),
        Step::Timer,
        Step::Drop,
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &video,
            FINGERPRINT,
            local,
        )),
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &empty_label,
            FINGERPRINT,
            local,
        )),
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_DIAL,
            &nothing,
            FINGERPRINT,
            local,
        )),
        Step::Begin(conn(tp::ROLE_DATAGRAM, 0, &[], FINGERPRINT, local)),
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_ACCEPT | tp::CONN_DIAL,
            &[],
            FINGERPRINT,
            local,
        )),
        Step::Begin(conn(tp::ROLE_DATAGRAM, tp::CONN_ACCEPT, &[], "", local)),
        Step::Begin(conn(
            tp::ROLE_DATAGRAM,
            tp::CONN_ACCEPT,
            &[],
            FINGERPRINT,
            "nowhere",
        )),
        Step::Begin(conn(tp::ROLE_SERVER, 0, &[], FINGERPRINT, local)),
        Step::Pair {
            opening: &pair_opening,
            fingerprint: FINGERPRINT,
            dial: local,
            accept: "203.0.113.9:3478",
            acts: &acts,
        },
    ];
    let mut wire = transport(plugin, b"{}", &steps);
    wire += &transport(plugin, br#"{"bogus":1}"#, &[]);
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}

#[test]
fn host_backend_srtp_seal_and_open_preserve_aad_and_plaintext() {
    use busbar_plugin_sdk::host::{alg, crypto_status};
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
    use busbar_transport_webrtc::crypto::Backend;

    const EXPECTED_KEY: [u8; 16] = [0x11; 16];
    const EXPECTED_NONCE: [u8; 12] = [0x22; 12];
    const EXPECTED_AAD: &[u8] = b"rtp-header-aad";
    const EXPECTED_PLAIN: &[u8] = b"srtp-audio-payload";
    const TAG: [u8; 16] = [0xaa; 16];

    struct CheckHost;

    impl HostCrypto for CheckHost {
        fn crypto(r: &Req<'_>) -> CryptoOut {
            match r.alg {
                alg::AEAD_SEAL_EXPLICIT => {
                    assert_eq!(r.key, EXPECTED_KEY);
                    assert_eq!(r.aux, EXPECTED_NONCE);
                    assert_eq!(
                        r.aad, EXPECTED_AAD,
                        "aad must reach HostExt::aead_seal_explicit_into"
                    );
                    assert_eq!(
                        r.data, EXPECTED_PLAIN,
                        "plaintext must reach HostExt::aead_seal_explicit_into"
                    );
                    let mut out: Vec<u8> = r.data.iter().map(|b| b ^ 0x55).collect();
                    out.extend_from_slice(&TAG);
                    CryptoOut::written(out.len(), |dst| {
                        dst.copy_from_slice(&out);
                        Ok(())
                    })
                }
                alg::AEAD_OPEN => {
                    assert_eq!(r.key, EXPECTED_KEY);
                    assert_eq!(r.aux, EXPECTED_NONCE);
                    assert_eq!(
                        r.aad, EXPECTED_AAD,
                        "aad must reach HostExt::aead_open_into"
                    );
                    let (ct, tag) = r.data.split_at(r.data.len() - TAG.len());
                    assert_eq!(tag, TAG);
                    let plain: Vec<u8> = ct.iter().map(|b| b ^ 0x55).collect();
                    CryptoOut::written(plain.len(), |dst| {
                        dst.copy_from_slice(&plain);
                        Ok(())
                    })
                }
                _ => CryptoOut::status(crypto_status::UNAVAILABLE),
            }
        }
        fn random(_out: &mut [u8]) -> Result<(), u32> {
            Err(crypto_status::UNAVAILABLE)
        }
        fn hmac_sha256_parts(_key: &[u8], _parts: &[&[u8]]) -> Result<[u8; 32], u32> {
            Err(crypto_status::UNAVAILABLE)
        }
        fn digest_stream(_alg: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(crypto_status::UNAVAILABLE)
        }
    }

    let h = host::<CheckHost>();
    let mut sealed = Vec::new();
    let mut opened = Vec::new();
    busbar_plugin_sdk::host_side::entry::guard_fixed(0, 0, &mut [], |_| {
        assert!(Backend::seal(
            &h,
            &EXPECTED_KEY,
            &EXPECTED_NONCE,
            EXPECTED_AAD,
            EXPECTED_PLAIN,
            &mut sealed
        ));
        assert_eq!(sealed.len(), EXPECTED_PLAIN.len() + TAG.len());

        assert!(Backend::open(
            &h,
            &EXPECTED_KEY,
            &EXPECTED_NONCE,
            EXPECTED_AAD,
            &sealed,
            &mut opened
        ));
        assert_eq!(opened, EXPECTED_PLAIN);
    })
    .expect("entry guard");
}
