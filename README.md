<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-transport-webrtc

First-party signed kind:transport plugin cdylib: the webrtc transport, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `transport` | `webrtc` | `busbar-transport-webrtc-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-transport-webrtc` is a `kind: transport` busbar plugin on the MIN-3 interface (`busbar-plugin-sdk`): the webrtc framer. It holds the session description, SRTP (AEAD-AES-GCM only) and SCTP data channels over a datagram session that core runs.

Core owns the UDP port (one per session), the egress judgement of every far address and DTLS, presenting the host certificate whose fingerprint arrives as `ConnInfo::local_fingerprint` (D-MEDIA-GENERIC-PATH: core reads no connectivity check). The media stack runs its own connectivity checks: the plugin names each far address its peer's description states (`PATH_TARGET`; a denied one is dropped and never sent to), sends the checks only on the paths core made (`SEND_TO`), answers `PATH_PROVEN` for the pair its checks nominated (core accepts it only for an address it heard from itself) and asks core to bind that path once core verified it (`PATH_BIND`/`PATH_REBIND`). It writes core's fingerprint into its offer or answer and asks for DTLS on the first verified path (`SECURE`, with the far end's digest from its description), and frames the media with the keying material core exports (`EV_KEYING`). SRTP runs through the host's primitives (`Host::aead_*_into`, `aes_ctr_into`, `hmac`, `random_into`), so the plugin holds no crypto of its own. `E_CLOSE` answers the final close datagrams.

Media-level ICE credentials, certificate fingerprints and DTLS setup roles override session defaults for the association. Retained path history and pending output pieces are each limited to 1,024 entries; exceeding either limit fails the association. The output limit includes channel open, close, failure and writable notifications; a data channel whose inbound messages reach it fails alone, and inbound media frames past it are dropped. A data channel at its high-water mark answers `STREAM_FULL` and, once at or below its low-water mark, `STREAM_WRITABLE`.

## Config

The framer reads no setting: `{}` (or nothing), and any key is refused. It states no endpoint (`check` declares none): the UDP port and the DTLS peer are core's. 1.5.5 had no transport section, so there is nothing to migrate.

## Build

The cdylib is `busbar-transport-webrtc-plugin` (a release build of that package); GitLab CI builds it.

## Tests

The unit tests run the media stack in place of a host on a `ring` crypto module, and drive a session through the records core reads (`Session` takes any record writer, so no host is needed). `testing/conformance/cases.toml` (the open, transport and migrate cases) is run in CI by `busbar-plugin-conformance` (busbar-release `crates/busbar-release-plugin-conformance`) against the built image (job `conformance-kind`).

The browser interop cell (`testing/webrtc-conformance`) is busbar's own `webrtc-browser` check (origin ours, not third-party conformance; Playwright is only the browser driver). busbar-release `ci/conformance.yml` runs it against core's published binary at `.busbar-ref`: `testing/conformance/webrtc-browser.sh` launches `bin/drive.mjs` natively with the locked Playwright packages and the browsers of the digest-pinned Playwright image (staged by busbar-release `conformance/instruments/playwright-stage.sh`), which boots that binary with this repo's pack and the plugins `testing/conformance/plugins` lists. Headless Chromium and Firefox offer to plane-streaming's SDP door; core terminates the call through MediaRendezvous (MIN-3 IF §12.13) and this transport, and dials a second browser page that echoes. Nothing builds core and nothing runs Python.

## Known residual: upstream copies of secrets

The plugin wipes the SRTP keying material, the derived keys and the ICE password that its own types hold (the plugin interface's wiping `SecureVec`); rendezvous diagnostics carry neither ICE password (no check credential leaves the plugin: core never receives one), and session-description buffers are wiped when released. ICE nomination ignores attributes after MESSAGE-INTEGRITY so unauthenticated trailing attributes cannot nominate (nor prove, `PATH_PROVEN`) a path. The published `str0m` crate still retains upstream secret copies. The host scrubs the plugin's input and output buffers (the keying material core wrote into `EV_KEYING` is wiped with its buffer), and the wiping witnesses that read freed memory belong to the SDK's safe test host, not to this repository.

The cipher authenticates SRTCP before updating its per-source replay window, and refuses duplicate or stale reports within the receive key epoch. On transmit, the pinned media stack's global SRTCP index must increase within its cipher key epoch; reuse or exhaustion refuses encryption and ends the association before further wire output.

## License

Apache-2.0. See [LICENSE](LICENSE).
