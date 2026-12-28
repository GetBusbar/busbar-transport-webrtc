# busbar-transport-webrtc

The `webrtc` transport for Busbar 1.6.0 handles ICE, SRTP and SCTP data channels over a datagram session that Busbar core runs. It is linked into the default Busbar 1.6.0 binary. Core-only builds can load it as a signed drop-in plugin instead.

| Kind | Module / Alias | Crate | Busbar | License |
|---|---|---|---|---|
| `transport` | `webrtc` | `busbar-transport-webrtc` (logic, linked) · `busbar-transport-webrtc-plugin` (signed `cdylib`) | 1.6.0 | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

## Overview

`busbar-transport-webrtc` is a `kind: transport` plugin on the MIN-3 plugin interface (`busbar-plugin-sdk`). It does not perform network I/O itself (sans-IO). It holds no DTLS state and has no cryptography of its own.

**Responsibilities**

| Owner | Responsibility |
|---|---|
| Core | Owns the UDP port (one per session). Decides whether each far address is allowed for egress. Runs DTLS and presents the host certificate, whose fingerprint arrives as `ConnInfo::local_fingerprint`. Core does not read connectivity checks. |
| Plugin (framer) | Parses and writes the session description. Runs the media stack's own connectivity checks. Frames media (SRTP) and data channels (SCTP) using the keying material that core exports. |

**Path and DTLS flow**

- **`PATH_TARGET`:** the plugin names up to 32 distinct UDP addresses in description order. If core denies an address, the plugin drops it and never sends to it.
- **`SEND_TO`:** connectivity checks are sent only on paths that core created.
- **`PATH_PROVEN`:** the plugin reports the pair its checks nominated. Core accepts the pair only for an address it heard from itself.
- **`PATH_BIND` / `PATH_REBIND`:** after core verifies the path, the plugin asks core to bind it. When the nominated pair moves to another path, during the call or after an ICE restart, the plugin asks for a rebind and core takes DTLS along. No other path is asked for until the one running DTLS is bound.
- **`SECURE`:** the plugin writes core's fingerprint into its offer or answer. It then asks for DTLS on the first verified path, passing the far end's digest from its description.
- **ICE role:** a dialled session nominates, and so does an accepted one whose offer is ICE-lite. Otherwise the far end nominates.
- **`EV_KEYING`:** core delivers the exported keying material that SRTP framing uses. Material the plugin refuses ends the association.
- **`PATH_GONE` / `PATH_REJECTED`:** core drops the path running DTLS when the far end closes DTLS, and the plugin answers `CLOSE`. A rejected certificate is a protocol failure.
- **`E_CLOSE`:** the plugin returns the final datagrams or reports `F_LIMIT` if they do not fit.

**Media and crypto**

- A dialled session can offer at most one audio line. A second audio declaration is refused.
- SRTP supports AEAD-AES-GCM only.
- Opus is the only codec. An offered line without it, video included, is refused with port 0 and left out of the bundle.
- Audio is sent only on lines the far end receives on. A frame larger than one RTP payload (1,120 bytes) is dropped. After a pause, RTP time advances by the pause and the packet carries the marker bit.
- SRTP uses the host's primitives (`Host::aead_*_into`, `aes_ctr_into`, `hmac`, `random_into`).
- ICE credentials, ICE restarts and SCTP use the host's random source. `open` points the `str0m-proto` and `sctp-proto` random sources at the host (`set_fill`). The shipped plugin builds no DTLS engine.
- Media-level ICE credentials, certificate fingerprints and DTLS setup roles override the session defaults for that association.

**Limits and backpressure**

- Retained path history is limited to 1,024 entries, and so are pending output pieces. Exceeding either limit fails the association.
- The output limit also counts channel opens. Channel close, failure and writable notifications have 1,024 entries of their own beyond it, so channels that stop together each say so.
- If a data channel's inbound messages reach the output limit, only that channel fails. Inbound media frames past the limit are dropped.
- A data channel message is at most 128 KiB (inbound and outbound), which descriptions advertise as `a=max-message-size`. An empty message fails its channel, because the media stack cannot send one.
- An association admits at most 64 concurrent data channels; excess channels opened by the far end are closed immediately.
- An association holds at most 256 messages per channel and 8 MiB over all channels (including partly gathered messages) for want of send room. The channel that reaches either limit fails.
- A session description is at most 32 KiB, with at most 128 `a=rtpmap:` attributes per media section and a remote `a=ice-ufrag:` of at most 119 bytes. Prolonged ICE disconnect terminates the association after 30 s.
- A channel label may be empty and is at most 1,488 bytes. A longer one fails its channel, or refuses the dial that names it.
- A failed or refused data channel is reset, so the far end sees it close.
- An offer with audio and channels waits for the first channel to open, for up to two seconds once SCTP is up. A pre-negotiated channel never announces itself.
- A data channel at its high-water mark answers `STREAM_FULL`. Once it drops to or below its low-water mark, it answers `STREAM_WRITABLE`.

**Security properties**

- **Key wiping:** the plugin wipes the SRTP keying material, the derived keys and the ICE password held by its own types. It uses the plugin interface's wiping `SecureVec` for this. Session-description buffers are wiped when released.
- **Buffer scrubbing:** the host scrubs the plugin's input and output buffers. This includes the keying material core writes into `EV_KEYING`.
- **No credential leaks:** no check credential leaves the plugin, and core never receives one. Rendezvous diagnostics carry neither ICE password.
- **ICE nomination:** a nomination counts only once its `MESSAGE-INTEGRITY` holds, and attributes after `MESSAGE-INTEGRITY` are ignored. Unauthenticated attributes therefore cannot nominate or prove (`PATH_PROVEN`) a path.
- **SRTCP receive:** the cipher authenticates SRTCP before updating its per-source replay window. It refuses duplicate or stale reports within the receive key epoch.
- **SRTCP transmit:** the pinned media stack's global SRTCP index must increase within its cipher key epoch. If the index would be reused or is exhausted, encryption is refused and the association ends before any further wire output.
- **Known residual:** the published `str0m` crate still keeps its own copies of some secrets.

## Configuration (Busbar 1.6.0)

The default Busbar 1.6.0 binary links `webrtc`, so no plugin loading is needed. Core-only builds load it as a signed drop-in plugin: put the signed `busbar-transport-webrtc-plugin` tarball into the plugins directory and enable plugin loading.

```yaml
# Only for core-only builds; the default 1.6.0 binary links webrtc.
plugins:
  enabled: true
  dir: plugins
```

**Plugin settings:** the framer reads no settings. Its configuration is `{}` (or omitted), and any key is refused. It declares no endpoint: `check` declares none, because the UDP port and the DTLS peer belong to core.

**Serving WebRTC:** a stream route must meet these conditions, or core answers *unavailable*:

- The route declares media support.
- The build includes a datagram transport. `webrtc` provides one in the default binary.
- The configured crypto provider supports datagram TLS (DTLS).

**Route IDs** are decimal `u32` values. The streaming SDP route used by the browser interop cell is route `"2"`. For a working core configuration, see `testing/webrtc-conformance/core/config.yaml`.

## Upgrading from 1.5.5

Busbar 1.5.5 had no transport section, so there is nothing to migrate. The `webrtc` alias is registered as the plugin's former name, so configurations that name `webrtc` keep resolving.

## Building & Testing

The workspace has two crates:

- **`transport-webrtc`** (`busbar-transport-webrtc`): the logic, an `rlib`. A build that links it registers `PLUGIN`.
- **`transport-webrtc-plugin`** (`busbar-transport-webrtc-plugin`): a thin `cdylib` that exports the same header as its single symbol, `busbar_plugin`.

The workspace requires Rust 1.98 or later and forbids `unsafe` code. The only `unsafe` token in the image is inside the SDK's own `export!` macro.

```sh
# Drop-in plugin image (cdylib)
cargo build --release -p busbar-transport-webrtc-plugin

# Unit tests and the wire golden recorder
cargo test --workspace
```

- **Unit tests:** the media stack uses a pure-`std` reference crypto backend. Host crypto integration is exercised separately by the browser suite against core. A session is driven through the records core reads, so no host is needed (`Session` accepts any record writer that reports its room).
- **Golden recorder:** the test-only `golden` feature of `busbar-transport-webrtc` provides the SDK host side for the wire golden recorder (`transport-webrtc-plugin/tests/golden`). The plugin crate's dev-dependency enables it, and no shipped build includes it.
- **Plugin conformance:** `testing/conformance/cases.toml` defines the open, transport and migrate cases. The plugin conformance harness runs them against the built image.

### Browser interop

The browser interop cell (`testing/webrtc-conformance`) is Busbar's own `webrtc-browser` check. Playwright serves only as the browser driver.

- **Launcher:** `testing/conformance/webrtc-browser.sh` runs `bin/drive.mjs` natively, using the locked Playwright packages.
- **Browsers:** the staged browsers come from a digest-pinned Playwright image. The launcher expects the Playwright staging at `/opt/busbar-conformance/webrtc`.
- **Required environment:**

  | Variable | Purpose |
  |---|---|
  | `BUSBAR_BIN` | The published Busbar binary to boot |
  | `CONFORMANCE_OUT` | Output directory for results |
  | `BUSBAR_CONFORMANCE_SELF_PACK` | Path to this repository's packed transport archive |
  | `BUSBAR_CONFORMANCE_PLUGINS_DIR` | Directory containing `<name>.tar.gz` for each entry in `testing/conformance/plugins` except `busbar-plane-streaming`, which the required `webrtc-conformance-relay.tar.gz` replaces |

- **What happens:** the launcher boots the binary with this repo's pack and the listed plugins. Headless Chromium and Firefox send offers to the streaming plane's SDP route. Core terminates the call through MediaRendezvous and this transport. It then dials a second browser page that echoes the media back.
- **What it does not do:** it never builds core and runs no Python.

### Patched media stack

`str0m`, `str0m-proto` and `is` are patched to a fork of the str0m 0.24.1 workspace. The fork adds a host random fill (`set_fill`), makes `rand` optional, and backports three upstream fixes: the STUN integrity offset, zero-length TWCC runs and conflicting RTX apt values. Upstream work:

- [algesten/str0m#1207](https://github.com/algesten/str0m/pull/1207)
- [algesten/str0m#1170](https://github.com/algesten/str0m/pull/1170)

The published crates can't be used instead: they would bring back a DTLS engine and a non-host random source. `sctp-proto` is patched in the root `Cargo.toml` to upstream git rev `6f2df1bb` (past 0.11.0, without its default `rand` feature, carrying DoS fixes while awaiting crates.io 0.11.1).

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
