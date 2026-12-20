# Koo · Envelope Algorithm Workbench (Flutter Windows PoC)

[简体中文](README.md) · **English** · [![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

> An open-source, interactive teaching workbench for modern client-side
> security architecture (Windows desktop). It visually walks through the full
> attack/defense loop of **DPoP (RFC 9449) dynamic signing + SealedBox
> anonymous envelopes + AES-GCM payload stripping**, with a loopback mock
> server, a six-view dashboard and a one-click red/blue attack lab.
> **Clone-and-run · offline capable · zero external dependencies · fully
> sanitized**.
>
> License: **GPL-3.0** · See [Releases](../../releases) for version updates.

## Screenshots

| Light · Flow | Dark · Flow |
|---|---|
| <img src="docs/shot-flow-light.png" width="100%"> | <img src="docs/shot-flow-dark.png" width="100%"> |

## Architecture at a glance (dual-process crypto data flow)

```mermaid
sequenceDiagram
    participant C as Client Koo.exe (UI + background Isolate + C core)
    participant S as Server Koo.exe --server (MockServer)
    Note over C: Identity: DPoP P-256 generated inside CNG (d never born)<br/>keybox generates box sk (sk never enters the Dart heap)
    C->>S: POST /register (jwk + box public key)
    S-->>C: access_token (token bound to jwk thumbprint jkt)
    Note over C: DPoP signing: htm/htu/iat/jti/bht/ath<br/>ES256 raw r||s 64B (CNG handle)
    C->>S: GET /profile (Authorization: DPoP … + dpop JWT)
    Note over S: 13-step zero-trust chain: jkt match → verify →<br/>iat ±30s → jti replay guard → bht → ath → format 3
    alt any step fails
        S-->>C: 401 / 426 (verdict chain echoed via x-koo-trace header)
    end
    Note over S: Dynamic/static split: routing.key (random 32B) rides the<br/>payload tail; the real uuid only rides the Rayid header
    S-->>C: SealedBox payload (26-node template·placeholder uuid + routing.key)<br/>Rayid header (12B nonce + 36B ct + 16B tag)
    Note over C: Open SealedBox (X25519+HSalsa20+BLAKE2b, all in C)<br/>AES-GCM opens Rayid → real uuid → 26 template substitutions
```

> Keys and intermediates stay in memory the whole time: since v0.4 key
> plaintext (DPoP d / box sk) lives only in C buffers — the memory scanner
> is always 0-hit on key material. See the [architecture whitepaper](ARCHITECTURE_EN.md).

## Highlights

### Algorithm layer (pure Dart, byte-identical to the reference implementation)
- **DPoP request signing**: ES256 (P-256, raw r||s 64-byte signature) with
  claims `htm/htu/iat/jti/bht/ath`, compact JSON + unpadded base64url
- **libsodium-compatible SealedBox**: X25519 + XSalsa20-Poly1305
  (hand-written HSalsa20/secretbox, byte-for-byte verified against pynacl)
- **Rayid response header codec**: AES-256-GCM (12B nonce + 36B ct + 16B tag),
  key = raw 32B `routing.key` from the payload tail (rotated per response,
  no KDF), AAD label context binding
- **Vault (simulated Keystore)**: key-at-rest semantics for the device key
  file (AES-256-GCM, AAD = file name — renaming breaks it)
- Payload structure mirrors the real sample: `mihomo_yaml` (26-node template
  with placeholder uuids) + `node_access` + `routing` tail — contents fully
  synthetic (RFC-reserved `example.net` domains)

### Dual GUI (one exe, two modes via runtime args)
- `Koo.exe --server` → **mock server GUI**: status card, [Launch client]
  (spawns the client window with `--connect`), [Reset session pool], live
  feed of raw client data (authorization / dpop JWT / body), and the real
  zero-trust verification chain — accept if it verifies, reject if not,
  with ⛔ blocked cards for attacks
- `Koo.exe` → **client workbench, six views**:
  ① Flow (per-step µs timings, replay animation, single-step) ② Byte anatomy
  (clickable slices with HEX/SHA-256, press-to-reveal secrets) ③ Server view
  (health metrics + verification chain) ④ Red/Blue attack lab (replay /
  tamper tag / tamper body / bearer theft + manual unseal playground + Vault
  envelope demo) ⑤ Memory demo (VirtualQueryEx + ReadProcessMemory self-scan
  for plaintext residue — honest results) ⑥ Logs
- **Truly one-click**: opening the client pings the server; if offline it
  auto-spawns a local server window (`Koo.exe --server --port`) and waits
  until healthy. F5 also runs the full loop
- Appearance: M3 Expressive color picker (4 presets + hue slider, persisted
  to in-app `theme.json` — appearance only, no secrets); theme follows the
  system light/dark; **UI languages: 简体中文 / 繁體中文 / English (auto
  detect by default)**, selectable in Settings
- Body font: Microsoft YaHei (consistent weights); Consolas only in data areas
- Zero-Disk: keys/tokens/uuids live in memory only and are wiped after use —
  no persistence touches secrets; the only stored file is the appearance &
  language preference (`theme.json`, no sensitive data)
- Dependencies kept current: material_ui 1.14 · pointycastle 4.0 · ffi 2.2
  (Dependabot watches weekly)

## Quick start (dual GUI, same exe)

```bash
flutter pub get
flutter test          # fixed vectors + closed-loop e2e + attacks + regressions
                      # (native parity tests auto-skip without the DLL)
flutter build windows # or: flutter run -d windows (client mode)
```

Then:

```bat
Koo.exe --server    :: start the mock server GUI first
Koo.exe             :: open the client workbench (or click "Launch client"
                    ::  in the server window — it passes --connect for you)
```

Opening the client alone also works: it auto-spawns the local server when
offline. Both sides can run on two LAN machines (set the peer IP in the
client address bar).

## Testing

| Layer | Content | Dependencies |
|---|---|---|
| `test/crypto_self_test.dart` | X25519/HSalsa20/secretbox/SealedBox/Poly1305/AES-GCM/ES256 fixed vectors (generated by `tool/gen_vectors.py` with pynacl+pycryptodome) | none |
| `test/dpop_test.dart` | JWT structure, claim order, verify, tamper rejection | none |
| `test/loop_e2e_test.dart` | full loop + three attacks + replay (incl. expired-iat case) + 426/jkt/wrong-batch MAC | none |
| `tool/golden_check.dart` | (optional) golden check against real captured samples | local workspace only |

## Sanitization statement

The repo contains **zero real data**: protocol constants (route IDs / client
key / AAD label / placeholder uuid) are synthetic and centralized in
`lib/core/protocol_config.dart` (injectable via constructor); node domains use
`*.mirror.example.net`; identity values are generated at runtime. The protocol
**structure** (claim set, byte layout, JSON field names, header list) stays
1:1 with the reference implementation.

## Repository layout

```
lib/
├─ main.dart / theme.dart        # entry + M3 Expressive themes (system-follow)
├─ core/                          # ★ algorithm layer (no IO/UI, testable)
│  ├─ protocol_config.dart        # sanitized central config
│  ├─ b64url / salsa / poly1305 / x25519 / secretbox / sealedbox
│  ├─ es256 / dpop / rayid / koo_client / wipe / rand
│  ├─ vault.dart                  # simulated Keystore envelope (AAD=filename)
│  ├─ runtime_mode.dart           # dual mode: FFI-parse --server/--connect
│  ├─ loop_runner.dart            # background-isolate full loop (no UI jank)
│  ├─ memory_scanner.dart         # residue self-scan (VirtualQueryEx FFI)
│  └─ l10n.dart                   # zh-Hans / zh-TW / English, auto-detect
├─ server/
│  ├─ mock_server.dart            # loopback server (verify chain + records)
│  └─ payload_template.dart       # real-structure payload mirror (synthetic)
└─ ui/
   ├─ app_shell.dart              # NavigationRail six views + settings (client)
   ├─ server_home.dart            # ★ server GUI (--server)
   ├─ flow_view.dart  anatomy_view.dart  server_view.dart
   ├─ attack_lab_view.dart  memory_view.dart  log_view.dart
   ├─ settings_view.dart  theme_picker.dart  theme_settings.dart
   ├─ anatomy_widgets.dart  workbench_controller.dart
test/  tool/                      # tests & tools (tool/koo_server.dart = headless CLI alternative)
```

## Roadmap

- [x] Red/blue attack lab (replay / tamper×2 / bearer theft)
- [x] Vault (simulated Keystore) envelope demo
- [x] Memory residue self-scanner (VirtualQueryEx + ReadProcessMemory)
- [x] Server/client dual GUI (one exe, runtime modes)
- [x] crypto_core v0.2 C core (compiled into the exe): VirtualAlloc +
  **VirtualLock** page locking + SecureZeroMemory wipe; monocypher
  X25519/BLAKE2b (constant-time) + CNG AES-GCM / random / SHA-256;
  Dart fallback kept, native↔Dart parity tests run in CI
- [x] crypto_core v0.3: fully native XSalsa20-Poly1305 **secretbox and
  SealedBox composition** (esk/shared/boxkey/nonce intermediates are generated
  and wiped inside C, byte-verified against libsodium) + ES256 via CNG key
  handle (d non-exportable, signatures cross-verified with pointycastle)
- [x] crypto_core v0.4: **long-lived key handles** — DPoP d generated inside
  CNG (never born anywhere), box sk held in a C-side keybox (open via
  `koo_sealedbox_open_h`); key-material plaintext is always 0-hit in the
  memory scanner; ES256 verification moved to CNG (public-key import +
  BCryptVerifySignature)
- [x] Bilingual whitepaper ([ARCHITECTURE.md](ARCHITECTURE.md) /
  [ARCHITECTURE_EN.md](ARCHITECTURE_EN.md))

## Releasing (maintainers)

1. Bump `pubspec.yaml` version if needed
2. `flutter test` green → `flutter analyze` clean
3. `flutter build windows --release`
4. Package (keep the repo single-folder; zip goes outside it):
   `tar -a -cf ../Koo-<ver>-win-x64.zip -C build/windows/x64/runner/Release .`
5. `git tag -a v<ver> -m "…"` → `git push origin main --tags`
6. Write the release notes on the GitHub Releases page (pushing the tag makes
   `release.yml` build & publish automatically; or
   `gh release create v<ver> ../Koo-<ver>-win-x64.zip` manually)

## Known limitations

- Unsigned exe → Windows SmartScreen may warn (signing requires a cert)
- Pure-Dart managed heap cannot guarantee zero stale copies (the memory demo
  reports hits honestly; the C-core roadmap resolves this)
- Cross-machine deployments need clock skew ≤ 30s (the iat window)

## License

[GPL-3.0](LICENSE)
