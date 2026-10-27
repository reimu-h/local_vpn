# LAN VPN — Zero-Cloud Cross-Platform Traffic Delegation (Android, iOS & CLI)

**LAN VPN** is a local-network VPN application for **Android**, **iOS**, and **Linux/macOS CLI** that runs **100% on a local area network (Wi-Fi / Ethernet / Hotspot)** with zero cloud control servers, zero external coordination, and zero root/jailbreak requirements.

Any device on the LAN can act as:
- **Client**: Captures system traffic via the OS VPN TUN interface (`VpnService` on Android, `NEPacketTunnelProvider` on iOS), encrypts it with **WireGuard** (`boringtun`), and sends it over UDP to a paired Gateway on the LAN.
- **Gateway (Exit Node)**: Receives encrypted WireGuard packets from one or more LAN Clients, terminates their TCP/UDP/ICMP/DNS flows inside an embedded userspace TCP/IP stack (`smoltcp` with `any_ip = true`), and forwards outbound connections through the Gateway's own uplink (such as cellular data or another network interface) using userspace NAT.

---

## Repository Layout

```text
local_vpn/
├── core/
│   ├── Cargo.toml                  # Rust workspace (lanvpn, lanvpn-cli, uniffi-bindgen)
│   ├── lanvpn/                     # Shared Rust core library (cdylib + staticlib + rlib)
│   │   ├── src/
│   │   │   ├── lib.rs              # Module root & protocol constants
│   │   │   ├── wg/                 # Multi-peer WireGuard responder (gateway) & initiator (client)
│   │   │   ├── netstack/           # Userspace NAT (smoltcp any_ip TCP/UDP/ICMP + DNS interception)
│   │   │   ├── pairing/            # Noise_XX_25519_ChaChaPoly_BLAKE2s TCP pairing + commit-reveal 6-digit SAS + QR URI
│   │   │   ├── dns.rs              # Gateway DNS responder (OS resolver for A/AAAA, uplink DNS for other types)
│   │   │   ├── routes.rs           # Exact CIDR prefix subtraction (include \ exclude)
│   │   │   ├── sockopt.rs          # Android network handle binding, iOS IP_BOUND_IF, Linux SO_BINDTODEVICE
│   │   │   ├── tun.rs              # Async TUN reader/writer (raw IP + 4-byte iOS utun packet info)
│   │   │   ├── store.rs            # Durable JSON state (identity, peers, routing settings) with backup copy
│   │   │   └── ffi.rs              # UniFFI 0.32 exports for Kotlin and Swift
│   │   └── tests/e2e.rs            # End-to-end tests (pairing, WireGuard, TCP bulk, UDP, DNS, ICMP)
│   ├── lanvpn-cli/                 # Desktop CLI (gateway, pair, client, list)
│   └── uniffi-bindgen/             # Kotlin & Swift binding generator
├── scripts/
│   ├── build-android-core.sh       # Cross-compiles liblanvpn.so (arm64-v8a, armeabi-v7a, x86_64) + Kotlin bindings
│   └── build-ios-core.sh           # Builds LanVpnCore.xcframework + Swift bindings (on macOS or Linux)
├── android/                        # Native Android app (Kotlin + Jetpack Compose + VpnService + NsdManager)
└── ios/                            # Native iOS app (SwiftUI + NEPacketTunnelProvider + Bonjour)
```

---

## How It Works

### 1. Local Discovery & Zero-Cloud Pairing (`Noise_XX` + QR / 6-Digit SAS)
1. **Bonjour / mDNS (`_lanvpn._tcp`)**: Gateways advertise their LAN port and URL-safe base64 public key (`k=<pubkey>`) over mDNS. Clients discover nearby Gateways and use the records to find a paired Gateway again if DHCP reassigns its address. mDNS is unauthenticated, so discovered keys are only hints; a new address is kept once a WireGuard handshake through it succeeds.
2. **Cryptographic Pairing**:
   - The Gateway opens a temporary TCP pairing listener on its port (default `51820`, local networks only, closed automatically after a while) and displays a `lanvpn://pair?...` QR code containing its static Curve25519 public key, LAN IPv4 and IPv6 addresses, port, and a 128-bit one-time token.
   - The Client either scans the QR code or connects via mDNS / manual IP and runs a **`Noise_XX_25519_ChaChaPoly_BLAKE2s`** handshake using both devices' WireGuard static keys.
   - Both screens display a **6-digit verification code**. It is derived from the handshake hash and a Gateway nonce that the Gateway commits to in its handshake message and only reveals after the Client's last message (which carries a fresh Client nonce), so neither side, and no one relaying between them, can choose handshake contributions with knowledge of the final code (commit-then-reveal, as in Bluetooth LE numeric comparison).
   - **Both users confirm**: the Client user taps *Codes match* (or *Codes differ* to abort) and the Gateway user taps *Approve*. Only then does the Gateway generate a fresh 256-bit WireGuard **preshared key (PSK)**, assign the client its own IPv4 and IPv6 tunnel address inside the Gateway's `/24` and `/64` tunnel subnets, and send the profile over the encrypted, mutually authenticated Noise channel. Nothing is stored on either side otherwise.
   - With a QR code, the Client additionally pins the Gateway's public key, and the Gateway marks the request as coming from a device that scanned its code.

### 2. Multi-Peer WireGuard Data Plane & Anti-Spoofing
- **Client (`ClientEngine`)**: Reads IPv4/IPv6 packets from the OS TUN descriptor, encapsulates them with `boringtun::noise::Tunn`, and sends them over a socket that stays out of the tunnel (bound to the Wi-Fi/LAN network with `android_setsocknetwork` on Android; on iOS the packet tunnel provider's own sockets bypass its tunnel), so packets never loop back into the VPN even on a Wi-Fi network without internet.
- **Gateway (`GatewayEngine`)**: Multiplexes any number of paired Clients on a single UDP port using `parse_handshake_anon` and a shared cookie `RateLimiter`, verifies that each decrypted packet's inner source IP matches the authenticated peer's assigned tunnel IP, and feeds valid packets into the userspace `smoltcp` network stack. Peer endpoints only roam on authenticated packets (never on cookie replies), and removing a client closes all of its flows.

### 3. Userspace NAT (`smoltcp`)
- **TCP**: `smoltcp` is configured with `any_ip = true`. When a Client sends a SYN to any destination IP:port, the Gateway holds it and first connects an outbound `TcpStream` on its uplink; only then is a `smoltcp` socket created and the SYN replayed, so the Client's `SYN|ACK` comes from a live connection. If the destination refuses the connection, the Gateway immediately sends a `RST` back to the Client. Flow, pending-connect, UDP-mapping and DNS limits apply per client, so one client cannot exhaust the Gateway.
- **DNS**: The Gateway intercepts DNS queries (`UDP :53`) addressed to its tunnel IP and answers `A`/`AAAA` queries with the Gateway OS resolver (`getaddrinfo`, which uses the Gateway's active cellular/uplink DNS and Private DNS). Other record types are relayed to the uplink network's own DNS servers (Android: the network's `LinkProperties`; Linux/macOS: `/etc/resolv.conf`); on iOS they are resolved through the system resolver (`DNSServiceQueryRecord`). Public resolvers (1.1.1.1 / 8.8.8.8) are only a last resort when the platform reports no DNS servers.
- **UDP & ICMP**: Per-client-endpoint UDP NAT (endpoint-independent mapping, address-dependent filtering) with idle expiry refreshed by client traffic and IPv4 fragmentation for oversized replies, plus ICMP echo forwarding.

---

## Building & Testing

### 1. Rust Core & End-to-End Tests
Requires Rust 1.91 or newer.
```bash
cd core
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```
The same checks run in CI (`.github/workflows/ci.yml`).

### 2. Android APK
Prerequisites: the Android SDK (`ANDROID_HOME`) with NDK r28 or newer (needed for 16 KB page-size compatible libraries), JDK 17+, and
```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk
```
1. Build the Rust JNI libraries (`arm64-v8a`, `armeabi-v7a`, `x86_64`) and generate the Kotlin UniFFI bindings:
   ```bash
   ./scripts/build-android-core.sh
   ```
2. Assemble the debug APK:
   ```bash
   cd android
   ./gradlew assembleDebug
   ```
   The APK is written to `android/app/build/outputs/apk/debug/app-debug.apk`.
3. For a signed release build, create a keystore once (keep it outside the repository and back it up: every update must be signed with the same key), then pass it to Gradle:
   ```bash
   mkdir -p ~/keys
   keytool -genkeypair -v -keystore ~/keys/lanvpn-release.jks -alias lanvpn -keyalg RSA -keysize 4096 -validity 10000

   cd android
   read -rs -p "Keystore password: " KS_PASS; echo
   ./gradlew assembleRelease bundleRelease \
     -Pandroid.injected.signing.store.file="$HOME/keys/lanvpn-release.jks" \
     -Pandroid.injected.signing.store.password="$KS_PASS" \
     -Pandroid.injected.signing.key.alias=lanvpn \
     -Pandroid.injected.signing.key.password="$KS_PASS"
   ```
   The APK is written to `android/app/build/outputs/apk/release/app-release.apk` and the Google Play bundle to `android/app/build/outputs/bundle/release/app-release.aab`. Without the signing properties, Gradle writes an unsigned `app-release-unsigned.apk`, which Android refuses to install. The release and debug builds are signed with different keys, so uninstall one before installing the other.

**GitHub Actions:** the `Android release` workflow builds the release APK and AAB on pushes affecting `core/` or `android/` (and can also be triggered manually from the repository's Actions tab). Download them from the run's artifacts. To sign them, add these repository secrets under *Settings → Secrets and variables → Actions*:

| Secret | Value |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | Output of `base64 < ~/keys/lanvpn-release.jks \| tr -d '\n'` |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore password |
| `ANDROID_KEY_ALIAS` | Key alias (`lanvpn` above) |
| `ANDROID_KEY_PASSWORD` | Key password (optional, defaults to the keystore password) |

Without these secrets (for example, on pull requests from forks), the workflow builds an unsigned release.

### 3. iOS App & Network Extension
The Rust core can be built on macOS or cross-compiled on Linux. The app itself is built on a Mac with Xcode 16+.

1. Build `LanVpnCore.xcframework` and generate the Swift bindings (on macOS or Linux):
   ```bash
   ./scripts/build-ios-core.sh
   ```
   On Linux, the script cross-compiles without an iOS SDK. It uses `clang` and `llvm-ar` from `PATH` or from the Android NDK; set `IOS_CROSS_CC` / `IOS_CROSS_AR` to use others.
2. If you built on Linux, copy `ios/` to the Mac. The Mac does not need Rust. `ios/Frameworks/` and `ios/Shared/Generated/` are build outputs ignored by git, so use `rsync` or `scp` rather than git:
   ```bash
   rsync -av <linux-host>:<path-to-repo>/ios/ ~/src/local_vpn/ios/
   ```
3. Generate `LanVpn.xcodeproj` using [XcodeGen](https://github.com/yonaskolb/XcodeGen) and open in Xcode:
   ```bash
   cd ios
   xcodegen generate
   open LanVpn.xcodeproj
   ```
4. In Xcode, set your Apple Developer Team on the `LanVpn` and `LanVpnTunnel` targets (and update their `PRODUCT_BUNDLE_IDENTIFIER` plus the `group.app.lanvpn` App Group in `ios/project.yml`, `ios/Shared/AppGroup.swift`, and both `.entitlements` files to IDs registered to your team) and run on device.

**Free Apple ID (personal team):** the `LanVpn` app needs the Network Extensions capability, which requires a paid Apple Developer Program membership. Build the `LanVpnGateway` scheme instead. It's a gateway-only app without the extension; the gateway runs inside the app process and uses coarse background location + silent audio (`UIBackgroundModes: location, audio`) to stay running when you switch apps or lock the screen (just avoid force-closing it from the App Switcher). Apps signed with a free team expire after 7 days, so reinstall when that happens.

**Without a Mac:** the `iOS gateway (unsigned IPA)` GitHub Actions workflow builds an unsigned `LanVpnGateway-unsigned.ipa` automatically on pushes affecting `core/` or `ios/` (and can also be triggered manually from the repository's Actions tab). Download the IPA from the run's artifacts, then sign and install it with a free Apple ID using a sideloading tool such as Sideloadly or AltStore (Windows), or Sideloader (Linux). The same 7-day limit applies.

### 4. Desktop CLI (`lanvpn-cli`)
```bash
cd core
# Run a gateway + pairing server on desktop (state defaults to ~/.config/lanvpn):
cargo run -p lanvpn-cli -- gateway

# Pair from another machine or state directory:
cargo run -p lanvpn-cli -- --state ~/.config/lanvpn-client pair "lanvpn://pair?..."
```

---

## Security Notes

- Pairing over mDNS or a manually entered address relies on both users comparing the 6-digit code; QR pairing additionally pins the Gateway's key. Always compare the codes.
- Each device's WireGuard private key and the pairing PSKs are stored in the app's private storage (`lanvpn-state.json`, plus a backup copy): excluded from cloud backup and device transfer on Android; on iOS in an App Group subdirectory (`LanVpn/`) excluded from backups (or `Application Support/LanVpn` excluded from backups for the gateway-only app).
- The Gateway refuses connections to its own addresses (loopback, its LAN IPs) but otherwise forwards traffic to anything its uplink can reach, including hosts on its local networks.

## License

LAN VPN is released under the [MIT License](LICENSE). Third-party components and their licenses are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); both apps bundle these files and display them under *Identity & Logs → Open-Source Licenses*.
