# unireq

[![CI](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml/badge.svg)](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ishii-kanade/unireq?label=release&color=blue)](https://github.com/ishii-kanade/unireq/releases)
[![SwiftPM](https://img.shields.io/badge/SwiftPM-iOS%2016%2B%20%7C%20macOS%2013%2B-F05138?logo=swift&logoColor=white)](https://github.com/ishii-kanade/unireq/releases)
[![KMP](https://img.shields.io/badge/KMP-commonMain%20(Android%20%2B%20iOS)-7F52FF?logo=kotlin&logoColor=white)](https://github.com/ishii-kanade/unireq/tree/maven-repo)
[![Android](https://img.shields.io/badge/Android-API%2026%2B%20%7C%2016KB%20Aligned-3DDC84?logo=android&logoColor=white)](https://github.com/ishii-kanade/unireq/tree/maven-repo)
[![HTTP/1.1 · HTTP/2 · HTTP/3](https://img.shields.io/badge/HTTP-1.1%20%7C%202%20%7C%203%20(QUIC)-0A7EA4)](src/h3_client.rs)
[![TLS 1.3 Only](https://img.shields.io/badge/TLS-1.3%20Enforced-success)](src/tls.rs)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

[English](README.md) | **日本語**

**iOS (Swift)・macOS・Android (Kotlin)・Kotlin Multiplatform (KMP) から共通利用できる、TLS 1.3 専用・HTTP/1.1 / HTTP/2 / HTTP/3 (QUIC) & Server-Sent Events (SSE) 統合 HTTPS クライアントコア**

> **名前の由来**: **Uni**fied **Req**uest（iOS / Android / KMP 横断で通信コアとセキュリティ挙動を 1 つに統一する）から名付けました。

---

## なぜ作ったか（開発背景）

KMP（Kotlin Multiplatform）やクロスプラットフォームのモバイルプロジェクトでは、HTTP クライアントの実装がプラットフォームごとに別個になってしまいがちです。

- たとえば Ktor 等を使っても、実体のエンジンは **Android は OkHttp / iOS は Darwin (`NSURLSession`)** と分離されるため、
  - TLS バージョン強制や証明書ピン留め・mTLS の設定方法が OS ごとに異なる
  - タイムアウト・リダイレクト・エラー分類に微妙なプラットフォーム差異が出る
  - ネットワーク周りのセキュリティ要件（平文通信の禁止、TLS 1.3 強制など）を両 OS で同じ基準に保ちづらい
  といった不便さがありました。

**`unireq`** はこの課題を解決するため、**「HTTPS (TLS 1.3) の HTTP/1.1・HTTP/2・HTTP/3 (QUIC) 通信コアだけを 1 つの軽量な Rust ライブラリ（UniFFI / KMP `cinterop`）に統一する」**アプローチをとっています。

- **HTTP/1.1・HTTP/2・HTTP/3 (QUIC) 多重化 & SSE ストリーミングを約 2.36 MiB に凝縮**: Rust 内部の共有 `tokio` ランタイムで `hyper`（ALPN `"h2"` / `"http/1.1"`）と `quinn` + `h3`（QUIC / UDP + ALPN `"h3"`）を多重化しつつ、呼び出し側（Swift `Task.detached` / Kotlin `Dispatchers.IO` / KMP `suspend`）はシンプルな同期/中断対応 FFI のまま利用できます。
- **ゼロ依存 WHATWG Server-Sent Events (`text/event-stream`) バイト単位パーサー**: パケット境界で分断されたマルチバイト UTF-8（日本語・絵文字）・CRLF・BOM を Rust 側で安全に再構成し、Swift の `AsyncThrowingStream<SseEvent, Error>` および KMP の `Flow<SseEvent>` としてそのまま扱えます。ハートビート受信ごとのアイドルタイムアウトリセットや、早期離脱時の単一ストリームキャンセル（HTTP/2 `RST_STREAM` / HTTP/3 `STOP_SENDING`）にも対応しています。
- **`Alt-Svc` 自動アップグレード & UDP 遮断時の高速 TCP フォールバック**: `Auto` ポリシーでは `Alt-Svc: h3=":port"` を学習して自動的に HTTP/3 へ昇格し、`Http3Preferred` ポリシーでは Happy Eyeballs（IPv6/IPv4 並列接続）で QUIC を優先試行しつつ、企業 Wi-Fi 等で UDP 443 が遮断されている場合は即座に TCP（HTTP/2 / HTTP/1.1）へ自動フォールバック（60秒クールダウン付き）します。なお、証明書エラーや SPKI ピン不一致（`TlsError`）時はセキュリティ保護のためフォールバックせず即座にエラーを返します。
- **シリアライザ不使用 (`serde`-free ランタイム)**: Rust 側は `Vec<u8>`（`ByteArray` / `Data`）の送受信と 64 KiB チャンクのファイルストリーミングのみを担当し、JSON / GraphQL / Protobuf 等の変換は呼び出し側の Kotlin / Swift に任せます。

### 比較表

| 項目 | Ktor (OkHttp + Darwin) | `reqwest` + UniFFI | **`unireq` (v0.4.0)** |
| --- | --- | --- | --- |
| 実体エンジン | OS ごとに別エンジン | Rust 単一コア | **Rust 単一コア (`hyper` + `quinn` + `h3` + `rustls`)** |
| 対応プロトコル | OS 依存 | H1 / H2（H3 は不安定） | **HTTP/1.1 + HTTP/2 + HTTP/3 (QUIC) + WHATWG SSE（`Alt-Svc` & TCP 自動フォールバック）** |
| TLS 1.3 強制 | OS 設定・エンジン依存 | 設定次第（既定では TLS 1.2 も有効） | **コンパイル時＋実行時で TCP・QUIC とも TLS 1.3 のみ強制** |
| 証明書検証・ピン留め・mTLS | OS ごとに個別実装が必要 | Rust 側で統一可能 | **H1/H2/H3 共通 API（OS ネイティブ検証 / Root CA / SPKI SHA-256 + バックアップピン / mTLS）** |
| シリアライズ依存 | 任意 | `serde` 等が入りがち | **ゼロ（`serde`-free 生バイト列 + WHATWG SSE + 64 KiB ファイルストリーミング）** |
| バイナリサイズ実測 | — | 約 5〜10 MiB 超 | **約 2.36 MiB（stripped `libunireq.dylib`）・Android 16 KB ページ対応** |

---

## アーキテクチャ

```mermaid
flowchart TD
    KMP["KMP commonMain (unireq-kmp: suspend + Coroutine 自動キャンセル)"]
    IOS["iOS / macOS App (SwiftPM Unireq + Codable + Task.detached)"]
    AND["Android App (UniFFI AAR + Dispatchers.IO)"]
    FFI["UniFFI / Kotlin Native cinterop (生バイト列 + CancellationToken + 64 KiB ストリーム)"]
    GUARD["URL & リダイレクトガード (http:// 拒否 / ダウングレード遮断 / 機密ヘッダー除去)"]
    ROUTER["プロトコルルーター (Auto / Http3Preferred / Http3Only / Http2Only / Http1Only + Alt-Svc & UDP クールダウン)"]
    H3["HTTP/3 over QUIC (quinn + h3 + Happy Eyeballs IPv6/IPv4 + 多重化プール)"]
    H2["HTTP/2 & HTTP/1.1 over TCP (hyper + hyper-rustls + ALPN h2 / http/1.1)"]
    TLS["rustls (TLS 1.3 専用・TLS 1.2 コンパイル除外) + ring + SPKI ピン + mTLS + OS PlatformVerifier"]

    KMP --> FFI
    IOS --> FFI
    AND --> FFI
    FFI --> GUARD
    GUARD --> ROUTER
    ROUTER --> H3
    ROUTER --> H2
    H3 --> TLS
    H2 --> TLS
```

---

## インストール方法

### Kotlin Multiplatform（`commonMain` 1 行導入 — Android + iOS 対応）

公式 KMP モジュール **`io.github.ishiikanade:unireq-kmp:0.4.0`** を `commonMain` に追加するだけで、Swift ブリッジ不要で Android（AAR）と iOS（`.klib` 内に `libunireq.a` を同梱した Kotlin/Native `cinterop`）の両方から直接利用できます。

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("https://raw.githubusercontent.com/ishii-kanade/unireq/maven-repo")
    }
}

// shared/build.gradle.kts
kotlin {
    sourceSets {
        commonMain.dependencies {
            implementation("io.github.ishiikanade:unireq-kmp:0.4.0")
        }
    }
}
```

```kotlin
import io.github.ishiikanade.unireq.kmp.ClientOptions
import io.github.ishiikanade.unireq.kmp.HttpMethod
import io.github.ishiikanade.unireq.kmp.HttpRequest
import io.github.ishiikanade.unireq.kmp.HttpVersionPolicy
import io.github.ishiikanade.unireq.kmp.UnireqClient

// HTTP/3 (QUIC) を優先試行し、UDP が遮断されている環境では自動で HTTP/2 / HTTP/1.1 (TCP) へフォールバック
val client = UnireqClient.withOptions(
    ClientOptions(
        timeoutMs = 15_000L,
        httpVersionPolicy = HttpVersionPolicy.HTTP_3_PREFERRED, // 既定は AUTO (H2 + Alt-Svc で H3 昇格)
    )
)

val response = client.send(
    HttpRequest(
        url = "https://api.example.com/graphql",
        method = HttpMethod.POST,
        headers = mapOf("Content-Type" to "application/json"),
        body = """{"query":"{ viewer { id } }"}""".encodeToByteArray(),
    )
)
println("使用プロトコル: ${response.httpVersion}") // HTTP_3 / HTTP_2 / HTTP_1_1
val cookies = response.setCookies() // 複数 Set-Cookie をカンマ破損せずそのまま取得
```

### iOS / macOS（Swift Package Manager）

Xcode の **Add Package Dependencies** にリポジトリ URL を指定するか、`Package.swift` に以下を追加します（`ios-arm64` / `ios-arm64_x86_64-simulator` / `macos-arm64_x86_64` の Universal XCFramework が自動で取得されます）。

```swift
dependencies: [
    .package(url: "https://github.com/ishii-kanade/unireq.git", from: "0.4.0")
]
```

```swift
import Foundation
import Unireq

let client = try Client.withPlatformVerifierAndOptions(
    options: ClientOptions(
        timeoutMs: 15_000,
        httpVersionPolicy: .http3Preferred
    )
)
let token = CancellationToken()

let response = try await withTaskCancellationHandler {
    try await Task.detached {
        try client.sendCancellable(
            request: HttpRequest(
                url: "https://api.example.com/graphql",
                method: .post,
                headers: ["Content-Type": "application/json"],
                body: Data("{\"query\":\"{ viewer { id } }\"}".utf8)
            ),
            token: token
        )
    }.value
} onCancel: {
    token.cancel()
}
print("Protocol: \(response.httpVersion)") // .http3 / .http2 / .http11
```

### Android（直接 AAR 導入）

```kotlin
// app/build.gradle.kts
dependencies {
    implementation("io.github.ishiikanade:unireq:0.4.0")
}
```

AAR には Android 15+ 必須の **16 KB ページサイズアラインメント済み** 4 ABI（`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`）の `libunireq.so`・UniFFI Kotlin バインディング・JNA `@aar` 依存・設定不要の Android Platform Verifier 自動初期化（`UnireqInitProvider`）・R8/ProGuard ルールがすべて同梱されています。

> GitHub Releases（[Releases](https://github.com/ishii-kanade/unireq/releases)）には **SLSA ビルド証明（Provenance）付き**で `unireqFFI.xcframework.zip` / `unireq-0.4.0.aar` が添付され、GitHub Packages Maven にも同時公開されます。

### Server-Sent Events（SSE / LLM トークンストリーミング）

HTTP/1.1・HTTP/2・HTTP/3 (QUIC) いずれの通信でも、WHATWG 仕様準拠のバイト単位 UTF-8 / CRLF 再構成・チャンクごとのアイドルタイムアウトリセット・離脱時の単一ストリーム自動キャンセル付きで `text/event-stream` を受信できます。

**Swift（`AsyncThrowingStream<SseEvent, Error>`）:**

```swift
for try await event in client.streamSse(
    request: HttpRequest(
        url: "https://api.example.com/v1/chat/completions",
        method: .post,
        headers: ["Content-Type": "application/json"],
        body: payloadData
    ),
    idleTimeoutMs: 30_000
) {
    if event.data == "[DONE]" { break }
    print("[\(event.event)] \(event.data)")
}
```

**KMP `commonMain`（`Flow<SseEvent>`）:**

```kotlin
client.streamSse(
    request = HttpRequest(
        url = "https://api.example.com/v1/chat/completions",
        method = HttpMethod.POST,
        headers = mapOf("Content-Type" to "application/json"),
        body = payloadBytes,
    ),
    idleTimeoutMs = 30_000L,
).collect { event ->
    println("[${event.event}] ${event.data}")
}
```

---

## エクスポート API（UniFFI）

- **`HttpMethod`**: `Get`, `Post`, `Put`, `Delete`, `Patch`, `Head`, `Options`
- **`HttpProtocol`**: `Http11`, `Http2`, `Http3`（`HttpResponse.http_version` / `DownloadResult.http_version` で取得）
- **`HttpVersionPolicy`**: `Auto`（既定：H2/H1 + `Alt-Svc` で H3 自動昇格）、`Http3Preferred`（QUIC 優先 + TCP 自動フォールバック）、`Http3Only`、`Http2Only`、`Http1Only`
- **`HttpHeader`**: `{ name: String, value: String }`
- **`HttpRequest`**: `{ url, method, headers: HashMap<String, String>, body: Option<Vec<u8>>, timeout_ms: Option<u64> }`
- **`HttpResponse`**: `{ status: u16, headers: HashMap<String, String>, header_entries: Vec<HttpHeader>, body: Vec<u8>, http_version: HttpProtocol }`
- **`ClientOptions`**: `{ timeout_ms, connect_timeout_ms, read_timeout_ms, max_redirects, max_response_body_bytes, user_agent, http_version_policy }`
- **`DownloadResult` / `TransferProgress`**: 64 KiB チャンクのファイルストリーミング結果（`http_version` 含む）と進捗コールバック
- **`SseEvent` / `SseStreamResult` / `SseListener`**: バイト単位 WHATWG Server-Sent Events ストリーミング（`stream_sse_events`、Swift `client.streamSse(...) -> AsyncThrowingStream<SseEvent, Error>`、KMP `client.streamSse(...) -> Flow<SseEvent>`）
- **`CancellationToken`**: 多重化ストリーム単位の協調キャンセル（HTTP/2 `RST_STREAM`・HTTP/3 `STOP_SENDING`）
- **`HttpError`**: `InsecureUrl`, `InvalidUrl`, `InvalidHeader`, `Timeout`, `TlsError`, `NetworkError`, `ResponseTooLarge { limit_bytes, reason }`, `Cancelled`
- **`Client`**:
  - `new()` / `with_timeout(ms)` / `with_options(options)`
  - `with_platform_verifier(ms)` / `with_platform_verifier_and_options(options)` — OS ネイティブ証明書検証（Apple `SecTrust` / Android `X509TrustManager`）
  - `with_custom_root_pem(pem, ms)` / `with_custom_root_pem_and_options(pem, options)` — Root CA PEM ピン留め
  - `with_spki_pins(pins, ms)` / `with_custom_root_and_spki_pins(pem, pins, ms)` — SPKI SHA-256 公開鍵ピン留め（バックアップピン対応）
  - `with_client_identity(cert_chain_pem, private_key_pem, root_ca_pem, ms)` — Mutual TLS (mTLS) クライアント証明書認証
  - `send(request)` / `send_cancellable(request, token)`
  - `stream_sse_events(request, listener, idle_timeout_ms, token)`
  - `download_to_file(request, destination_path, progress)` / `upload_from_file(request, source_path, progress)`

---

## E2E テスト & サンプルアプリ構成（GitHub Actions CI）

GitHub Actions（[.github/workflows/ci.yml](.github/workflows/ci.yml)）上で **Rust 単体テスト＋セキュリティ/サイズガード / Android 実エミュレーター E2E＋16 KB ELF 検証＋KMP `androidMain` 検証 / iOS 実シミュレーター E2E＋KMP `iosSimulatorArm64Test`** の 3 ジョブを自動実行しています。

1. **Rust 単体テスト・Clippy・サイズ/依存ガード（`rust-test` / `ubuntu-latest`）**: オフラインテスト 30 件（HTTP/1.1、単一 TLS 1.3 接続での 8 並列 HTTP/2 多重化、単一 QUIC 接続での 8 並列 HTTP/3 多重化＋ファイルストリーミング、WHATWG SSE パース［1 バイト分断 UTF-8/CRLF/BOM・サイズ上限・H2/H3 実ストリーム・ハートビートアイドルタイムアウトリセット・早期離脱時の接続維持・非 2xx ボディ保持］、`Alt-Svc` による H2 → H3 自動昇格、UDP 不達時の H3 → H2 自動フォールバック、Happy Eyeballs IPv6/IPv4 接続、TLS 1.3 強制・TLS 1.2 拒否、TCP/QUIC 両方での SPKI ピン留め & mTLS、クロスオリジン機密ヘッダー除去、通信中キャンセル、OS Platform Verifier、`kmp_ffi`）に加え、`scripts/check-bloat-and-size.sh` で `serde`/`reqwest`/`aws-lc-rs`/`tls12` 除外とバイナリサイズ上限を検証。
2. **Android 実エミュレーター E2E（`android-emulator-e2e` / `ubuntu-latest` + KVM）**: `scripts/check-elf-16kb.py` で 16 KB ELF ページアラインメントを検証後、[`reactivecircus/android-emulator-runner@v2`](https://github.com/reactivecircus/android-emulator-runner)（API 34）上で Espresso テスト 6 件（TLS 1.3 GraphQL 取得・UI 描画・分断マルチバイト UTF-8 SSE ストリーミング・平文拒否・`webpki-roots` & Android `X509TrustManager` 検証・`HTTP3_PREFERRED` → TCP TLS 1.3 自動フォールバック）と `packages/android` AAR / `packages/kmp` `androidMain` ビルドを検証。
3. **iOS 実シミュレーター E2E & KMP iOS テスト（`ios-simulator-e2e` / `macos-15`）**: [scripts/build-ios-xcframework.sh](scripts/build-ios-xcframework.sh) で XCFramework を生成し、SwiftUI サンプルの XCTest 6 件（Swift `AsyncThrowingStream` 分断 UTF-8 SSE・Apple `SecTrust`・`.http3Preferred` → TCP フォールバック含む）＋ XCUITest 1 件に加え、`packages/kmp` の `iosSimulatorArm64Test`（`cinterop` + 同梱 `libunireq.a`・`Flow<SseEvent>` 含む）を実シミュレーター上で実行。

---

## ブランチ運用・開発フロー

`unireq` は **`main` 保護 + Squash Merge（線形履歴）の GitHub Flow** で運用しています。

- **`main`（保護ブランチ）**: 直接 `git push`・強制プッシュ・削除を GitHub Ruleset で禁止。すべての変更は作業ブランチから Pull Request 経由でマージします。
- **`maven-repo`（自動管理ブランチ）**: [.github/workflows/release.yml](.github/workflows/release.yml) 専用の公開 Maven 配布用 orphan ブランチ。手動では編集しません。
- **作業ブランチ命名規則（`<type>/<kebab-topic>`）**: `feat/`, `fix/`, `security/`, `perf/`, `refactor/`, `test/`, `ci/`, `docs/`, `chore/release-<X.Y.Z>`
- **PR ルール & 自動マージ**: Conventional Commits 形式の PR タイトルを付け、必須 CI 3 チェック通過後に **Squash and merge**（作業ブランチ自動削除）。
- **リリース手順**: `chore/release-<X.Y.Z>` PR マージ後に `gh workflow run release.yml -f version=<X.Y.Z>` を実行すると、Apple XCFramework・Android AAR・KMP `unireq-kmp`・SLSA Provenance・外部検証まで全自動で完了し、`Package.swift` 同期用 PR が自動作成されます。

---

## コントリビュート & ライセンス

コントリビューションの手順や設計原則は [CONTRIBUTING.md](CONTRIBUTING.md) をご覧ください。
本プロジェクトは [MIT License](LICENSE-MIT) または [Apache License, Version 2.0](LICENSE-APACHE) のデュアルライセンスで提供されています。
