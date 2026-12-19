# unireq

[![CI](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml/badge.svg)](https://github.com/ishii-kanade/unireq/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ishii-kanade/unireq?label=release&color=blue)](https://github.com/ishii-kanade/unireq/releases)
[![SwiftPM](https://img.shields.io/badge/SwiftPM-iOS%2016%2B%20%7C%20macOS%2013%2B-F05138?logo=swift&logoColor=white)](https://github.com/ishii-kanade/unireq/releases)
[![KMP](https://img.shields.io/badge/KMP-commonMain%20(Android%20%2B%20iOS)-7F52FF?logo=kotlin&logoColor=white)](https://github.com/ishii-kanade/unireq/tree/maven-repo)
[![Android](https://img.shields.io/badge/Android-API%2026%2B%20%7C%2016KB%20Aligned-3DDC84?logo=android&logoColor=white)](https://github.com/ishii-kanade/unireq/tree/maven-repo)
[![TLS 1.3 Only](https://img.shields.io/badge/TLS-1.3%20Enforced-success)](src/tls.rs)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

[English](README.md) | **日本語**

**iOS (Swift)・macOS・Android (Kotlin)・Kotlin Multiplatform (KMP) から共通利用できる、極小・セキュア特化の同期 HTTPS (TLS 1.3) クライアントコア**

> **名前の由来**: **Uni**fied **Req**uest（モバイル横断で通信コアを 1 つに統一する） × **Uni**FFI + u**req** から名付けました。

---

## なぜ作ったか（開発背景）

KMP（Kotlin Multiplatform）やクロスプラットフォームのモバイルプロジェクトでは、HTTP クライアントの実装がプラットフォームごとに別個になってしまいがちです。

- たとえば Ktor 等を使っても、実体のエンジンは **Android は OkHttp / iOS は Darwin (`NSURLSession`)** と分離されるため、
  - TLS バージョン強制や証明書ピン留め・mTLS の設定方法が OS ごとに異なる
  - タイムアウト・リダイレクト・エラー分類に微妙なプラットフォーム差異が出る
  - ネットワーク周りのセキュリティ要件（平文通信の禁止、TLS 1.3 強制など）を両 OS で同じ基準に保ちづらい
  といった不便さがありました。

**`unireq`** はこの課題を解決するため、**「HTTPS (TLS 1.3) の生バイト列送受信コアだけを 1 つの極小 Rust ライブラリ（UniFFI / KMP `cinterop`）に統一する」**アプローチをとっています。

- **非同期ランタイム不使用 (`tokio`-free)**: Rust 側は純粋な同期処理 (`ureq`) に徹し、非同期スケジューリングは各 OS の標準仕組み（Android/KMP は `Dispatchers.IO`、iOS は Swift `Task.detached` 等）に委ねます。通信中の中断は軽量な `CancellationToken` でソケットを即座にシャットダウンします。
- **シリアライザ不使用 (`serde`-free ランタイム)**: Rust 側は `Vec<u8>`（`ByteArray` / `Data`）の送受信および 64 KiB チャンクのファイルストリーミングのみを担当し、JSON / GraphQL / Protobuf 等のシリアライズ・デシリアライズは呼び出し側の Kotlin / Swift に任せます。

### 比較表

| 項目 | Ktor (OkHttp + Darwin) | `reqwest` + `tokio` + UniFFI | **`unireq`** |
| --- | --- | --- | --- |
| 実体エンジン | OS ごとに別エンジン | Rust 単一コア | **Rust 単一コア (`ureq` + `rustls`)** |
| TLS 1.3 強制 | OS 設定・エンジン依存 | 設定次第（既定では TLS 1.2 も有効） | **コンパイル時＋実行時で TLS 1.3 のみ強制** |
| 証明書検証・ピン留め・mTLS | OS ごとに個別実装が必要 | Rust 側で統一可能 | **両 OS 共通 API（OS ネイティブ検証 / Root CA / SPKI SHA-256 + バックアップピン / mTLS）** |
| 非同期ランタイム負荷 | OS 依存 | `tokio` ランタイムを内包（肥大化） | **ゼロ（`Dispatchers.IO` / `Task.detached` + `CancellationToken`）** |
| シリアライズ依存 | 任意 | `serde` 等が入りがち | **ゼロ（生バイト列 + 64 KiB ファイルストリーミング）** |
| バイナリサイズ目安 | — | 約 5〜10 MiB 超 | **約 1.35 MiB (macOS) / 約 1.6 MiB (Android `arm64-v8a`・16 KB ページ対応)** |

---

## アーキテクチャ

```mermaid
flowchart TD
    KMP["KMP commonMain (unireq-kmp: suspend + Coroutine 自動キャンセル)"]
    IOS["iOS / macOS App (SwiftPM Unireq + Codable + Task.detached)"]
    AND["Android App (UniFFI AAR + Dispatchers.IO)"]
    FFI["UniFFI / Kotlin Native cinterop (生バイト列 + CancellationToken + 64 KiB ストリーム)"]
    CORE["unireq Rust Core (同期 ureq Agent + Keep-Alive Pool + ClientOptions)"]
    SEC["URL & リダイレクトガード (http:// 拒否 / ダウングレード遮断 / 機密ヘッダー除去)"]
    TLS["rustls (TLS 1.3 専用・TLS 1.2 コンパイル除外) + ring + mTLS"]
    CA["CertVerifierSource (webpki-roots / OS PlatformVerifier / Root CA / SPKI ピン)"]

    KMP --> FFI
    IOS --> FFI
    AND --> FFI
    FFI --> CORE
    CORE --> SEC
    SEC --> TLS
    TLS --> CA
```

---

## インストール方法

### Kotlin Multiplatform（`commonMain` 1 行導入 — Android + iOS 対応）

公式 KMP モジュール **`io.github.ishiikanade:unireq-kmp:0.2.0`** を `commonMain` に追加するだけで、Swift ブリッジ不要で Android（AAR）と iOS（`.klib` 内に `libunireq.a` を同梱した Kotlin/Native `cinterop`）の両方から直接利用できます。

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
            implementation("io.github.ishiikanade:unireq-kmp:0.2.0")
        }
    }
}
```

```kotlin
import io.github.ishiikanade.unireq.kmp.HttpMethod
import io.github.ishiikanade.unireq.kmp.HttpRequest
import io.github.ishiikanade.unireq.kmp.UnireqClient

// Dispatchers.IO 上で実行され、Coroutine キャンセル時は Rust ソケットも即時中断されます
val client = UnireqClient() // withPlatformVerifier() / withSpkiPins(...) / withClientIdentity(...) も共通 API

val response = client.send(
    HttpRequest(
        url = "https://api.example.com/graphql",
        method = HttpMethod.POST,
        headers = mapOf("Content-Type" to "application/json"),
        body = """{"query":"{ viewer { id } }"}""".encodeToByteArray(),
    )
)
val cookies = response.setCookies() // 複数 Set-Cookie をカンマ破損せずそのまま取得
```

### iOS / macOS（Swift Package Manager）

Xcode の **Add Package Dependencies** にリポジトリ URL を指定するか、`Package.swift` に以下を追加します（`ios-arm64` / `ios-arm64_x86_64-simulator` / `macos-arm64_x86_64` の Universal XCFramework が自動で取得されます）。

```swift
dependencies: [
    .package(url: "https://github.com/ishii-kanade/unireq.git", from: "0.2.0")
]
```

```swift
import Foundation
import Unireq

let client = try Client.withPlatformVerifier(defaultTimeoutMs: 15_000)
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
```

### Android（直接 AAR 導入）

```kotlin
// app/build.gradle.kts
dependencies {
    implementation("io.github.ishiikanade:unireq:0.2.0")
}
```

AAR には Android 15+ 必須の **16 KB ページサイズアラインメント済み** 4 ABI（`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`）の `libunireq.so`・UniFFI Kotlin バインディング・JNA `@aar` 依存・設定不要の Android Platform Verifier 自動初期化（`UnireqInitProvider`）・R8/ProGuard ルールがすべて同梱されています。

> GitHub Releases（[Releases](https://github.com/ishii-kanade/unireq/releases)）には **SLSA ビルド証明（Provenance）付き**で `unireqFFI.xcframework.zip` / `unireq-0.2.0.aar` が添付され、GitHub Packages Maven にも同時公開されます。

---

## エクスポート API（UniFFI）

- **`HttpMethod`**: `Get`, `Post`, `Put`, `Delete`, `Patch`, `Head`, `Options`
- **`HttpHeader`**: `{ name: String, value: String }`
- **`HttpRequest`**: `{ url, method, headers: HashMap<String, String>, body: Option<Vec<u8>>, timeout_ms: Option<u64> }`
- **`HttpResponse`**: `{ status: u16, headers: HashMap<String, String>, header_entries: Vec<HttpHeader>, body: Vec<u8> }`
- **`ClientOptions`**: `{ timeout_ms, connect_timeout_ms, read_timeout_ms, max_redirects, max_response_body_bytes, user_agent }`
- **`DownloadResult` / `TransferProgress`**: 64 KiB チャンクのファイルストリーミング結果と進捗コールバック
- **`CancellationToken`**: 通信中リクエストの即時ソケット中断 (`new()`, `cancel()`, `is_cancelled()`)
- **`HttpError`**: `InsecureUrl`, `InvalidUrl`, `InvalidHeader`, `Timeout`, `TlsError`, `NetworkError`, `ResponseTooLarge { limit_bytes, reason }`, `Cancelled`
- **`Client`**:
  - `new()` / `with_timeout(ms)` / `with_options(options)`
  - `with_platform_verifier(ms)` / `with_platform_verifier_and_options(options)` — OS ネイティブ証明書検証（Apple `SecTrust` / Android `X509TrustManager`）
  - `with_custom_root_pem(pem, ms)` / `with_custom_root_pem_and_options(pem, options)` — Root CA PEM ピン留め
  - `with_spki_pins(pins, ms)` / `with_custom_root_and_spki_pins(pem, pins, ms)` — SPKI SHA-256 公開鍵ピン留め（バックアップピン対応）
  - `with_client_identity(cert_chain_pem, private_key_pem, root_ca_pem, ms)` — Mutual TLS (mTLS) クライアント証明書認証
  - `send(request)` / `send_cancellable(request, token)`
  - `download_to_file(request, destination_path, progress)` / `upload_from_file(request, source_path, progress)`

---

## E2E テスト & サンプルアプリ構成（GitHub Actions CI）

GitHub Actions（[.github/workflows/ci.yml](.github/workflows/ci.yml)）上で **Rust 単体テスト＋肥大化ガード / Android 実エミュレーター E2E＋16 KB ELF 検証＋KMP `androidMain` 検証 / iOS 実シミュレーター E2E＋KMP `iosSimulatorArm64Test`** の 3 ジョブを自動実行しています。

1. **Rust 単体テスト・Clippy・サイズ/依存ガード（`rust-test` / `ubuntu-latest`）**: オフラインテスト 20 件（平文拒否・TLS 1.3 強制 / TLS 1.2 拒否・クロスオリジンリダイレクト機密ヘッダー除去・SPKI ピン留め・mTLS・複数 `Set-Cookie`・`HEAD`/`OPTIONS`・`ClientOptions`・`ResponseTooLarge`・通信中キャンセル・64 KiB ファイルストリーミング・OS Platform Verifier・`kmp_ffi`）に加え、`scripts/check-bloat-and-size.sh` で `tokio`/`serde`/`tls12` 不使用とバイナリサイズ上限を検証。
2. **Android 実エミュレーター E2E（`android-emulator-e2e` / `ubuntu-latest` + KVM）**: `scripts/check-elf-16kb.py` で 16 KB ELF ページアラインメントを検証後、[`reactivecircus/android-emulator-runner@v2`](https://github.com/reactivecircus/android-emulator-runner)（API 34）上で Espresso テスト 4 件（TLS 1.3 GraphQL 取得・UI 描画・平文拒否・`webpki-roots` および Android `X509TrustManager` による未信頼証明書拒否）と `packages/android` AAR / `packages/kmp` `androidMain` ビルドを検証。
3. **iOS 実シミュレーター E2E & KMP iOS テスト（`ios-simulator-e2e` / `macos-15`）**: [scripts/build-ios-xcframework.sh](scripts/build-ios-xcframework.sh) で XCFramework を生成し、SwiftUI サンプルの XCTest 4 件（Apple `SecTrust` 検証含む）＋ XCUITest 1 件に加え、`packages/kmp` の `iosSimulatorArm64Test`（`cinterop` + 同梱 `libunireq.a`）を実シミュレーター上で実行。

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
