# unireq

**iOS (Swift)・Android (Kotlin)・KMP から共通利用できる、極小・セキュア特化の同期 HTTPS (TLS 1.3) クライアントコア**

> **名前の由来**: **Uni**fied **Req**uest（モバイル横断で通信コアを1つに統一する） × **Uni**FFI + u**req** から名付けました。

---

## インストール方法

### iOS / macOS（Swift Package Manager）

Xcode の **Add Package Dependencies** にリポジトリ URL を指定するか、`Package.swift` に以下を追加します（`ios-arm64` / `ios-arm64_x86_64-simulator` / `macos-arm64_x86_64` の Universal XCFramework が自動で取得されます）。

```swift
dependencies: [
    .package(url: "https://github.com/ishii-kanade/unireq.git", from: "0.1.0")
]
```

```swift
import Unireq

let client = Client()
let response = try await Task.detached {
    try client.send(
        request: HttpRequest(
            url: "https://api.example.com/graphql",
            method: .post,
            headers: ["Content-Type": "application/json"],
            body: Data("{\"query\":\"{ viewer { id } }\"}".utf8)
        )
    )
}.value
```

### Android / KMP（Gradle Kotlin DSL）

公開 Maven リポジトリ（認証不要）からそのまま導入できます。AAR には 4 ABI（`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`）の `libunireq.so`・UniFFI Kotlin バインディング・JNA `@aar` 依存・R8/ProGuard ルールがすべて同梱されています。

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("https://raw.githubusercontent.com/ishii-kanade/unireq/maven-repo")
    }
}

// app/build.gradle.kts (または KMP の androidMain)
dependencies {
    implementation("io.github.ishiikanade:unireq:0.1.0")
}
```

```kotlin
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.unireq.Client
import uniffi.unireq.HttpMethod
import uniffi.unireq.HttpRequest

val client = Client()
val response = withContext(Dispatchers.IO) {
    client.send(
        HttpRequest(
            url = "https://api.example.com/graphql",
            method = HttpMethod.POST,
            headers = mapOf("Content-Type" to "application/json"),
            body = """{"query":"{ viewer { id } }"}""".encodeToByteArray(),
        )
    )
}
```

> GitHub Releases（[Releases](https://github.com/ishii-kanade/unireq/releases)）からも `unireqFFI.xcframework.zip` / `unireq-0.1.0.aar` を直接ダウンロードでき、GitHub Packages Maven（`https://maven.pkg.github.com/ishii-kanade/unireq`）にも同時公開されます。

---

## なぜ作ったか（開発背景）

KMP（Kotlin Multiplatform）やクロスプラットフォームのモバイルプロジェクトでは、HTTP クライアントの実装がプラットフォームごとに別個になってしまいがちです。

- たとえば Ktor 等を使っても、実体のエンジンは **Android は OkHttp / iOS は Darwin (`NSURLSession`)** と分離されるため、
  - TLS バージョン強制や証明書ピン留めの設定方法が OS ごとに異なる
  - タイムアウト・リダイレクト・エラー分類に微妙なプラットフォーム差異が出る
  - ネットワーク周りのセキュリティ要件（平文通信の禁止、TLS 1.3 強制など）を両 OS で同じ基準に保ちづらい
  といった不便さがありました。

**`unireq`** はこの課題を解決するため、**「HTTPS (TLS 1.3) の生バイト列送受信コアだけを 1 つの極小 Rust ライブラリ（UniFFI）に統一する」**アプローチをとっています。

- **非同期ランタイム不使用 (`tokio`-free)**: Rust 側は純粋な同期処理 (`ureq`) に徹し、非同期スケジューリングは各 OS の標準仕組み（Android/KMP は `Dispatchers.IO`、iOS は Swift `Task.detached` 等）に委ねます。
- **シリアライザ不使用 (`serde`-free ランタイム)**: Rust 側は `Vec<u8>`（`ByteArray` / `Data`）の送受信のみを担当し、JSON / GraphQL / Protobuf 等のシリアライズ・デシリアライズは呼び出し側の Kotlin / Swift に任せます。

---

## セキュリティ設計・技術スタック

| 項目 | 採用技術・仕様 |
| --- | --- |
| HTTP クライアント | `ureq` (`default-features = false`、`Agent` による Keep-Alive コネクションプール再利用) |
| TLS バックエンド | `rustls` (`default-features = false, features = ["ring", "std"]`) — **TLS 1.2 をコンパイル時から除外し、実行時設定でも TLS 1.3 のみを強制** |
| 暗号プロバイダ | `ring`（バイナリサイズとモバイルクロスコンパイル安定性重視） |
| 証明書検証 | デフォルトは `webpki-roots`（`src/tls.rs` の `CertVerifierSource` で抽象化し、将来 `rustls-platform-verifier` へ差し替えやすい構造）。さらに `Client::with_custom_root_pem` で Root CA ピン留めに対応 |
| 平文通信の遮断 | `http://` や非 HTTPS スキームはリクエスト実行前のバリデーションで即座に `HttpError::InsecureUrl` として拒否。`https_only(true)` により HTTPS → HTTP のリダイレクトダウングレードも遮断 |
| FFI | `uniffi` proc-macro 方式（`#[uniffi::export]` / `uniffi::setup_scaffolding!()`、`.udl`・`build.rs` 不使用） |
| リリース最適化 | `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`（Android `arm64-v8a` `.so` 約 **1.6 MiB** / macOS `.dylib` 約 **1.23 MiB**） |

---

## エクスポート API（UniFFI）

- **`HttpMethod`**: `Get`, `Post`, `Put`, `Delete`, `Patch`
- **`HttpRequest`**: `{ url, method, headers: HashMap<String, String>, body: Option<Vec<u8>>, timeout_ms: Option<u64> }`
- **`HttpResponse`**: `{ status: u16, headers: HashMap<String, String>, body: Vec<u8> }`
- **`HttpError`**: `InsecureUrl`, `InvalidUrl`, `InvalidHeader`, `Timeout`, `TlsError`, `NetworkError`（各バリアントに `reason: String` を保持）
- **`Client`**:
  - `Client::new()` — デフォルト 30 秒タイムアウト、`webpki-roots`
  - `Client::with_timeout(default_timeout_ms)` — カスタムタイムアウト、`webpki-roots`
  - `Client::with_custom_root_pem(root_ca_pem, default_timeout_ms)` — PEM 形式のカスタム Root CA ピン留め（TLS 1.3・証明書チェーン・SAN 検証は完全維持）
  - `Client::default_timeout_ms()`
  - `Client::send(request) -> Result<HttpResponse, HttpError>`

---

## E2E テスト & サンプルアプリ構成（GitHub Actions CI）

ローカルにエミュレーター／シミュレーター環境を構築しなくても動作検証できるよう、GitHub Actions（[.github/workflows/ci.yml](.github/workflows/ci.yml)）上で **Rust 単体テスト + Android 実エミュレーター E2E + iOS 実シミュレーター E2E** の 3 ジョブを自動実行しています。

### 共通モックサーバー (`examples/mock-graphql-server/`)
- `server.py`: Python 標準ライブラリのみで動作する **TLS 1.3 専用**モック GraphQL サーバー（`minimum_version = maximum_version = TLSv1_3`）。`GET /health` と `POST /graphql`（`GetSecurityDashboard` クエリに対し `viewer`, `securityRuntime`, `projects` を返却）を提供。
- `gen_certs.sh`: 実行ごとに一時的な ECDSA P-256 Root CA とサーバー証明書（`SAN: DNS:localhost, IP:127.0.0.1, IP:10.0.2.2`）を生成し、公開 Root CA 証明書のみを Android `assets/` と iOS `Resources/` へコピー（秘密鍵は Git やアプリバンドルに含めません）。

### 1. Rust 単体テスト（`rust-test` / `ubuntu-latest`）
外部ネットワーク不要のオフラインテスト 11 件＋`cargo clippy --all-targets -- -D warnings` を実行：
- `http://`・大文字 `HTTP://`・`ftp://`・`ws://` のネットワーク実行前即時拒否 (`InsecureUrl`)
- 不正 URL (`InvalidUrl`)・不正ヘッダー名・CRLF インジェクション (`InvalidHeader`) の拒否
- ローカル TLS 1.3 サーバーでの `GET/POST/PUT/DELETE/PATCH`・ヘッダー・非 UTF-8 生バイナリ送受信・404 ステータス透過
- 単一 TCP/TLS 1.3 接続での Keep-Alive コネクションプール再利用
- ClientHello の `supported_versions` が TLS 1.3 (`0x0304`) のみであることの検証および TLS 1.2 ServerHello の拒否 (`TlsError`)
- HTTPS → HTTP リダイレクトダウングレード拒否 (`InsecureUrl`)
- デフォルト `webpki-roots` クライアントによる未信頼証明書拒否 (`TlsError`)
- カスタム Root CA PEM の不正入力拒否および IP リテラル SAN (`https://127.0.0.1:...`) 疎通
- リクエストタイムアウト (`Timeout`)

### 2. Android 実エミュレーター E2E（`android-emulator-e2e` / `ubuntu-latest` + KVM）
`cargo-ndk` で `x86_64` / `arm64-v8a` の `libunireq.so` をビルドし、[`reactivecircus/android-emulator-runner@v2`](https://github.com/reactivecircus/android-emulator-runner)（`API 34`, `aosp_atd`, `x86_64`）上で [Android GraphQL サンプルアプリ](examples/android-graphql-sample/) の Instrumented Test（Espresso）を実行：
1. **`fetchesAndParsesGraphQlOverTls13AndRendersUi`**: エミュレーターから `https://10.0.2.2:8443/graphql` へ `unireq`（`Dispatchers.IO`）経由で TLS 1.3 GraphQL リクエストを送信し、Kotlin 側で JSON パースした項目（`ishii-kanade`, `TLSv1.3`, `rustls + ring`, `unireq`, `graphql-mobile-gateway`）が `MainActivity` 画面に描画されることを Espresso で検証。
2. **`rejectsPlaintextHttpViaUniFfiOnEmulator`**: `http://10.0.2.2:8443/graphql` が UniFFI 境界越しに即座に `HttpException.InsecureUrl` をスローすることを検証。
3. **`rejectsUntrustedCertWithDefaultWebPkiClientOnEmulator`**: デフォルトの `webpki-roots` クライアントが未信頼のモック CA 証明書を `HttpException.TlsException` で拒否することを検証。

### 3. iOS 実シミュレーター E2E（`ios-simulator-e2e` / `macos-15` 無料ランナー）
[scripts/build-ios-xcframework.sh](scripts/build-ios-xcframework.sh) で `aarch64-apple-ios` / `aarch64-apple-ios-sim` 向け `unireqFFI.xcframework` と Swift バインディングを生成し、XcodeGen で [iOS SwiftUI GraphQL サンプルアプリ](examples/ios-graphql-sample/) をビルドして iOS Simulator 上で `xcodebuild test`（XCTest + XCUITest）を実行：
1. **`UnireqGraphQlSampleTests.testFetchesAndDecodesGraphQlOverTls13OnSimulator`**: シミュレーターから `https://localhost:8443/graphql` へ `unireq`（`Task.detached`）経由で TLS 1.3 GraphQL クエリを送信し、Swift 標準の `JSONDecoder` (`Codable`) でデコードできることを検証。
2. **`UnireqGraphQlSampleTests.testRejectsPlaintextHttpViaUniFfiOnSimulator`**: `http://localhost:8443/graphql` が UniFFI 経由で `HttpError.InsecureUrl` をスローすることを検証。
3. **`UnireqGraphQlSampleTests.testRejectsUntrustedCertWithDefaultWebPkiClientOnSimulator`**: デフォルトの `webpki-roots` クライアントが未信頼のモック CA 証明書を `HttpError.TlsError` で拒否することを検証。
4. **`UnireqGraphQlSampleUITests.testRendersFetchedGraphQlDashboardOverTls13`**: SwiftUI アプリを実シミュレーター上で起動し、取得・パースした GraphQL ダッシュボード（`HTTP 200`, `ishii-kanade`, `TLSv1.3`, `rustls + ring`, `unireq`, `graphql-mobile-gateway`）が画面上に表示されることを XCUITest で検証。

---

## ローカル開発コマンド

```bash
# Rust ユニットテスト & Lint
cargo test
cargo clippy --all-targets -- -D warnings

# サイズ最適化リリースビルド
cargo build --release

# Kotlin バインディング生成（[profile.release] は strip = true のため debug ビルドを使用）
cargo build --lib
cargo run --manifest-path tools/uniffi-bindgen/Cargo.toml -- generate \
  --library target/debug/libunireq.dylib \
  --language kotlin \
  --out-dir examples/android-graphql-sample/app/src/main/java \
  --no-format

# iOS XCFramework + Swift バインディング生成（Xcode が入った macOS 環境）
./scripts/build-ios-xcframework.sh
```

---

## ライブラリの公開・リリース手順

[.github/workflows/release.yml](.github/workflows/release.yml) の `workflow_dispatch` を実行（例: `gh workflow run release.yml -f version=0.1.0`）すると、以下が全自動でビルド・公開・利用者側インストール検証まで完了します。

1. **iOS / macOS (`Swift Package Manager`)**:
   - `ios-arm64` + `ios-arm64_x86_64-simulator` + `macos-arm64_x86_64` の Universal `unireqFFI.xcframework.zip` と SHA-256 チェックサムを生成し、ルート `Package.swift` + `Sources/Unireq/unireq.swift` を更新して SemVer タグ（`0.1.0`）および GitHub Release を作成。
2. **Android / KMP（公開 Maven リポジトリ / GitHub Packages / GitHub Releases）**:
   - `packages/android/` から 4 ABI 同梱の `unireq-<version>.aar` をビルドし、`maven-repo` ブランチ・GitHub Packages Maven・GitHub Releases へ同時公開。
3. **Rust (`crates.io`)**:
   - `Cargo.toml` に公開メタデータを設定済みです。GitHub Secrets に `CARGO_REGISTRY_TOKEN` を設定するか、ローカルで `cargo login` → `cargo publish` を実行すると crates.io にも公開されます。

## ライセンス

MIT OR Apache-2.0 のデュアルライセンスです。
