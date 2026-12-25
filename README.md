# Homeostasis Link (`hsl`)

Homeostasis Link (`hsl`) は、Rust で開発中のリモートシェルです。Windows ネイティブ単体バイナリ（`hsl.exe`）から Linux 常駐デーモン（`hsl-server`）へ接続し、低遅延・切断耐性・ターミナル本来の操作感（スクロールバック / 検索 / 選択コピー）を両立することを目指しています。

> **ステータス**: 初期開発版（`0.1.0`）。基本プロトコル・デーモン管理・再接続・TLS-TCP フォールバック・大容量 OSC 52 転送は実装および自動テスト（＋ Windows MSVC CI ビルド/テスト）済みですが、実機での長期運用・細部検証は継続中です。

## 主な特徴

- **低遅延 & 2 ストリーム分離**
  - **Stream 1（最優先・順序保証）**: キー入力、PTY 出力、リサイズ、制御通知、`SessionExited(code)`。
  - **Stream 2（低優先・片方向）**: 大容量 OSC 52 クリップボード転送（上限 8 MiB / 16 KiB チャンク分割）。OSC 52 `Read(?)` はサーバー・クライアント双方で遮断（C1 / `tmux` DCS / GNU `screen` DCS 経由を含む）。
- **IP モビリティ & 切断耐性**
  - Primary: QUIC（`quinn` / UDP、0-RTT 無効、`initial_mtu = 1200` 固定、不達時 `rebind()`）。
  - Fallback: 素 TLS 1.3 over TCP（WebSocket 不使用）。QUIC が 2.5 秒無応答またはデータ途絶した場合に明示キャンセルしてから直列切替。
  - アダプティブ Keepalive（通信直後 2 秒 / アイドル 10 秒）、Dead 確定 15 秒、指数バックオフ、スリープ復帰検知。
  - 1 セッションあたり 32 MiB のリングバッファを持ち、再接続時は `IS_CATCHUP`〜`CatchupEnd` 差分再送後に `TIOCSWINSZ` を反映。
- **スクロールバック維持 & Windows ネイティブ UX**
  - Win32 VT Raw 直結のため、ターミナル側のスクロールバック・検索・選択コピーがそのまま機能します。
  - 起動時 `CP_UTF8` 設定と終了時復元（`Drop` / `SetConsoleCtrlHandler` / panic hook）。
  - 保留式強制脱出 `Enter -> ~.`（Bracketed Paste 中は停止）。
- **セキュリティ & プライバシー**
  - **テレメトリ完全ゼロ**。外部通信を行う依存は持ちません。
  - TLS 1.3 + 起動生成自己署名証明書の SHA-256 ピン検証 + 固定 ALPN 強制（暗号バックエンドは `aws-lc-rs`、`ring` 不使用）。
  - 初回接続 / `--attach` は SSH 経由（stdin 受渡・argv 非露出）の 30 秒ワンタイムトークン。再接続は世代別 `reconnect_key` による HMAC-SHA256 チャレンジ応答。
  - 既定の待受アドレスは **`127.0.0.1:49222`**（意図しない全インターフェース公開を防止）。

詳細なアーキテクチャ仕様および**意図的に実装しない 11 項目**（`--predict`、`-L`/`-R` ポート転送、セッション TTL 自動掃除、`.ssh/config` BOM 自動除去など）については [SPEC.md](SPEC.md) を参照してください。

## 構成

| クレート | 役割 |
|---|---|
| `hsl-proto` | フレーミング、バージョン交渉、Stream 1/2 メッセージ、TLS ピン検証、HMAC 証明、Base64 / OSC 52 デマルチプレクサ |
| `hsl-client` | Windows / CLI クライアント（バイナリ名: `hsl` / `hsl.exe`） |
| `hsl-server` | Linux 常駐デーモン & PTY 管理（バイナリ名: `hsl-server`） |

## Quick Start

### 1. Linux サーバー側（`hsl-server`）

Rust（`edition = "2024"` 対応版）でビルドし、パスの通った場所へ配置します（`hsl` が SSH 経由で `hsl-server --bootstrap` を呼び出します）。

```bash
cargo build --release -p hsl-server
install -m 0755 target/release/hsl-server ~/.local/bin/hsl-server
```

ログアウト後もデーモンとセッションを維持したい場合は、必要に応じて以下を有効化してください。

```bash
loginctl enable-linger "$USER"
```

リモートから接続するには、既定の `127.0.0.1:49222` ではなく到達可能なインターフェース（例: Tailscale IP や `0.0.0.0` + ファイアウォール制限）を明示して起動します。

```bash
# 例: 特定インターフェース IP に限定して待受（推奨）
hsl-server daemon --listen <INTERFACE_IP>:49222

# 例: 全インターフェースで待受（firewalld 等で UDP/TCP 49222 を制限してください）
hsl-server daemon --listen 0.0.0.0:49222
```

状態ディレクトリは `~/.local/state/hsl/`（`0700`）に作成され、`daemon.lock` / `daemon.sock` / `daemon.log` を保持します。

### 2. Windows クライアント側（`hsl.exe`）

GitHub Actions（`Windows Build` ワークフロー）のアーティファクト `hsl-windows-x86_64-msvc`、または Windows MSVC 環境でのビルドで `hsl.exe` を取得し、`PATH` の通ったフォルダへ配置します。

```powershell
# Windows 上で直接ビルドする場合
cargo build --release -p hsl-client
# 出力先: target\release\hsl.exe
```

`ssh.exe` で接続できるホスト名（`~/.ssh/config` のエイリアス含む）を指定して起動します。

```powershell
# 新規セッションを開始
hsl <host>

# セッション一覧 / 終了
hsl <host> --list
hsl <host> --kill <SESSION_ID>

# 既存セッションへ再接続（別クライアント接続中は既定拒否、奪取する場合のみ --force / -d）
hsl <host> --attach <SESSION_ID>
hsl <host> --attach <SESSION_ID> --force
```

強制脱出したい場合は `Enter` に続けて `~.` を入力します。

## CLI リファレンス

### `hsl`（クライアント）

- `hsl <host> [--attach <ID>] [--force|-d]`
- `hsl <host> --list`
- `hsl <host> --kill <ID>`
- `hsl --addr <ADDR:PORT> --pin <SHA256_HEX>`（SSH/認証なしの手動接続モード）

### `hsl-server`（サーバー）

- `hsl-server daemon [--listen <ADDR:PORT>] [--foreground] [--retry-bind]`
- `hsl-server --bootstrap [--listen <ADDR:PORT>] [--retry-bind]`（`hsl` が SSH 経由で内部利用）
- `hsl-server --list`
- `hsl-server --kill <ID>`
- `hsl-server --attach <ID> [--force|-d]`
- `hsl-server --shutdown`
- `hsl-server [--listen <ADDR:PORT>]`（手動単線モード）

## Troubleshooting

### `~/.ssh/config`（または `Include` 先）の UTF-8 BOM エラー

`hsl` は `~/.ssh/config` および `Include` 先に UTF-8 / UTF-16 BOM が含まれる場合、一時 `-F` ファイルの自動生成は行わずエラー停止します。対象ファイルを **UTF-8（BOM なし）** で保存し直してから再実行してください。

### `127.0.0.1` 既定待受で接続できない / `os error 10049`

- `hsl-server` の既定待受は **`127.0.0.1:49222`** のため、外部ホストから接続する際は `--listen <INTERFACE_IP>:49222` または `--listen 0.0.0.0:49222` を指定して起動する必要があります。リモート接続に対してサーバーが `127.0.0.1` / `::1` を返した場合、`hsl` は Windows 自身のループバックへ誤接続しないよう案内を出して停止します。
- サーバーを `0.0.0.0:49222` / `[::]:49222` で起動した場合、サーバー側では `SSH_CONNECTION` のサーバー側 IP を優先返却し、取得できない場合でもクライアント側が `ssh -G` の `hostname`（無ければ `<host>`）を解決した IP に差し替えます。クライアントは未指定アドレス（`0.0.0.0` / `::`）への直接 `connect()` を拒否します（Windows Winsock の `os error 10049` 防止）。
- 起動直後にインターフェース（例: `tailscale0`）のアドレスが未準備の場合は `--retry-bind` を付けてください。

### デーモンの再起動と `daemon.lock`

1 ユーザー 1 常駐デーモンのため、実行中は `~/.local/state/hsl/daemon.lock` の `flock(LOCK_EX)` で多重起動を防止します。待受アドレスやバイナリを切り替える際は、先に停止してから再起動してください。

```bash
hsl-server --shutdown
hsl-server daemon --listen <INTERFACE_IP>:49222
```

起動タイムアウト時は `~/.local/state/hsl/daemon.log` を確認してください。なお、別プロトコルバージョンの旧デーモンが残っている場合も `--shutdown` で停止してから再実行します。

## セキュリティ方針・既知の制限

- **既定待受はループバック（`127.0.0.1:49222`）**: 明示的に `--listen` を指定しない限り外部インターフェースへ公開しません。`0.0.0.0` 等で待受する場合は、ファイアウォール（`firewalld` 等）や VPN（Tailscale 等）で UDP/TCP `49222` の到達元を制限してください。
- **同時セッション上限**: 1 デーモンあたり最大 16 セッション（未接続のまま自然終了した PTY セッションは自動回収されますが、生存中のセッションは TTL で自動消去されません）。
- **未実装 / 対象外**: ポート転送（`-L` / `-R`）、適応型ローカルエコー（`--predict`）、ANSI 剥離コピー、OSC 133 連携、BOM 自動除去などは [SPEC.md](SPEC.md) の方針により実装していません。
- **クロスプラットフォーム**: サーバー（`hsl-server`）は Unix / Linux 向けです。クライアント（`hsl.exe`）の Win32 API 固有処理（VT Raw / クリップボード直書込 / `SIO_UDP_CONNRESET`）は Windows ビルド・実機でのみ動作します。

## 開発・検証コマンド

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo tree -i ring   # 空であること
```

## ライセンス

[MIT](LICENSE)
