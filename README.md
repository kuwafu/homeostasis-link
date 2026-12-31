# hsl (Homeostasis Link)

SSH は切断や IP 変更に弱く、Mosh はターミナル側のスクロールバックや大容量クリップボード転送を損ない、Eternal Terminal (ET) は TCP 固定で OSC 52 と描画が同一ストリームに混ざります。  
**hsl (Homeostasis Link)** は、これらを同時に解決することを目指して Rust で開発しているリモートシェルです。クライアント（`hsl` / `hsl.exe`）およびサーバー常駐デーモン（`hsl-server` / `hsl-server.exe`）の両方が Windows と Unix/Linux に対応し、**`W→L` / `L→L` / `L→W` / `W→W` の全 4 経路**で低遅延・切断耐性・ターミナル本来の操作感を両立します。

| 経路 | クライアント | サーバー | 検証状況 |
|---|---|---|---|
| `W→L` | Windows (`hsl.exe`) | Linux (`hsl-server`) | Linux / Windows CI・実機確認済み（`hsl <host>` 接続、日本語入出力、`exit 42` 即復帰・`$LASTEXITCODE 42`、Tailscale SSH `SSH_CONNECTION` 渡し、`systemd --user` `kill -KILL` 後 5 秒自動復帰を確認） |
| `L→L` | Linux (`hsl`) | Linux (`hsl-server`) | Linux CI・実機テスト確認済み |
| `L→W` | Linux (`hsl`) | Windows (`hsl-server.exe`) | Linux / Windows CI 通過（`sshd` 経由 `CREATE_BREAKAWAY_FROM_JOB`・Windows ファイアウォール疎通は実機確認待ち） |
| `W→W` | Windows (`hsl.exe`) | Windows (`hsl-server.exe`) | Windows CI・Windows 11 実機確認済み（PowerShell 5.1、`chcp 932` → `65001` 日本語出力、`exit 42` 即復帰・`chcp 932` / `$LASTEXITCODE 42` 復元、ヘッドレス `conhost.exe` 残留なしを確認；対話 IME 変換のみ未確認） |

| 比較軸 | SSH | Mosh | Eternal Terminal (ET) | `hsl` (Homeostasis Link) |
|---|---|---|---|---|
| 切断耐性・IP モビリティ | なし（TCP 切断で終了） | 〇（UDP / SSP） | 〇（TCP 再接続） | 〇（QUIC Connection ID / `rebind()` + HMAC 再接続） |
| ネイティブスクロールバック / 検索 | 〇 | △（独自画面同期により制約あり） | 〇 | 〇（Win32 VT Raw 直結） |
| 大容量 OSC 52 | 端末依存（同一 TCP 上） | 非対応または制約あり | 同一ストリーム（分離なし） | 〇（Stream 2 分離・上限 8 MiB / 16 KiB 分割・`Read(?)` 二重遮断） |
| UDP 遮断時の自動退避 | TCP のみ | なし（UDP 必須） | TCP のみ | 〇（2.5 秒無応答 / 途絶で TLS 1.3 over TCP へ直列切替） |
| Windows ネイティブ体験 | `ssh.exe` 同梱 | WSL / Cygwin 等が一般的 | WSL 等が一般的 | 〇（`hsl.exe` 単体・`CP_UTF8` 保存/復元・`CF_UNICODETEXT` 直書込） |
| テレメトリ / 既定待受 | なし / sshd 設定依存 | なし / UDP 高ポート範囲 | なし / TCP 2022 等 | テレメトリ完全ゼロ / 既定 `127.0.0.1:49222` |

> **ステータス**: 初期開発版（`0.2.1`）。基本プロトコル・デーモン管理・再接続・TLS-TCP フォールバック・大容量 OSC 52 転送・Windows バックエンド（ConPTY / Named Pipe / `LockFileEx` / Job Object）・`server.conf` 永続化・自動起動テンプレートは実装および Linux / Windows CI 通過済みです。実機では `W→L` / `W→W` の接続・日本語出力・`exit 42` 復帰・`systemd --user` 自動復帰・Tailscale SSH `SSH_CONNECTION` 渡しを確認済みです。対話 IME 変換、`L→W` での `sshd` 経由 `CREATE_BREAKAWAY_FROM_JOB`、および Windows ファイアウォール疎通は実機確認待ちです。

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
| `hsl-client` | クロスプラットフォームクライアント（Windows: Win32 VT Raw + `CF_UNICODETEXT` 直書込 / Unix: `termios` + `SIGWINCH` + OSC 52 素通し、バイナリ名: `hsl` / `hsl.exe`） |
| `hsl-server` | クロスプラットフォーム常駐デーモン & PTY 管理（Linux: `openpty` + Unix domain socket + `flock` / Windows: ConPTY + Named Pipe + `LockFileEx` + Job Object、バイナリ名: `hsl-server` / `hsl-server.exe`） |

### 配布バイナリ（`.github/workflows/release.yml`）

GitHub Releases に添付される成果物名は以下の 4 バイナリ + `SHA256SUMS.txt` です。

| 成果物名 | 対象 OS / 役割 |
|---|---|
| `hsl-windows-x86_64.exe` | Windows クライアント（`hsl.exe` として配置） |
| `hsl-server-windows-x86_64.exe` | Windows サーバー（`hsl-server.exe` として配置） |
| `hsl-linux-x86_64` | Linux クライアント（`hsl` として配置） |
| `hsl-server-linux-x86_64` | Linux サーバー（`hsl-server` として配置） |
| `SHA256SUMS.txt` | 上記 4 バイナリの SHA-256 チェックサム |

> **チェックサム検証**: ダウンロード後は `SHA256SUMS.txt` で照合してください（Linux: `sha256sum -c --ignore-missing SHA256SUMS.txt`、Windows PowerShell: `Get-FileHash .\hsl-windows-x86_64.exe -Algorithm SHA256` と `SHA256SUMS.txt` の一致を確認）。

## Quick Start

### 1. Linux サーバー側（`hsl-server`）

[GitHub Releases](https://github.com/kuwafu/homeostasis-link/releases/latest) から `hsl-server-linux-x86_64` を取得するか、Rust（`edition = "2024"` 対応版）でビルドして `PATH` の通った場所へ配置します（`hsl` が SSH 経由で `hsl-server --bootstrap` を呼び出します）。

```bash
# Release バイナリを使う場合
curl -fL https://github.com/kuwafu/homeostasis-link/releases/latest/download/hsl-server-linux-x86_64 -o ~/.local/bin/hsl-server
chmod 0755 ~/.local/bin/hsl-server
```

```bash
# ソースからビルドする場合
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

### サーバー設定永続化（`server.conf`）と再起動耐性（自動起動）

#### 1. `server.conf` の配置と優先順位

`hsl-server` は起動時に任意の per-user 設定ファイル `server.conf`（UTF-8・BOM なし、`key = value` 形式）を読み込みます。

- **既定パス**
  - Linux / Unix: `$XDG_CONFIG_HOME/hsl/server.conf`（未設定・空なら `$HOME/.config/hsl/server.conf`）
  - Windows: `%LOCALAPPDATA%\hsl\server.conf`
- **書式**（空行・`#` コメント行・前後空白・CRLF を許容）
  ```ini
  # リモート接続用インターフェース IP に限定して待受（例）
  listen = <INTERFACE_IP>:49222
  ```
- **異常系**: ファイルが存在しない場合は無視して既定動作へ進みます。ファイルが存在し、BOM・不正書式・未知キー・重複キー・不正な `SocketAddr` が含まれる場合は、パスと行番号・理由付きのエラーで停止します。なお、CLI で `--listen` を明示指定した場合は `server.conf` を読み込まずに即座にそのアドレスを使用するため、設定破損・権限不備時でも明示指定での切り分け起動が可能です。
- **待受アドレス解決の優先順位**:
  1. 明示 CLI `--listen <ADDR:PORT>`
  2. `server.conf` の `listen = <ADDR:PORT>`
  3. （`--bootstrap` 時のみ）`SSH_CONNECTION` のサーバー側単一インターフェース IP（ループバック・未指定・マルチキャスト・リンクローカル IPv6 を除外）
  4. 既定値 `127.0.0.1:49222`（意図せぬ `0.0.0.0` 自動公開を防止）

#### 2. Linux: `systemd --user` による自動起動（[hsl-server.service](contrib/systemd/hsl-server.service)）

`hsl-server daemon --foreground --retry-bind` はフォークせずフォアグラウンド常駐するため、`Type=simple` で管理できます。`Restart=on-failure`・`RestartSec=5s`・`StartLimitIntervalSec=0` により、再起動直後に `tailscale0` 等のインターフェースが未準備でも自動復旧します。

```bash
mkdir -p ~/.config/hsl ~/.config/systemd/user
printf 'listen = <INTERFACE_IP>:49222\n' > ~/.config/hsl/server.conf
cp contrib/systemd/hsl-server.service ~/.config/systemd/user/hsl-server.service
loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now hsl-server.service
```

#### 3. Windows: タスクスケジューラによる自動起動（[install-hsl-server-task.ps1](contrib/windows/install-hsl-server-task.ps1)）

既定は管理者権限不要のカレントユーザー・ログオン時トリガー（`AtLogOn`）で、`hsl-server.exe daemon --retry-bind`（フォークせずコンソール切離し常駐・障害時自動再起動）を登録します。

```powershell
# 1. 待受アドレスを永続化（任意。未作成時は 127.0.0.1:49222）
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\hsl" | Out-Null
Set-Content -Path "$env:LOCALAPPDATA\hsl\server.conf" -Value "listen = <INTERFACE_IP>:49222" -Encoding Ascii

# 2. ログオン時自動起動タスクを登録（既定バイナリ: %LOCALAPPDATA%\hsl\bin\hsl-server.exe）
.\contrib\windows\install-hsl-server-task.ps1

# オプション例:
#   別パスや明示 --listen を指定する場合:
#     .\contrib\windows\install-hsl-server-task.ps1 -BinaryPath "C:\path\to\hsl-server.exe" -Listen "<INTERFACE_IP>:49222"
#   システム起動時（ログオン前）に起動する場合（管理者 PowerShell 必須）:
#     .\contrib\windows\install-hsl-server-task.ps1 -AtStartup
#   登録解除する場合:
#     .\contrib\windows\install-hsl-server-task.ps1 -Uninstall
```

### 2. Windows サーバー側（`hsl-server.exe` / `L→W`・`W→W`）

`hsl-server.exe` を `PATH` の通ったディレクトリ（例: `%LOCALAPPDATA%\hsl\bin`）へ配置します。OpenSSH Server（`sshd`）経由でリモートから `hsl` が起動します。

- **既定シェル解決順**: `PATH` 上に `pwsh.exe` が見つかれば最優先、無ければ `powershell.exe` にフォールバックし、UTF-8（コードページ `65001`）で起動します。
- **状態ディレクトリ・ログ**: `%LOCALAPPDATA%\hsl\state\`（未設定時は `%USERPROFILE%\.local\state\hsl\`）配下に `daemon.lock`（`LockFileEx`）・`daemon.log` を保持します（`bin\` や `server.conf` を置く親 `%LOCALAPPDATA%\hsl\` の ACL は変更せず、`state\` のみに `(OI)(CI)` 継承付きの SYSTEM＋自ユーザー限定 DACL を適用します）。ローカル IPC は SDDL で保護された Named Pipe（`\\.\pipe\hsl-<USER_SID>-<hash>`）を使用します。
- **デーモン起動モード**: `hsl-server.exe daemon` は `CREATE_BREAKAWAY_FROM_JOB` 付きでの切り離し起動を優先試行し、OpenSSH の Job 制約等で拒否された場合は `DETACHED_PROCESS | CREATE_NO_WINDOW` へフォールバックし、起動方式を `daemon.log` に記録します。

外部ホスト（`L→W` 等）から接続する場合は、既定ポート `49222` の UDP（QUIC）および TCP（TLS フォールバック）をファイアウォールで許可してください（以下は管理者 PowerShell での設定例です）。

```powershell
# 例: Private プロファイルで UDP/TCP 49222 の受信を許可（環境に応じて RemoteAddress / Profile を制限してください）
New-NetFirewallRule -DisplayName "hsl-server (UDP 49222)" -Direction Inbound -Protocol UDP -LocalPort 49222 -Action Allow -Profile Private
New-NetFirewallRule -DisplayName "hsl-server (TCP 49222)" -Direction Inbound -Protocol TCP -LocalPort 49222 -Action Allow -Profile Private
```

### 3. クライアント側（Windows `hsl.exe` / Linux `hsl`）

Windows では `hsl.exe` を、Linux では `hsl` を `PATH` の通ったフォルダへ配置します。

```powershell
# Windows: GitHub Releases から hsl.exe を配置する例
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\hsl\bin" | Out-Null
Invoke-WebRequest `
  -Uri "https://github.com/kuwafu/homeostasis-link/releases/latest/download/hsl-windows-x86_64.exe" `
  -OutFile "$env:LOCALAPPDATA\hsl\bin\hsl.exe"
```

```bash
# Linux: ソースから hsl クライアントをビルドする例
cargo build --release -p hsl-client
install -m 0755 target/release/hsl ~/.local/bin/hsl
```

ソースから Windows MSVC 環境でクライアント・サーバーを直接ビルドすることもできます。

```powershell
cargo build --release -p hsl-client -p hsl-server
# 出力先: target\release\hsl.exe, target\release\hsl-server.exe
```

`ssh` / `ssh.exe` で接続できるホスト名（`~/.ssh/config` のエイリアス含む）を指定して起動します。

```powershell
# 新規セッションを開始（既定: --remote-os auto）
hsl <host>

# リモート OS を明示してブートストラップする場合（auto | unix | windows）
hsl <host> --remote-os windows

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

- `hsl <host> [--attach <ID>] [--force|-d] [--remote-os auto|unix|windows]`
  - `--remote-os`: SSH ブートストラップ時のリモート実行ファイル解決戦略。
    - `auto`（既定）: まず `hsl-server --bootstrap` を試行し（Unix では 1 RTT のまま）、stderr が Windows `cmd.exe` / PowerShell のコマンド未検出エラーに一致した場合のみ `hsl-server.exe --bootstrap` を 1 回リトライします。
    - `unix`（`linux` 別名）: 常に `hsl-server --bootstrap` を呼び出します。
    - `windows`（`win` 別名）: 最初から `hsl-server.exe --bootstrap` を呼び出します。
- `hsl <host> --list [--remote-os auto|unix|windows]`
- `hsl <host> --kill <ID> [--remote-os auto|unix|windows]`
- `hsl --addr <ADDR:PORT> --pin <SHA256_HEX>`（SSH / 認証なしの手動接続モード）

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

- `hsl-server` / `hsl-server daemon` の既定待受は **`127.0.0.1:49222`** のため、外部ホストから接続する際は `server.conf`（`listen = <INTERFACE_IP>:49222`）または `--listen <INTERFACE_IP>:49222` / `--listen 0.0.0.0:49222` を設定してください。一方、`hsl-server --bootstrap` が `--listen`・`server.conf` ともに未指定かつリモート SSH 経由（`SSH_CONNECTION` に非ループバック・非リンクローカル IPv6 の単一サーバー IP が設定されている場合）でデーモンを新規起動するときは、`0.0.0.0` ではなくその単一インターフェース IP（`<SSH_SERVER_IP>:49222`）で待受します。既に稼働中のデーモンが `127.0.0.1` / `::1` をリモート接続に対して返した場合、`hsl` は Windows 自身のループバックへ誤接続しないよう案内を出して停止します。
- サーバーを `0.0.0.0:49222` / `[::]:49222` で起動した場合、サーバー側では `SSH_CONNECTION` のサーバー側 IP を優先返却し、取得できない場合でもクライアント側が `ssh -G` の `hostname`（無ければ `<host>`）を解決した IP に差し替えます。クライアントは未指定アドレス（`0.0.0.0` / `::`）への直接 `connect()` を拒否します（Windows Winsock の `os error 10049` 防止）。
- 起動直後にインターフェース（例: `tailscale0`）のアドレスが未準備の場合は `--retry-bind` を付けてください。

### デーモンの再起動と `daemon.lock`

1 ユーザー 1 常駐デーモンのため、実行中は `~/.local/state/hsl/daemon.lock` の `flock(LOCK_EX)` で多重起動を防止します。待受アドレスやバイナリを切り替える際は、先に停止してから再起動してください（終了処理で短時間フラッシュ・PTY 回収を行うため、直後の起動がロック待ちで失敗した場合は少し置いて再実行してください）。

```bash
hsl-server --shutdown
hsl-server daemon --listen <INTERFACE_IP>:49222
```

起動タイムアウト時は `~/.local/state/hsl/daemon.log`（Windows は `%LOCALAPPDATA%\hsl\state\daemon.log`）を確認してください。なお、別プロトコルバージョンの旧デーモンが残っている場合も `--shutdown` で停止してから再実行します。

### Windows `v0.2.0` からのアップグレード時の ACL 復旧

`v0.2.0` の `hsl-server.exe` は `%LOCALAPPDATA%\hsl` 直下の DACL を継承フラグなし（`InheritanceFlags: None`）で上書きしてしまう不具合があり、配下の `bin\`・`server.conf`・スクリプトがアクセス拒否になる場合があります。`v0.2.1` 以降では状態ディレクトリを `%LOCALAPPDATA%\hsl\state\` へ分離し、かつ `(OI)(CI)` 継承フラグ付き DACL に修正しています。`v0.2.0` で影響を受けたディレクトリは、PowerShell で以下を実行して親からの継承 ACL を復旧してから `v0.2.1` を配置してください。

```powershell
icacls "$env:LOCALAPPDATA\hsl" /reset /T
```

## セキュリティ方針・既知の制限

- **既定待受はループバック（`127.0.0.1:49222`）**: `hsl-server` / `hsl-server daemon` は明示的に `--listen` または `server.conf` の `listen` を設定しない限り外部インターフェースへ公開しません。`hsl-server --bootstrap`（`--listen`・`server.conf` 未指定）がリモート SSH から新規起動する場合も `0.0.0.0` へは公開せず、`SSH_CONNECTION` のサーバー側単一インターフェース IP に限定して待受します（取得不可・ループバック・未指定・リンクローカル IPv6 の場合は `127.0.0.1:49222`）。`0.0.0.0` 等で待受する場合は、ファイアウォール（`firewalld` 等）や VPN（Tailscale 等）で UDP/TCP `49222` の到達元を制限してください。
- **同時セッション上限**: 1 デーモンあたり最大 16 セッション（未接続のまま自然終了した PTY セッションは自動回収されますが、生存中のセッションは TTL で自動消去されません）。
- **未実装 / 対象外**: ポート転送（`-L` / `-R`）、適応型ローカルエコー（`--predict`）、ANSI 剥離コピー、OSC 133 連携、BOM 自動除去などは [SPEC.md](SPEC.md) の方針により実装していません。
- **クロスプラットフォーム**: クライアント（`hsl` / `hsl.exe`）およびサーバー（`hsl-server` / `hsl-server.exe`）の双方で Unix/Linux と Windows バックエンドを分離実装しています。Win32 固有処理（ConPTY、Named Pipe、`LockFileEx`、Job Object、VT Raw、クリップボード直書込、`SIO_UDP_CONNRESET`）は Windows ビルド・実機でのみ動作します。

## 開発・検証コマンド

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# 出力が空であることを確認
cargo tree -i ring
```

## ライセンス

[MIT](LICENSE)
