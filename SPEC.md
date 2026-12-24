# Homeostasis Link (`hsl`) Specification

本ドキュメントは `hsl` (Homeostasis Link) の確定アーキテクチャ仕様・ガードレール・実装禁止事項を定義する。
以降の全フェーズは本仕様に従う。

- リポジトリ: `~/homeostasis-link`（Cargo Workspace: `hsl-proto` / `hsl-client` / `hsl-server`）
- 配布物: Windows ネイティブ単体バイナリ `hsl.exe`、Linux (`fedora-dev`) 常駐デーモン `hsl-server`

---

## 1. 技術スタック・ビルド設定

- Rust `edition = "2024"`（`rustc 1.100.0` で対応確認済み）
- 主要依存:
  - `quinn` (`default-features = false`, `features = ["runtime-tokio", "rustls-aws-lc-rs"]`) — `Cargo.lock` で `quinn-proto >= 0.11.19` を確認
  - `rustls` (`default-features = false`, `features = ["aws_lc_rs", "prefer-post-quantum", "std"]`)
  - `aws-lc-rs`（チャレンジ/レスポンス HMAC-SHA256 等、`rustls` と同一系）
  - `tokio`
  - `nix`（`hsl-server` の `[target.'cfg(unix)'.dependencies]` 限定。`fs`, `ioctl`, `process`, `signal`, `socket`, `term`, `user`）
  - `subtle`（定数時間比較）
  - `zeroize`（メモリ消去）
  - `thiserror`
- 暗号バックエンドは `aws-lc-rs` 一本。`ring` は非推奨のため使用禁止。
- `[profile.dev]` / `[profile.release]` ともに `panic = "unwind"` を明示（1セッション異常時のデーモン道連れ死を隔離）。
- テレメトリ完全ゼロ。外部通信を伴う依存の追加禁止。

---

## 2. 2ストリーム分離（論理構成）

- **Stream 1 [最優先・順序保証]**: キー入力 / PTY 出力 / リサイズ / 制御通知 / `SessionExited(code)`
  - Downlink `seq`: OSC 52 抽出後のリングバッファ絶対バイト位置（1バイト不変）。制御フレームは別カウンタ (`ctrl_seq`) で管理。
  - Catchup 再送時は `IS_CATCHUP` フラグおよび `CatchupEnd` 境界を明示。
  - Uplink `input_seq` ＋ Server 発 `last_applied_input_seq` ACK で二重キー適用・リプレイを防止。
- **Stream 2 [低優先・片方向]**: 巨大 OSC 52 転送レーン
  - 上限: 8 MiB（上限超過時は無言破棄せず通知）。
  - チャンク分割: 16 KiB 単位。

---

## 3. トランスポート（ハイブリッド・直列遅発フォールバック）

### Primary: QUIC (`quinn` / UDP)
- TLS 1.3 ＋ SHA-256 証明書ピン検証
  - 固定 ALPN 強制
  - ダミー SNI 許可
  - `CryptoProvider` への署名検証委譲を必須化（署名素通り禁止）
- `max_early_data_size = 0`（0-RTT リプレイ禁止）
- Connection ID で IP 移動維持（不達時は `0.0.0.0:0` へ `rebind()` ＋ Windows ソケット `WSAECONNRESET` 対策）
- `initial_mtu = 1200` 固定 ＋ `mtu_discovery_config(None)`（Tailscale MTU 1280 対策）

### Fallback: 素 TLS 1.3 over TCP（WebSocket 廃止）
- QUIC が 2.5s 無応答時は試行を明示キャンセル後に直列切替（接続後データ途絶時も切替）
- `TCP_NODELAY` 必須
- `TCP_NOTSENT_LOWAT` (~16 KiB) は Linux `hsl-server` 側のみ適用（Winsock 非対応）
- 2段タイムアウト: TLS 5s ＋ 認証待ち 4s
- Stream 1 空 ＋ LOWAT 空き時のみ Stream 2 を 16 KiB 単位で 1 チャンク差込（クレジット制御不要）

---

## 4. 再接続・認証・競合解決

- 先頭でプロトコルバージョン交渉（旧デーモン残存時は停止／再起動を案内して安全終了）。
- 初回 / `--attach`:
  - SSH 経由ワンタイムトークン（30s monotonic 期限・1回使用で即失効）
  - 認証後に世代別 `reconnect_key` ＋ `conn_seq` を発行（メモリ保持、`zeroize` 消去、`subtle` 定数時間比較）
- 再接続認証: チャレンジ ＋ `reconnect_key` による HMAC-SHA256 証明（SessionID 単体認証禁止）。
- 競合2系統:
  - 同世代 `reconnect_key`: 自動差替（最大 `conn_seq` 優先）
  - 別タブ SSH トークン: 既定拒否（`--force` / `-d` 指定時のみ奪取＋鍵世代更新）
- 接続復帰時の順序固定:
  1. 認証
  2. `IS_CATCHUP` 差分再送（終端に `CatchupEnd`）
  3. `TIOCSWINSZ`
- 切断理由コードの厳格分離:
  - 即終了（再接続不可）: `REPLACED_BY_NEW_CLIENT`, `TLS_PIN_MISMATCH`, `AUTH_REJECTED`, `NOT_FOUND`, `PROTOCOL_MISMATCH`, `SESSION_CONFLICT` 等
  - 再接続 OK: `NETWORK_TIMEOUT` 等
- アダプティブ Keepalive（通信直後 2s / アイドル 10s）＋ Dead Timeout 15s ＋ 指数バックオフ ＋ スリープ復帰検知（monotonic vs wall clock）。

---

## 5. Windows Native Client (`hsl-client` / `hsl.exe`)

- Win32 VT Raw 直結（スクロールバック / 検索 / 選択コピー生存）、起動時 `CP_UTF8` 設定・終了時復元、非 TTY パイプ安全終了。
- 3段復元: `Drop` ＋ `SetConsoleCtrlHandler` ＋ panic hook。
- 終了 / 切断前に VT モード無効化列を送出（Kitty 拡張 Pop は Server 側 Push 観測時のみ送出）。
- Leading-edge バッチ書込（初手即描画 / 連続出力のみ最大 16ms、必ず UTF-8 文字境界でフラッシュ）。
- 入力 `ReadFile` は専用 OS スレッドでブロック実行（`CancelIoEx` / `WFMO` 不使用）。終了 / 脱出時は「モード/`CP_UTF8` 復元 → VT 無効化 → `process::exit`」で回収。
- リサイズ: `srWindow` 周期監視（100〜250ms）、リモート終了コードを伝搬終了。
- チャンク跨ぎ状態機械（UTF-8 / CSI / OSC / `~.` 判定、Bracketed Paste 中停止）。
- 強制脱出: `Enter -> ~.`（保留式 SSH 互換）。瞬断中は入力バッファ維持、Dead 確定（10〜15s）時のみ未送信入力破棄＋入力停止。
- 安全フィルタ:
  - OSC 52 Read(`?`) 二重遮断（tmux DCS ラップ込み）
  - `IS_CATCHUP` 区間限定で過去クエリ（`ESC[6n/c`, `OSC 10/11`）無害化
  - 不正制御文字サニタイズ
- Stream 2 受信: 端末へ流さず Base64 デコード → Win32 `CF_UNICODETEXT` (UTF-16LE + NUL) ＋ `OpenClipboard` 再試行直書込（上限超過時は無言破棄せず stderr 警告）。
- 設定解決: `~/.ssh/config` BOM 検知 → エラー停止、`ssh.exe -G` 委譲（非 UTF-8 フォールバック）、`READY` 確認後に stdin で初回秘密渡し、マジックバイトで `.bashrc`/`motd` 雑音スキップ。
- `hsl --list` / `--kill` は SSH 経由の薄ラッパーで `hsl-server` (`daemon.sock`) を叩く。

---

## 6. Linux Server (`hsl-server`)

- 1ユーザー1常駐デーモン（既定待受ポート `49222` 固定1ポート統合 ＋ Unix ソケット相乗り）、配置 `~/.local/state/hsl/`（`chmod 0700`）。
- `daemon.lock` の `flock(LOCK_EX)`、`setsid()` + `umask(0o077)` + `chdir` + fd 0/1/2 → `/dev/null`、起動時 `ECONNREFUSED` の死に `.sock` のみ `flock` 下で `unlink`。
- 長寿命自己署名証明書（起動生成）＋ SHA-256 ピン ＋ ALPN 強制。
- 直列パイプライン必須: `PTY Master -> OSC 52 抽出デマルチプレクサ -> 出力リングバッファ -> Stream 1`
  - 抽出済み OSC 52 Write のみ Stream 2 へ片方向送出。
  - `Read(?)` は DCS ラップ込みで入口即破棄。
  - 切断中 Write 破棄。
  - 終端欠落時は残骸破棄＋ stderr 警告で強制復帰。
  - BEL/ST ＋ `tmux` DCS 二重 ESC 解除。
- PTY:
  - login shell、`TERM`/`COLORTERM`/`LANG` 明示
  - spawn 時 `SIGPIPE` → `SIG_DFL` 復帰
  - `EIO` + `waitpid` 回収 → `SessionExited(code)` + `killpg` 終了
  - 全 FD `O_CLOEXEC` ＋ 不要 FD クローズ
  - Kitty Push 観測、非停止読取
- リングバッファ: 上限 32 MiB / session。送信タスクが読取カーソル追従。1周溢れ時は PTY を止めず上書き＋Gap 通知（`CAN(\x18)` / `ST(\x1b\\)` → `\x1b[0m` ＋ UTF-8 境界）。
- 資源・防御:
  - 最大 16 セッション
  - 未認証 TCP 同時上限 ＋ 認証失敗レート制限
  - 未認証 UDP 増幅応答禁止
  - トークン期限 `Instant` monotonic
  - 既定セッション寿命無期限
  - ログ上限ローテーション＆秘密/生バイト `Debug` ダンプ禁止
  - 引数エスケープ＆stdin 受渡
  - `tailscale0` バインド再試行（or `0.0.0.0/::` + firewalld）
  - 運用前提: `loginctl enable-linger $USER`

---

## 7. ガードレール（開発規約）

- 勝手な `git push` 禁止。
- テレメトリ導入禁止。
- 外部通信を伴う依存の追加禁止。
- 指定外の機能実装禁止。
- 変更は最小・明瞭に保ち、巨大ファイル（GOD クラス）を作らず責務ごとにモジュールを分割する。

---

## 8. 保留・不採用リスト（実装禁止 11 項目）

1. 適応型ローカルエコー (`--predict`)
2. 3〜4s 不安定時の打鍵破棄・ロック（Dead 確定 10〜15s 時のみ）
3. 300〜500ms 早漏 Happy Eyeballs
4. セッション TTL 自動掃除 (24〜96h)（既定無期限）
5. 無言 Last-Writer-Wins キック（別 SSH トークンは既定拒否＆`--force`/`-d`）
6. ANSI 剥離コピー ＆ OSC 133 連携
7. `-L` / `-R` ポート転送内蔵 (Stream 3)
8. `~/.ssh/config` BOM 抜け一時 `-F` 生成（エラー停止のみ）
9. タイトルバー (OSC 0/2) 自動上書き
10. OSC 52 サイレントレート制限（通知必須）
11. `~` を保留しない `Enter -> ~.` 即送信（保留式 SSH 互換）

---

## 9. フェーズ分割

- **Phase 0（完了）**: `SPEC.md` 作成、`Cargo.toml` 整備、`hsl-proto` 実装・単体テスト。
- **Phase 1（今回）**: 最小縦貫通 MVP（QUIC 単線・手動起動でシェルが動く。認証デーモン化・SSH 起動・TLS-TCP FB・Stream 2 抽出・再接続・保留枠 11 項目は未実装、OSC 52 は素通し）。
- **Phase 2 以降**: 未着手。
