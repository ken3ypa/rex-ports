<div align="center">

# rex-ports

**[Rex](https://www.superlogical.com/rex) ターミナルワークスペース向けの Dev サーバー & TCP リッスンポート管理プラグイン**

*外部依存ゼロ · Pure Lua 5.1 · Rex ネイティブ `terminal.ports` + リモートホスト + ローカル OS リスナー統合*

[![CI](https://img.shields.io/github/actions/workflow/status/ken3ypa/rex-ports/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/ken3ypa/rex-ports/actions/workflows/ci.yml)
[![Lua 5.1](https://img.shields.io/badge/Lua-5.1-2C2D72?style=for-the-badge&logo=lua&logoColor=white)](https://www.superlogical.com/rex/docs/reference/lua)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

<p>
  <a href="README.md">English</a> | <strong>日本語</strong>
</p>

<p>
  <a href="#なぜ-rex-ports-か">特徴</a> ·
  <a href="#アクション一覧">アクション</a> ·
  <a href="#インストール">インストール</a> ·
  <a href="#設定オプション">設定</a> ·
  <a href="#開発テスト">テスト</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<img src="assets/demo.gif" alt="rex-ports ワークフローデモ：ポート競合検知、Port Inspector、AIエージェント用Markdownコピー、Rexペインへのジャンプ、ゾンビポート停止" width="900" />

<sub><i>デモ：ランク順ポート一覧＆競合検知 → Port Inspector＆AIエージェント用 Markdown コピー → Rex ペインへジャンプ → 2日前のゾンビポートを停止</i></sub>

</div>

---

## なぜ `rex-ports` か？

Rex 上で複数の Git worktree と AI コーディングエージェント（Claude Code / Codex / Antigravity など）を並列稼働していると、毎日同じストレスに遭遇します。

- `EADDRINUSE: address already in use :::3000` — どのタブ・worktree・ゾンビプロセスが `:3000` を握っているのか？
- Next.js / Vite / Rails サーバーのログを見たいのに、どのペインで動かしていたか探すのが面倒
- サーバーの URL・メタデータ・直近ログをまとめて AI エージェントに貼り付けたい
- SSH / Tailscale 越しのリモート Rex ホストで動いているポートを確認してローカルへ転送したい

`rex-ports` は、Rex ネイティブの `com.superlogical.terminal.ports`・`com.superlogical.tunnel.info`（ローカル **＋ リモート Rex ホスト横断**）と、ローカル OS のリスナー検出（`lsof` / `ss`）を 1 つのコマンドパレット操作に統合します。

- **ペイン紐付きポート一覧**：各リッスン中 TCP ポートに **Rex セッション / タブ / ペイン**、**サービス名推定**（Next.js, Vite, Rails/Puma, Django, PostgreSQL, Redis, Docker, SSH tunnel 等）、**プロジェクト名＆Git ブランチ**、**稼働時間（uptime）**、**デュアルスタック重複集約**、**ポート競合（`CONFLICT`）バッジ**を付与してランク表示。
- **リモート Rex ホスト対応**：設定済みの `rex.servers()` を自動スキャンし、リモートポートは `rex forward open` でスプリット転送してブラウザ起動。
- **Rex 外のゾンビプロセスも捕捉**：バックグラウンドや別ターミナルのプロセス（`[EXT]`）も合流し、ノイズになる OS 常駐デーモン（`ControlCenter`, `rapportd`, `Spotify` 等）はデフォルト非表示（ピッカー内からいつでも切替可能）。
- **AI エージェント向け Markdown コピー**：ポート情報（絶対パス・稼働時間含む）＋直近 35 行のペインログ＋エージェントが自分で最新ログを追える `rex capture` コマンドを 1 発でコピー（macOS `pbcopy` の UTF-8 消失対策済み）。

---

## アクション一覧

すべてのアクションはコマンドパレット（`Cmd+Shift+P`）の **`Ports`** カテゴリに登録されます（子メニューでは `Esc` で 1 つ前に戻れます）。

| アクション | 内部名 | 内容 |
| --- | --- | --- |
| **Ports: List Listening Ports…** | `ports_list` | メインハブ：全リッスン中 TCP ポート一覧 → ペインへジャンプ / ブラウザ起動 / リモート転送 / URL コピー / AI エージェント用 Markdown＋ログコピー / CWD スプリット / `Ctrl+C` / `SIGTERM`（頑固な場合は `SIGKILL` 確認） |
| **Ports: Kill Port…** | `ports_kill` | 1 ステップ停止：一覧から選択、または **ポート番号を直打ち**（例：`3000` + Enter）して即停止。`Rex` 自身のプロセス誤殺ガード付き |
| **Ports: Kill Multiple Ports…** | `ports_kill_multi` | 複数ポートをチェック選択（`Cmd+Return`）して一括停止 |
| **Ports: Open Port in Browser…** | `ports_open` | Rex ネイティブの `client.url.open` でブラウザ起動（リモートポートは自動で `rex forward open`） |
| **Ports: Jump to Server Pane…** | `ports_jump` | Rex ペインで稼働中のサーバーのみ表示し、1 ステップで該当セッション・タブ・ペインへフォーカス移動 |
| **Ports: Current Project / Session Ports…** | `ports_current` | フォーカス中のペイン・プロジェクトディレクトリ・現在セッションに紐づくポートのみ表示 |
| **Ports: Active Forwards & Tunnels…** | `ports_tunnels` | アクティブな `com.superlogical.tunnel`（detached な `rex forward` 含む）の一覧・接続数確認・ブラウザ起動・クローズ |

### 非対話 CLI 実行（`rex do`）

スクリプトや AI エージェントからも直接呼び出せます。

```sh
rex do ports_list json=true             # 全リッスンポートの JSON スナップショット
rex do ports_kill port=3000             # :3000 を握るプロセスへ SIGTERM
rex do ports_kill port=3000 force=true  # 即座に SIGKILL (-9)
rex do ports_open port=3000             # :3000 をブラウザで開く（リモートは自動転送）
rex do ports_jump port=3000             # :3000 を動かしている Rex ペインへフォーカス
```

---

## インストール

### AI コーディングエージェントに任せる（Claude Code / Codex / Antigravity）

以下をそのままエージェントに貼り付けるだけで導入できます。

```text
ken3ypa/rex-ports を ~/.config/rex/init.lua に導入してください。
https://raw.githubusercontent.com/ken3ypa/rex-ports/main/skills/rex-ports/SKILL.md の手順に従い、
`rex config check` を実行したうえで、Rex のリロード前に確認してください。
```

### [Amber](https://github.com/rawnly/amber) を使う場合

```lua
-- ~/.config/rex/init.lua
amber.setup({
  plugins = {
    {
      "ken3ypa/rex-ports",
      opts = {
        keybindings = {
          ports_list = "ctrl+b>p>l",
          ports_kill = "ctrl+b>p>k",
          ports_kill_multi = "ctrl+b>p>K",
          ports_open = "ctrl+b>p>o",
          ports_jump = "ctrl+b>p>j",
          ports_current = "ctrl+b>p>c",
          ports_tunnels = "ctrl+b>p>t",
        },
      },
    },
  },
})
```

設定後、インストールを実行します。

```sh
amber install ken3ypa/rex-ports
```

### [lazy.rex](https://github.com/TaterDoge/lazy.rex) を使う場合

```lua
return {
  {
    "ken3ypa/rex-ports",
    opts = {
      keybindings = {
        ports_list = "ctrl+b>p>l",
        ports_kill = "ctrl+b>p>k",
        ports_kill_multi = "ctrl+b>p>K",
        ports_open = "ctrl+b>p>o",
        ports_jump = "ctrl+b>p>j",
        ports_current = "ctrl+b>p>c",
        ports_tunnels = "ctrl+b>p>t",
      },
    },
  },
}
```

### 手動インストール（`~/.config/rex/init.lua`）

```sh
git clone https://github.com/ken3ypa/rex-ports ~/.config/rex/plugins/rex-ports
```

```lua
-- ~/.config/rex/init.lua
local dir = assert(package.path:match("^(.-)%?%.lua;"))
package.path = dir .. "plugins/rex-ports/lua/?.lua;"
  .. dir .. "plugins/rex-ports/lua/?/init.lua;"
  .. package.path

require("rex-ports").setup({
  keybindings = {
    ports_list = "ctrl+b>p>l",
    ports_kill = "ctrl+b>p>k",
    ports_kill_multi = "ctrl+b>p>K",
    ports_open = "ctrl+b>p>o",
    ports_jump = "ctrl+b>p>j",
    ports_current = "ctrl+b>p>c",
    ports_tunnels = "ctrl+b>p>t",
  },
})
```

設定チェック＆リロード：

```sh
rex config check
rex config reload
```

---

## 設定オプション

すべての項目は省略可能です。

```lua
require("rex-ports").setup({
  -- Rex ペイン外のローカル OS リスナー（lsof / ss）もスキャンする
  include_external = true,

  -- 設定済みリモート Rex ホスト（rex.servers()）も横断スキャンする
  include_remote_servers = true,

  -- OS 常駐デーモン（ControlCenter, rapportd, Spotify 等）を初期表示に含めるか
  include_system = false,

  -- 追加で隠したいプロセス名（デフォルト除外を解除したい場合は `Spotify = false`）
  ignore_processes = {},

  -- 初期表示から隠したいポート番号のリスト
  ignore_ports = {},

  -- 特定ポートの URL スキーム上書き（443 / 8443 / 4443 はデフォルト https）
  schemes = {},

  -- ワイルドカード / ループバック接続時のホスト名
  localhost = "localhost",

  -- `rex forward open` や CWD スプリットの分割方向（"horizontal" / "vertical"）
  split_direction = "horizontal",

  -- `rex` CLI バイナリのパス（未指定時は PATH と Rex.app から自動検出）
  rex_bin = nil,

  -- 任意のキーバインド設定: { [action_name] = "<rex key sequence>" }
  keybindings = {},
})
```

---

## 開発・テスト

```sh
# Lua 5.1 単体テスト + 実物 `rex config check --json` 検証を実行
./tests/run.sh

# 起動中の Rex サーバーに対する読み取り専用ライブスキャン検証
REX_PORTS_LIVE_TEST=1 python3 tests/verify_rex_ports.py
```

導入・トラブルシュート用のエージェントスキルは [`skills/rex-ports/SKILL.md`](skills/rex-ports/SKILL.md) に同梱しています。

## コントリビューション・セキュリティ

- PR・Issue は歓迎です。詳細は [CONTRIBUTING.md](CONTRIBUTING.md) と [CHANGELOG.md](CHANGELOG.md) を参照してください。
- セキュリティ上の脆弱性は [SECURITY.md](SECURITY.md) に従い非公開で報告してください。

## ライセンス

MIT
