# iswt-CMS 開発引き継ぎメモ（新会話用）

このファイルは、Perl 製 Kukiki-（`binzume/kukiki-`）のセットアップ会話から **Rust での 1からの作り直し（`~/AI/iswt-CMS`）** へ移行するための引き継ぎドキュメントです。  
新しい会話を開いたら、まず `@HANDOFF.md` を参照して進めてください。

---

## 1. 背景と目的

- これまで `https://standard-dev.uk/` で Perl 製 2008年頃の CMS `binzume/kukiki-` を Nginx + `fcgiwrap` で動かしていた。
- しかし本家バグ（`@ARGV` 未転送・設定保存バグ・`[...]` ブロック消せないバグ・文字コードヘッダ漏れ・脆弱な Cookie 認証など）が次々出たため、**見た目の味（2000年代 `binzume.net` 風のシンプル 3ペイン）だけ残して中身を Rust で綺麗に作り直す**ことにした。
- **将来的に掲示板（BBS）を実装したい**ため Rust を採用している。

---

## 2. サーバー環境（確認済み）

- **OS**: Ubuntu（Nginx + Certbot により `https://standard-dev.uk/` が HTTPS 運用中）
- **Rust 環境**: `rustc 1.99.1` / `cargo` 導入済み
- **既存の Kukiki 環境（移行まで並行稼働中）**:
  - 本番: `/var/www/kukiki/`（Nginx 設定は `/etc/nginx/sites-available/default`）
  - 開発用コピー: `/home/standard/code/kukiki/`
  - 既存資料: `/home/standard/AI/kukiki-nginx-fcgiwrap-setup.md`, `/home/standard/AI/kukiki-syntax-and-style-guide.md`
  - **注意**: `/var/www/kukiki/` と `/etc/nginx/sites-available/default` は `iswt-CMS` が完成して切り替えるまで触らない（あるいはテスト用パス/ポートで並走させる）。

---

## 3. ユーザー・デザインの好み（重要）

- **開発スタイル**: ユーザーは C/C++, C#, Rust の順に書ける。サーバー設定・ファイル配置コマンドはユーザーが確認しながら実行したい場合もあるので、大きな本番切替前は方針を確認すること。
- **デザイン方針（絶対に守ること）**:
  - **シンプル・3ペイン（左メニュー・中央メイン・右ページ一覧/モジュール）・見やすい・ほどほどに古い（2000年代後半 `binzume.net` 風）**
  - **NG（嫌われるデザイン）**: モダンな SaaS/AI っぽい角丸カード・ドロップシャドウ・スレート系配色（`#f4f6f9`, `#cfd8e6`）・強制モダンフォント・あるいは逆に `#bbb` 濃グレー＋原色シアン `#dff` のような古すぎ＆見づらすぎるもの。
  - 今 `static/styles/homepage.css` と `templates/layout.html` に、ユーザーが「おーいいじゃん」と承認済みの 3ペインデザインを入れてあるため、基本はこの CSS の世界観を維持して拡張する。

---

## 4. 現在の雛形（Phase 1 完了済み）

- `Cargo.toml`: `axum 0.8`, `tokio 1`, `minijinja 3` (`serde`), `pulldown-cmark 0.13`, `tower-http 0.7` (`fs`), `serde 1`
- `src/main.rs`:
  - `GET /`, `GET /pagelist`, `GET /{*path}` で `content/*.md` を HTML 化して `templates/layout.html` に差し込む（`.html` 付き・ディレクトリ末尾 `/` 両対応、パストラバーサル対策済み）
  - `GET /styles/*` で `static/styles/` を配信
  - 左ペインに `content/menu.md` ＋ 最近の更新10件、右ペインにページ一覧（`menu.md` と `pagelist.md` は除外）を表示
  - `content/index.md` には元のトップページ内容（プロフィール・X/Twitter・GitHubリンク）を移植済み

---

## 5. 今後のロードマップ（実装状況とこれから）

1. **Phase 2: ブラウザからの編集・ログイン・ファイル添付（実装済み）**
   - `tower-cookies`（署名付き・`HttpOnly`・`Secure`）＋ `argon2`（Argon2id）での安全な管理者ログイン・CSRF 保護・ログイン試行レート制限（`cargo run -- setup` または `ISWT_ADMIN_PASSWORD_HASH`）
   - ページ作成・編集・削除（`tempfile::NamedTempFile` 経由のアトミック書き込み、Kukiki の `[...]` バグの無い素直な保存）
   - 画像・添付ファイルアップロード（`static/data/` への安全な保存、ファイル名・拡張子・10MiB 上限検証、`/data/` の `nosniff` 配信）
   - 簡易日記機能（`/_admin/diary` からの `content/diary/YYYY-MM-DD.md` 保存、`/diary/` の日付降順エントリ一覧）
   - 左右ペイン完全 Markdown 化＆差し込みウィジェット（`content/menu.md`・`content/right.md` 編集、`{{recent}}` / `{{recent:N}}`・`{{pagelist}}`・`{{calendar}}`・`{{tags}}`・`{{search}}`・`{{moecounter:名前:テーマ}}` 展開）
   - 自前アクセスカウンター（`src/counter.rs`：`/_counter/{name}.svg`＋`data/counters.json` 永続化・署名付き Cookie `iswt_counted` による 24 時間重複防止・`static/counter/<theme>/0..9.{gif,png}` 対応＆未配置時はレトロデジタル SVG フォールバック）
   - 技術ブログ向け拡張（同日複数投稿・`<!-- tags: ... -->` タグ・サイト全体横断検索＆論理式パーサ・月間テーブルカレンダー）
   - HTTP ルーティング自動テスト一式（`build_app()` + `tower::ServiceExt::oneshot()`）
2. **Phase 3: 掲示板（BBS）**
   - `rusqlite`（SQLite）でスレッド・レス管理（同時投稿に強いトランザクション）
   - **`ammonia`** による厳格な HTML サニタイズ / Markdown 無害化（XSS 対策）
   - 連投制限（IP ベースレートリミット）、削除キー機能、レスアンカー等
3. **Phase 4: 本番切り替え**
   - `cargo build --release` バイナリを `systemd` サービス化（例: `127.0.0.1:3000`）
   - `/etc/nginx/sites-available/default` を `fcgiwrap` から `proxy_pass http://127.0.0.1:3000;` へ切り替え（Certbot の SSL 設定はそのまま維持）
