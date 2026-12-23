# iswt-CMS

Kukiki-（Perl CGI）から移行するために作成中の、Rust 製軽量 CMS（ホームページ・Markdown 記事・将来的な掲示板 BBS 対応）。

## ディレクトリ構成

- `src/main.rs` — Axum Web サーバー本体・`build_app()` ルーティング・CLI (`setup` / `hash-password`)
- `src/auth.rs` — 管理者認証（`argon2` + `tower-cookies` 署名付き Cookie + CSRF + レート制限）
- `src/blog.rs` — タグ抽出・サイト全体検索（`/search`）・月間テーブルカレンダー・複数記事支援
- `src/content.rs` — Markdown 記事の配信・作成・編集・削除・ブログ投稿（`write_atomic` による安全な保存）
- `src/counter.rs` — 自前アクセスカウンター（`data/counters.json` 永続化・Cookie 重複防止・SVG 生成）
- `src/upload.rs` — 画像・添付ファイルのアップロード (`multipart`) と `/data/` 管理
- `src/render.rs` — `pulldown-cmark` 変換・HTML エスケープ・`minijinja` 描画
- `src/site.rs` — ディレクトリ別 `site_title` / `site_comment` 設定 (`data/site_config.json`)
- `src/tests.rs` — ユニットテスト＆HTTP ルーティング自動テスト
- `templates/layout.html` — 3ペイン HTML テンプレート（`minijinja`）
- `Dockerfile` / `docker/entrypoint.sh` — 本番用マルチステージコンテナ定義（`debian:bookworm-slim`）
- `.github/workflows/deploy.yml` — `main` への push でテスト・`clippy`・GHCR ビルド・VPS 自動反映を実行
- `static/styles/homepage.css` — 2000年代 `binzume.net` 準拠のレトロ 3ペイン CSS
- `static/data/` — アップロード画像・添付ファイル保存先（`.gitignore` 対象）
- `static/counter/` — カウンター用テーマ画像配置先（`.gitignore` 対象。`0..9.{gif,png}` と任意の `_start`/`_end` に対応、未配置時は内蔵レトロ SVG を描画）
- `content/` — Markdown（`.md`）記事データ（`.gitignore` 対象。初期雛形は `content.example/`）
- `content.example/` — 初回セットアップ用の記事・左右ペイン見本
- [MARKDOWN.md](./MARKDOWN.md) — 記事執筆用の Markdown・拡張構文・独自ウィジェット一覧

## 初期設定（新規クローン・本番配置時）

```bash
# 1. 初回のみ記事雛形を content/ へコピー（既存 content/ がある場合は不要）
cp -rn content.example content   # Windows PowerShell: Copy-Item -Recurse content.example content

# 2. data/admin.json (0600, .gitignore 対象) に Argon2id ハッシュと Cookie 署名鍵を生成
cargo run -- setup
```

または環境変数 `ISWT_ADMIN_PASSWORD_HASH`（`cargo run -- hash-password` で生成）と `ISWT_COOKIE_SECRET` を渡して起動することもできます。

> **ローカル HTTP テスト時の注意**  
> Cookie は既定で `Secure` 属性付きで発行されます。TLS 無しの LAN IP 等（`https://` や `localhost` 以外）でログインを試す場合は `ISWT_COOKIE_SECURE=false` を付けて起動してください。

## 起動方法（開発プレビュー）

```bash
cargo run
# http://127.0.0.1:3000/ で待ち受け（PORT=8080 / HOST=0.0.0.0 で変更可）
```

## テスト

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

## ライセンス・クレジット

### ソフトウェア本体 (`iswt-CMS`)

- 本リポジトリのソースコード・テンプレート・独自 CSS は **[MIT License](./LICENSE)** のもとで公開しています（`Copyright (c) 2026 Standard8989`）。
- 依存 Rust クレートはすべて許容型ライセンス（`MIT` / `Apache-2.0` / `BSD-2-Clause` / `BSD-3-Clause` / `BSL-1.0` / `Unicode-3.0` / `Unlicense`）のみを使用しています。

### 第三者参考・テーマ素材に関する注意

- **レイアウト参考**: 2000 年代後半の `binzume.net`（`binzume/kukiki-` 系）のシンプル 3 ペイン構成・配色を参考にしていますが、HTML テンプレート・CSS・Rust バックエンドはすべて本プロジェクトで新規に実装しています。
- **アクセスカウンター機能・テーマ互換**: [journey-ad/Moe-Counter](https://github.com/journey-ad/Moe-Counter)（コード本体は MIT License）のテーマディレクトリ形式（`0..9.{gif,png}`, `_start`, `_end`）と互換性があります。
  - **重要**: 本家 `Moe-Counter` の README に **`MIT License, excluding all themes`** と明記されている通り、**各テーマ画像ファイル自体は MIT ライセンスの対象外**であり、各キャラクター・イラスト・アイコン等の元の権利者に著作権が帰属します（本家 Credits 欄では参照元・出典として `A-SOUL_Official`, `moebooru`, `gelbooru.com`, `Icons8` 等が挙げられています）。
  - そのため、本リポジトリには第三者のテーマ画像を同梱せず `.gitignore`（`/static/counter`）で管理外としています。画像未配置時は本プロジェクト内蔵のレトロデジタル SVG カウンターが動作します。
  - 公開サイト上でサードパーティ製テーマを利用する場合は、原作者クレジットの明記および利用対象・年齢制限（NSFW テーマ等）に十分ご配慮ください。
