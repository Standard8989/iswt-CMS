# iswt-CMS

Kukiki-（Perl CGI）から移行するために作成中の、Rust 製軽量 CMS（ホームページ・Markdown 記事・将来的な掲示板 BBS 対応）。

## ディレクトリ構成

- `src/main.rs` — Axum Web サーバー本体・`build_app()` ルーティング・CLI (`setup` / `hash-password`)
- `src/auth.rs` — 管理者認証（`argon2` + `tower-cookies` 署名付き Cookie + CSRF + レート制限）
- `src/blog.rs` — タグ抽出・サイト全体検索（`/search`）・月間テーブルカレンダー・複数記事支援
- `src/content.rs` — Markdown 記事の配信・作成・編集・削除・ブログ投稿（`write_atomic` による安全な保存）
- `src/upload.rs` — 画像・添付ファイルのアップロード (`multipart`) と `/data/` 管理
- `src/render.rs` — `pulldown-cmark` 変換・HTML エスケープ・`minijinja` 描画
- `src/tests.rs` — ユニットテスト＆HTTP ルーティング自動テスト
- `templates/layout.html` — 3ペイン HTML テンプレート（`minijinja`）
- `static/styles/homepage.css` — 2000年代 `binzume.net` 準拠のレトロ 3ペイン CSS
- `static/data/` — アップロード画像・添付ファイル保存先（`.gitignore` 対象）
- `content/` — Markdown（`.md`）記事データ

## 初期設定（管理者ログインを使う場合）

```bash
# data/admin.json (0600, .gitignore 対象) に Argon2id ハッシュと Cookie 署名鍵を生成
cargo run -- setup
```

または環境変数 `ISWT_ADMIN_PASSWORD_HASH`（`cargo run -- hash-password` で生成）と `ISWT_COOKIE_SECRET` を渡して起動することもできます。

> **ローカル HTTP テスト時の注意**  
> Cookie は既定で `Secure` 属性付きで発行されます。TLS 無しの LAN IP 等（`https://` や `localhost` 以外）でログインを試す場合は `ISWT_COOKIE_SECURE=false` を付けて起動してください。

## 起動方法（開発プレビュー）

```bash
cargo run
# http://127.0.0.1:3000/ で待ち受け（PORT=8080 cargo run でポート変更可）
```

## テスト

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```
