#!/bin/sh
set -eu

# 初回起動時（content ボリュームが空のとき）のみ初期雛形を流し込む
if [ -d /app/content.example ] && [ -z "$(ls -A /app/content 2>/dev/null)" ]; then
  cp -a /app/content.example/. /app/content/
fi

exec /app/iswt-cms "$@"
