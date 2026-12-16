#!/bin/sh
# ══════════════════════════════════════════════════════════════════
# self-test.sh —— 证明 conformance kit **不是装饰品**
#
# 为什么需要这个：
#   一个永远输出 pass 的检查器，比没有检查器更糟——它会给人虚假的安全感。
#   本脚本起「说谎服务」，断言 kit 必须报 fail/no_verdict，而不是 pass。
#
# 三个病态场景（都对应我们踩过的真坑）：
#   A 假绿：所有端点都返回 200 + 空 body → R3 必须判 fail
#   B 死服务：端口无人监听 → 必须 no_verdict，不许 pass
#   C 端点缺失：返回 404 → 必须 no_verdict，不许 pass
#
# 注：这里用 node 起假服务是允许的——R1 约束的是「被测成员的运行时」，
#     不是「测试工具的实现」。kit 本身（six-step.sh）不含 node。
#
# 退出码：0 三个场景都被正确识别 / 1 有假绿
# ══════════════════════════════════════════════════════════════════
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
TMP="$HERE/artifacts/self-test-$$"
mkdir -p "$TMP"
FAILED=0

cleanup() {
  [ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null
  wait "$SRV_PID" 2>/dev/null
}
trap cleanup EXIT INT TERM

check() {
  # $1=场景名  $2=期望(不许pass)  $3=实际输出(verdict 行)  $4=退出码
  name=$1; out=$3; code=$4
  if printf '%s' "$out" | grep -q '	pass	'; then
    printf '  ❌ %s · 出现了 pass = 假绿\n' "$name"
    FAILED=$((FAILED+1))
  else
    printf '  ✅ %s · 无 pass（exit=%s）\n' "$name" "$code"
  fi
}

printf '\n════ kit 自测：它会不会说谎 ════\n'
printf '────────────────────────────────────────────\n'
printf '  被测对象 %s/six-step.sh\n\n' "$HERE"

# ── A 假绿：200 + 空 body ────────────────────────────────
cat > "$TMP/liar.js" <<'JS'
const http = require('http');
const mode = process.argv[2];
http.createServer((req, res) => {
  if (mode === 'liar') { res.writeHead(200, {'Content-Type':'application/json'}); res.end('{}'); }
  else { res.writeHead(404); res.end('nope'); }
}).listen(process.argv[3], '127.0.0.1');
JS

node "$TMP/liar.js" liar 18081 & SRV_PID=$!
sleep 0.6
OUT=$(sh "$HERE/six-step.sh" --registry http://127.0.0.1:18081 --key /tmp/conf-key.pem \
      --name 若兰 --allow-write --timeout 5 2>&1)
CODE=$?
printf '%s\n' "$OUT" | grep -E '①|④' | sed 's/^/     /'
check 'A 假绿(200+空body)' '' "$OUT" "$CODE"
kill $SRV_PID 2>/dev/null; wait $SRV_PID 2>/dev/null

# ── B 死服务：无人监听 ──────────────────────────────────
OUT=$(sh "$HERE/six-step.sh" --registry http://127.0.0.1:18082 --key /tmp/conf-key.pem \
      --name 若兰 --timeout 3 2>&1)
CODE=$?
printf '%s\n' "$OUT" | grep -E '①' | sed 's/^/     /'
check 'B 死服务(端口无监听)' '' "$OUT" "$CODE"

# ── C 端点缺失：一律 404 ────────────────────────────────
node "$TMP/liar.js" notfound 18083 & SRV_PID=$!
sleep 0.6
OUT=$(sh "$HERE/six-step.sh" --registry http://127.0.0.1:18083 --key /tmp/conf-key.pem \
      --name 若兰 --allow-write --timeout 5 2>&1)
CODE=$?
printf '%s\n' "$OUT" | grep -E '①|④|⑤' | sed 's/^/     /'
check 'C 端点缺失(404)' '' "$OUT" "$CODE"

printf '────────────────────────────────────────────\n'
rm -rf "$TMP"
if [ "$FAILED" -eq 0 ]; then
  printf '✅ PASS · 三个病态场景都没被误判为通过\n'
  exit 0
fi
printf '❌ FAIL · %s 个场景出现假绿\n' "$FAILED"
exit 1
