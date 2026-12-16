#!/bin/sh
# ══════════════════════════════════════════════════════════════════
# lib.sh —— conformance kit 共用函数
#
# 兼容性铁律（R1 的延伸）：只依赖 POSIX sh + curl + openssl + coreutils。
#   · 不用 bashism（[[ ]]、<<<、数组、$'...'）
#   · 不用 jq（R1 明确排除；JSON 解析用 sed/grep，必要时用 openssl 解 base64）
#   · printf 用八进制（\060）不用十六进制（\x30）—— dash 不认 \x
# ══════════════════════════════════════════════════════════════════

# ── 结果记录 ─────────────────────────────────────────────
# 每步一行：step <TAB> verdict <TAB> evidence <TAB> note
RESULTS="$ARTIFACTS/results.tsv"

verdict() {
  # $1=step  $2=verdict(pass|fail|no_verdict)  $3=evidence  $4=note
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$RESULTS"
  case "$2" in
    pass)       MARK="✅" ;;
    fail)       MARK="❌" ;;
    no_verdict) MARK="⚪" ;;
    *)          MARK="?"  ;;
  esac
  printf '  %s %-16s %-11s %s\n' "$MARK" "$1" "$2" "$4"
}

# ── base64url ────────────────────────────────────────────
b64u_dec() {
  # stdin 无参数：把 base64url 转成二进制
  # 用 awk 补 padding（纯 sh 循环在大输入上太慢，但 JWT 够用；这里留 sh 版便于审计）
  tr '_-' '/+'
}

_b64u_pad() {
  # $1=base64url 串 → 补 = 到 4 的倍数
  s="$1"
  m=$((${#s} % 4))
  if [ "$m" -eq 2 ]; then s="$s=="; fi
  if [ "$m" -eq 3 ]; then s="$s="; fi
  printf '%s' "$s"
}

b64u_decode_to() {
  # $1=base64url 串  $2=输出文件
  _b64u_pad "$(printf '%s' "$1" | tr '_-' '/+')" | openssl base64 -d -A > "$2"
}

b64u_encode_file() {
  # $1=输入文件 → stdout base64url（去 padding）
  openssl base64 -A < "$1" | tr '+/' '-_' | tr -d '='
}

# ── JWK → DER 公钥（Ed25519）────────────────────────────
# Ed25519 SubjectPublicKeyInfo 固定前缀 12 字节：302a300506032b6570032100
jwk_x_to_der() {
  # $1=jwk 的 x（base64url）  $2=输出 .der
  _b64u_pad "$(printf '%s' "$1" | tr '_-' '/+')" | openssl base64 -d -A > "$ARTIFACTS/.rawpub"
  n=$(wc -c < "$ARTIFACTS/.rawpub" | tr -d ' ')
  if [ "$n" -ne 32 ]; then
    echo "jwk_x_to_der: 原始公钥应为 32 字节，实际 $n" >&2
    return 1
  fi
  # 八进制转义（\060=\x30 等），dash 兼容
  printf '\060\052\060\005\006\003\053\145\160\003\041\000' > "$ARTIFACTS/.spki_prefix"
  cat "$ARTIFACTS/.spki_prefix" "$ARTIFACTS/.rawpub" > "$2"
  rm -f "$ARTIFACTS/.rawpub" "$ARTIFACTS/.spki_prefix"
  return 0
}

# ── 用 openssl 独立验 EdDSA JWT ──────────────────────────
# 这是 R2「第三方可复算」的核心：不借任何 CSB 代码，纯 openssl。
verify_jwt_openssl() {
  # $1=jwt  $2=jwk_x  → 打印 "ok" 或 "fail:<原因>"，成功时产物落 $ARTIFACTS/jwt_*
  JWT="$1"; X="$2"
  H=$(printf '%s' "$JWT" | cut -d. -f1)
  P=$(printf '%s' "$JWT" | cut -d. -f2)
  S=$(printf '%s' "$JWT" | cut -d. -f3)
  if [ -z "$H" ] || [ -z "$P" ] || [ -z "$S" ]; then echo "fail:malformed"; return; fi

  printf '%s.%s' "$H" "$P" > "$ARTIFACTS/jwt_signing_input.txt"
  _b64u_pad "$(printf '%s' "$S" | tr '_-' '/+')" | openssl base64 -d -A > "$ARTIFACTS/jwt_sig.bin"
  jwk_x_to_der "$X" "$ARTIFACTS/jwt_pub.der" || { echo "fail:bad_public_key"; return; }
  b64u_decode_to "$P" "$ARTIFACTS/jwt_payload.json"

  if openssl pkeyutl -verify -pubin -inkey "$ARTIFACTS/jwt_pub.der" -keyform DER \
       -rawin -in "$ARTIFACTS/jwt_signing_input.txt" -sigfile "$ARTIFACTS/jwt_sig.bin" >/dev/null 2>&1; then
    echo "ok"
  else
    echo "fail:bad_signature"
  fi
}

# ── 极简 JSON 取值（不依赖 jq）───────────────────────────
# 只处理本 kit 需要的标量字段，够用即可；取不到返回空串。
json_get() {
  # $1=json 文件  $2=键名（顶层）
  sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -1
}

json_get_num() {
  # $1=json 文件  $2=键名（顶层，数字）
  sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$1" | head -1
}

# ── HTTP 封装 ───────────────────────────────────────────
http_get() {
  # $1=url  $2=输出 body 文件  $3=输出 header 文件 → stdout 状态码
  # curl 自身失败时已由 -w 输出 000，不要再补一个（否则变成 "000000"，毒化状态码比较）
  curl -sS --max-time "${TIMEOUT:-15}" -o "$2" -D "$3" -w '%{http_code}' "$1" 2>"$ARTIFACTS/.curl_err"
}

http_post_json() {
  # $1=url  $2=json body 文件  $3=输出 body  $4=输出 header → stdout 状态码
  curl -sS --max-time "${TIMEOUT:-15}" -X POST -H 'Content-Type: application/json' \
       --data-binary "@$2" -o "$3" -D "$4" -w '%{http_code}' "$1" 2>"$ARTIFACTS/.curl_err"
}
