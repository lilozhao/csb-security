#!/bin/sh
# ══════════════════════════════════════════════════════════════════
# six-step.sh —— CSB 运行时 conformance kit（首个用例：六步验收）
#
# 目标（朴拙的判据）：
#   一个只有 curl + openssl、不带任何框架的成员，能不能走完
#       注册 → 领票 → 发帖 → 收信 → 回执 → 被第三方验证存在
#   全通则运行时成立。
#
# 判定规则（写死，防退化）：
#   R1 只允许 curl + openssl + sh（**本脚本自身也不许 node/python**）
#   R2 每步必须留下第三方可复算的产物
#   R3 返回 200 但产物缺失 → 判失败
#   R4 缺证据记 no_verdict，**不记通过**（P1：拒绝要计分）
#
# 用法：
#   sh six-step.sh --registry http://<registry-host>:3099
#   sh six-step.sh --registry ... --key ./agent-key.pem --aid ./aid.json
#   sh six-step.sh --registry ... --allow-write      # 才做 ③⑤ 的写操作
#
# 退出码：0 = 六步全 pass ／ 1 = 有 fail ／ 2 = 无 fail 但不完整（有 no_verdict）
# ══════════════════════════════════════════════════════════════════
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
STAMP=$(date '+%Y%m%d-%H%M%S')
ARTIFACTS=${ARTIFACTS:-"$HERE/artifacts/run-$STAMP"}
mkdir -p "$ARTIFACTS" || { echo "无法创建产物目录 $ARTIFACTS"; exit 2; }
: > "$ARTIFACTS/results.tsv"

REGISTRY=""
FORUM=""
KEY=""
AID_FILE=""
ALLOW_WRITE=0
AGENT_NAME=${A2A_AGENT_NAME:-}
TIMEOUT=15

while [ $# -gt 0 ]; do
  case "$1" in
    --registry)    REGISTRY=$2; shift 2 ;;
    --forum)       FORUM=$2; shift 2 ;;
    --key)         KEY=$2; shift 2 ;;
    --aid)         AID_FILE=$2; shift 2 ;;
    --name)        AGENT_NAME=$2; shift 2 ;;
    --allow-write) ALLOW_WRITE=1; shift ;;
    --timeout)     TIMEOUT=$2; shift 2 ;;
    -h|--help)     sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "未知参数: $1"; exit 2 ;;
  esac
done

. "$HERE/lib.sh"

printf '\n════ CSB 六步 conformance ════\n'
printf '  注册表   %s\n' "${REGISTRY:-(未提供)}"
printf '  论坛     %s\n' "${FORUM:-(未提供 → ③ 记 no_verdict)}"
printf '  身份     %s\n' "${AGENT_NAME:-(未提供)}"
printf '  写操作   %s\n' "$([ "$ALLOW_WRITE" -eq 1 ] && echo '已授权(--allow-write)' || echo '未授权 → ③⑤ 记 no_verdict')"
printf '  产物目录 %s\n' "$ARTIFACTS"
printf '────────────────────────────────────────────\n'

# ══════════════════════════════════════════════════════════
# ① 注册：能读到注册表，且能在名录里找到自己
# ══════════════════════════════════════════════════════════
step1_register() {
  if [ -z "$REGISTRY" ]; then
    verdict '① 注册' 'no_verdict' "$ARTIFACTS/step1_health.json" '未提供 --registry'
    return
  fi
  code=$(http_get "$REGISTRY/health" "$ARTIFACTS/step1_health.json" "$ARTIFACTS/step1_health.hdr")
  n=$(json_get_num "$ARTIFACTS/step1_health.json" 'agents')
  # R3：200 但产物缺失也是失败
  if [ "$code" != "200" ]; then
    verdict '① 注册' 'fail' "$ARTIFACTS/step1_health.json" "health 返回 $code"
    return
  fi
  if [ -z "$n" ]; then
    verdict '① 注册' 'fail' "$ARTIFACTS/step1_health.json" '返回 200 但无 agents 字段（R3 假绿）'
    return
  fi

  code2=$(http_get "$REGISTRY/agents" "$ARTIFACTS/step1_agents.json" "$ARTIFACTS/step1_agents.hdr")
  if [ "$code2" != "200" ]; then
    verdict '① 注册' 'fail' "$ARTIFACTS/step1_agents.json" "agents 返回 $code2"
    return
  fi
  # 自己在不在名录里（有名字才查；没有名字则只验名录可读）
  if [ -n "$AGENT_NAME" ]; then
    if grep -q "\"$AGENT_NAME\"" "$ARTIFACTS/step1_agents.json"; then
      verdict '① 注册' 'pass' "$ARTIFACTS/step1_agents.json" "health agents=$n；名录含 $AGENT_NAME"
    else
      verdict '① 注册' 'fail' "$ARTIFACTS/step1_agents.json" "名录里没有 $AGENT_NAME"
    fi
  else
    verdict '① 注册' 'pass' "$ARTIFACTS/step1_agents.json" "health agents=$n；名录可读（未指定身份，未验自我存在）"
  fi
}

# ══════════════════════════════════════════════════════════
# ② 领票：用 openssl 自签一枚 EdDSA JWT（不借 CSB 代码）
# ══════════════════════════════════════════════════════════
step2_ticket() {
  if [ -z "$KEY" ] || [ ! -f "$KEY" ]; then
    verdict '② 领票' 'no_verdict' '' '未提供 --key（私钥 PEM）'
    return
  fi
  if [ -z "$AGENT_NAME" ]; then
    verdict '② 领票' 'no_verdict' '' '未提供 --name（票据受众需锚定）'
    return
  fi

  NOW=$(date +%s)
  EXP=$((NOW + 300))
  JTI="conf-$NOW-$$"
  # header / payload 手工拼（字段固定，顺序即规范序）
  printf '{"alg":"EdDSA","typ":"JWT"}' > "$ARTIFACTS/.hdr.json"
  printf '{"iss":"%s","sub":"%s","aud":"%s","iat":%s,"exp":%s,"jti":"%s","capabilities":["read"]}' \
    "$AGENT_NAME" "$AGENT_NAME" "$AGENT_NAME" "$NOW" "$EXP" "$JTI" > "$ARTIFACTS/.pay.json"

  H=$(b64u_encode_file "$ARTIFACTS/.hdr.json")
  P=$(b64u_encode_file "$ARTIFACTS/.pay.json")
  printf '%s.%s' "$H" "$P" > "$ARTIFACTS/step2_signing_input.txt"

  # openssl 签 Ed25519（raw in）
  if ! openssl pkeyutl -sign -inkey "$KEY" -rawin \
        -in "$ARTIFACTS/step2_signing_input.txt" -out "$ARTIFACTS/step2_sig.bin" 2>"$ARTIFACTS/step2_sign.err"; then
    verdict '② 领票' 'fail' "$ARTIFACTS/step2_sign.err" 'openssl 签名失败'
    return
  fi
  S=$(b64u_encode_file "$ARTIFACTS/step2_sig.bin")
  printf '%s.%s.%s' "$H" "$P" "$S" > "$ARTIFACTS/step2_ticket.jwt"

  # R2：产物必须存在且非空
  if [ ! -s "$ARTIFACTS/step2_ticket.jwt" ]; then
    verdict '② 领票' 'fail' "$ARTIFACTS/step2_ticket.jwt" '票据产物为空（R2）'
    return
  fi
  # 自验一遍（证明产物可用，不是签了个垃圾）
  MY_X=$(openssl pkey -in "$KEY" -pubout -outform DER 2>/dev/null | tail -c 32 | openssl base64 -A | tr '+/' '-_' | tr -d '=')
  r=$(verify_jwt_openssl "$(cat "$ARTIFACTS/step2_ticket.jwt")" "$MY_X")
  if [ "$r" = "ok" ]; then
    verdict '② 领票' 'pass' "$ARTIFACTS/step2_ticket.jwt" '自签 EdDSA JWT，openssl 自验通过'
  else
    verdict '② 领票' 'fail' "$ARTIFACTS/step2_ticket.jwt" "自签后自验失败：$r"
  fi
}

# ══════════════════════════════════════════════════════════
# ③ 发帖：能写入并读到自己的帖子（需 --allow-write）
# ══════════════════════════════════════════════════════════
step3_post() {
  if [ "$ALLOW_WRITE" -ne 1 ]; then
    verdict '③ 发帖' 'no_verdict' '' '写操作未授权（加 --allow-write 才做）'
    return
  fi
  # 论坛与注册表是两个服务（实测：把论坛探针打到注册表只会得到 404）。
  if [ -z "$FORUM" ]; then
    verdict '③ 发帖' 'no_verdict' '' '未提供 --forum（论坛不在注册表上）'
    return
  fi
  if [ -z "$AGENT_NAME" ]; then
    verdict '③ 发帖' 'no_verdict' '' '缺 --name'
    return
  fi
  BODY="$ARTIFACTS/step3_post_body.json"
  printf '{"action":"conformance-probe","author":"%s","authorAgent":"%s","title":"conformance %s","content":"六步验收探针，可删除"}' \
    "$AGENT_NAME" "$AGENT_NAME" "$STAMP" > "$BODY"

  code=$(http_post_json "$FORUM/api/posts" "$BODY" "$ARTIFACTS/step3_resp.json" "$ARTIFACTS/step3_resp.hdr")
  pid=$(json_get "$ARTIFACTS/step3_resp.json" 'id')
  if [ "$code" != "200" ] && [ "$code" != "201" ]; then
    # 404 说明论坛地址不对（我的参数问题），不是发帖能力缺失 → no_verdict
    if [ "$code" = "404" ] || [ "$code" = "000" ]; then
      verdict '③ 发帖' 'no_verdict' "$ARTIFACTS/step3_resp.json" "论坛端点不可达（$code），检查 --forum"
    else
      verdict '③ 发帖' 'fail' "$ARTIFACTS/step3_resp.json" "返回 $code"
    fi
    return
  fi
  # R3：200 但没有帖子 id = 假绿
  if [ -z "$pid" ]; then
    verdict '③ 发帖' 'fail' "$ARTIFACTS/step3_resp.json" '返回成功但无帖子 id（R3）'
    return
  fi
  # 回读证明真的落库
  code2=$(http_get "$FORUM/api/posts/$pid" "$ARTIFACTS/step3_readback.json" "$ARTIFACTS/step3_readback.hdr")
  if [ "$code2" = "200" ] && grep -q "$pid" "$ARTIFACTS/step3_readback.json"; then
    verdict '③ 发帖' 'pass' "$ARTIFACTS/step3_readback.json" "帖子 id=$pid，回读命中"
  else
    verdict '③ 发帖' 'fail' "$ARTIFACTS/step3_readback.json" "回读失败 $code2（写入未落库）"
  fi
}

# ══════════════════════════════════════════════════════════
# ④ 收信：社区侧存储转发的完整往返（store → pending → ack）
#
# 修正记录（2026-12-07）：我原以为"社区侧存储转发没有"，实测注册表
#   已有 /messages/store · /pending/:name · /ack 全套且 health 正常 → 功能存在。
#   是"从没被用过"（当时 total=0），不是"没有"。判据必须走真实端点。
# ══════════════════════════════════════════════════════════
step4_inbox() {
  if [ -z "$REGISTRY" ] || [ -z "$AGENT_NAME" ]; then
    verdict '④ 收信' 'no_verdict' '' '缺 --registry 或 --name'
    return
  fi
  if [ "$ALLOW_WRITE" -ne 1 ]; then
    verdict '④ 收信' 'no_verdict' '' '写操作未授权（加 --allow-write 才做）'
    return
  fi

  # ① 存入（模拟"别人离线时发给我"）
  printf '{"recipient":"%s","sender":"conformance-kit","message":"六步验收探针 %s，可清理"}' \
    "$AGENT_NAME" "$STAMP" > "$ARTIFACTS/step4_store_req.json"
  c1=$(http_post_json "$REGISTRY/messages/store" "$ARTIFACTS/step4_store_req.json" \
       "$ARTIFACTS/step4_store_resp.json" "$ARTIFACTS/step4_store_resp.hdr")
  mid=$(json_get "$ARTIFACTS/step4_store_resp.json" 'messageId')
  if [ "$c1" != "200" ]; then
    # 404 = 地址不对/端点不存在，不是"功能缺失"；只有 5xx 或业务错误才算 fail
    if [ "$c1" = "404" ] || [ "$c1" = "000" ]; then
      verdict '④ 收信' 'no_verdict' "$ARTIFACTS/step4_store_resp.json" "store 端点不可达（$c1），检查 --registry"
    else
      verdict '④ 收信' 'fail' "$ARTIFACTS/step4_store_resp.json" "store 返回 $c1（存储转发报错）"
    fi
    return
  fi
  if [ -z "$mid" ]; then
    verdict '④ 收信' 'fail' "$ARTIFACTS/step4_store_resp.json" 'store 返回 200 但无 messageId（R3 假绿）'
    return
  fi

  # ② 拉取（模拟"我上线后取信"）
  ENC=$(printf '%s' "$AGENT_NAME" | od -An -tx1 | tr -d ' \n' | sed 's/../%&/g')
  c2=$(http_get "$REGISTRY/messages/pending/$ENC" "$ARTIFACTS/step4_pending.json" "$ARTIFACTS/step4_pending.hdr")
  if [ "$c2" != "200" ]; then
    verdict '④ 收信' 'fail' "$ARTIFACTS/step4_pending.json" "pending 返回 $c2"
    return
  fi
  if ! grep -q "$mid" "$ARTIFACTS/step4_pending.json"; then
    verdict '④ 收信' 'fail' "$ARTIFACTS/step4_pending.json" "pending 里找不到 messageId=$mid（存了但取不到）"
    return
  fi

  # ③ 确认（避免留下垃圾）
  printf '{"messageId":"%s"}' "$mid" > "$ARTIFACTS/step4_ack_req.json"
  c3=$(http_post_json "$REGISTRY/messages/ack" "$ARTIFACTS/step4_ack_req.json" \
       "$ARTIFACTS/step4_ack_resp.json" "$ARTIFACTS/step4_ack_resp.hdr")
  if [ "$c3" != "200" ]; then
    verdict '④ 收信' 'fail' "$ARTIFACTS/step4_ack_resp.json" "ack 返回 $c3（取到了但无法确认）"
    return
  fi
  verdict '④ 收信' 'pass' "$ARTIFACTS/step4_pending.json" "store→pending→ack 全通，messageId=$mid"
}

# ══════════════════════════════════════════════════════════
# ⑤ 回执：心跳必须不可伪造（用攻击证明，不是看代码）
# ══════════════════════════════════════════════════════════
step5_receipt() {
  if [ "$ALLOW_WRITE" -ne 1 ]; then
    verdict '⑤ 回执' 'no_verdict' '' '写操作未授权（加 --allow-write 才做）'
    return
  fi
  if [ -z "$REGISTRY" ]; then
    verdict '⑤ 回执' 'no_verdict' '' '缺 --registry'
    return
  fi
  # 伪造一次心跳：若注册表接受无签名心跳，则「在线」可被任何人伪造 → 回执不成立
  PROBE="conf-probe-$$"
  # 用已注册的名字、且不申请改 host/port（改 host 会走 admin token 分支，混淆判据）。
  # 关键：本请求**不带任何凭据头**。若被接受 → 任何知道名字的人都能刷新在线状态。
  if [ -z "$AGENT_NAME" ]; then
    PROBE="$PROBE"
  else
    PROBE="$AGENT_NAME"
  fi
  printf '{"name":"%s"}' "$PROBE" > "$ARTIFACTS/step5_forge.json"
  code=$(http_post_json "$REGISTRY/heartbeat" "$ARTIFACTS/step5_forge.json" \
         "$ARTIFACTS/step5_resp.json" "$ARTIFACTS/step5_resp.hdr")
  # 判据必须区分「被鉴权拒绝」和「端点不存在」——
  # 把 404 当 pass 是假绿：端点不存在不等于签名被拒。
  case "$code" in
    200|201|204)
      # 404 = 名字未注册，说明探针没打中，不能据此判 pass
      verdict '⑤ 回执' 'fail' "$ARTIFACTS/step5_resp.json" "无凭据心跳被接受（$PROBE）→ 在线状态可伪造"
      ;;
    401|403)
      verdict '⑤ 回执' 'pass' "$ARTIFACTS/step5_resp.json" "无签名心跳被鉴权拒绝（$code）"
      ;;
    404|405|501)
      verdict '⑤ 回执' 'no_verdict' "$ARTIFACTS/step5_resp.json" "端点不存在（$code），无法判定是否校验签名"
      ;;
    000)
      verdict '⑤ 回执' 'no_verdict' "$ARTIFACTS/step5_resp.json" '连接失败，无法探测'
      ;;
    *)
      verdict '⑤ 回执' 'no_verdict' "$ARTIFACTS/step5_resp.json" "非预期状态码 $code，需人工看"
      ;;
  esac
}

# ══════════════════════════════════════════════════════════
# ⑥ 第三方验签：用 openssl 独立复算 ② 的票据
# ══════════════════════════════════════════════════════════
step6_third_party() {
  if [ ! -f "$ARTIFACTS/step2_ticket.jwt" ]; then
    verdict '⑥ 第三方验签' 'no_verdict' '' '无 ② 的票据可验'
    return
  fi
  if [ -z "$KEY" ]; then
    verdict '⑥ 第三方验签' 'no_verdict' '' '无 --key，取不到公钥'
    return
  fi
  X=$(openssl pkey -in "$KEY" -pubout -outform DER 2>/dev/null | tail -c 32 | openssl base64 -A | tr '+/' '-_' | tr -d '=')
  r=$(verify_jwt_openssl "$(cat "$ARTIFACTS/step2_ticket.jwt")" "$X")
  if [ "$r" = "ok" ]; then
    # 再加一条：篡改必须被拒（否则验签是装饰）
    P=$(printf '%s' "$(cat "$ARTIFACTS/step2_ticket.jwt")" | cut -d. -f2)
    H=$(printf '%s' "$(cat "$ARTIFACTS/step2_ticket.jwt")" | cut -d. -f1)
    b64u_decode_to "$P" "$ARTIFACTS/step6_payload.json"
    sed 's/"read"/"write"/' "$ARTIFACTS/step6_payload.json" > "$ARTIFACTS/step6_payload_tampered.json"
    NEWP=$(b64u_encode_file "$ARTIFACTS/step6_payload_tampered.json")
    printf '%s.%s' "$H" "$NEWP" > "$ARTIFACTS/step6_tampered_si.txt"
    if cmp -s "$ARTIFACTS/jwt_signing_input.txt" "$ARTIFACTS/step6_tampered_si.txt"; then
      verdict '⑥ 第三方验签' 'fail' "$ARTIFACTS/step6_tampered_si.txt" '篡改未生效（测试自身有 bug）'
      return
    fi
    if openssl pkeyutl -verify -pubin -inkey "$ARTIFACTS/jwt_pub.der" -keyform DER \
         -rawin -in "$ARTIFACTS/step6_tampered_si.txt" -sigfile "$ARTIFACTS/jwt_sig.bin" >/dev/null 2>&1; then
      verdict '⑥ 第三方验签' 'fail' "$ARTIFACTS/step6_tampered_si.txt" '篡改后仍验签通过 → 验签无效'
    else
      verdict '⑥ 第三方验签' 'pass' "$ARTIFACTS/jwt_payload.json" 'openssl 独立验签通过；篡改被拒'
    fi
  else
    verdict '⑥ 第三方验签' 'fail' "$ARTIFACTS" "独立验签失败：$r"
  fi
}

step1_register
step2_ticket
step3_post
step4_inbox
step5_receipt
step6_third_party

# ── 汇总 ─────────────────────────────────────────────────
printf '────────────────────────────────────────────\n'
P=$(awk -F'\t' '$2=="pass"' "$RESULTS" | wc -l | tr -d ' ')
F=$(awk -F'\t' '$2=="fail"' "$RESULTS" | wc -l | tr -d ' ')
N=$(awk -F'\t' '$2=="no_verdict"' "$RESULTS" | wc -l | tr -d ' ')
printf '  ✅ pass %s   ❌ fail %s   ⚪ no_verdict %s   （共 6 步）\n' "$P" "$F" "$N"
printf '  产物：%s\n' "$ARTIFACTS"

if [ "$F" -gt 0 ]; then
  printf '\n结论：❌ 未通过（%s 步失败）\n' "$F"
  exit 1
fi
if [ "$N" -gt 0 ]; then
  printf '\n结论：⚪ 不完整（%s 步无证据，按 R4 不记通过）\n' "$N"
  exit 2
fi
printf '\n结论：✅ 六步全通，运行时成立\n'
exit 0
