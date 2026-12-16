'use strict';
/**
 * test/lib/truth-table.js —— CST 真值表（被正向测试与反例测试共用）
 *
 * 为什么要有真值表而不是"跑通就行"：
 *   2026-11-23 我们踩过「测试全绿但功能已死」。时间口径尤其危险——
 *   把 +08:00 改成 +00:00，所有函数仍然正常返回，只是日期差一天。
 *   **只有对固定时刻的固定期望值，才能把这个错误照出来。**
 *
 * 选样例的三条判据：
 *   ① 必须跨零点：UTC 16:00 = CST 次日 00:00，日期必须差一天
 *   ② 必须跨年：12-31 16:30 UTC → 次年 01-01 CST
 *   ③ 必须跨非闰年 2 月：02-28 16:00 UTC → 03-01
 */

// 固定时刻（毫秒 → 期望值），全部手算核对过，不是跑出来的
const CASES = [
  {
    name: '跨零点：UTC 12-07 16:00 = CST 12-08 00:00',
    ms: Date.parse('2026-12-07T16:00:00.000Z'),
    want: {
      cstIso: '2026-12-08T00:00:00.000+08:00',
      businessDayOf: '2026-12-08',
      businessMonthOf: '2026-12',
      cstStamp: '20261208-000000',
    },
  },
  {
    name: '零点前一毫秒：仍是同一 CST 日',
    ms: Date.parse('2026-12-07T15:59:59.999Z'),
    want: {
      cstIso: '2026-12-07T23:59:59.999+08:00',
      businessDayOf: '2026-12-07',
      businessMonthOf: '2026-12',
      cstStamp: '20261207-235959',
    },
  },
  {
    name: '跨年：UTC 12-31 16:30 = CST 次年 01-01 00:30',
    ms: Date.parse('2026-12-31T16:30:00.000Z'),
    want: {
      cstIso: '2027-01-01T00:30:00.000+08:00',
      businessDayOf: '2027-01-01',
      businessMonthOf: '2027-01',
      cstStamp: '20270101-003000',
    },
  },
  {
    name: '非闰年 2 月末：UTC 02-28 16:00 = CST 03-01（2027 非闰年）',
    ms: Date.parse('2027-02-28T16:00:00.000Z'),
    want: {
      cstIso: '2027-03-01T00:00:00.000+08:00',
      businessDayOf: '2027-03-01',
      businessMonthOf: '2027-03',
      cstStamp: '20270301-000000',
    },
  },
];

// 环境变量优先级：两变量冲突时 CSB_ 必须赢（v1.2 §合并决策 ②）
const ENV_CASE = {
  name: 'env 冲突：CSB_=+09:00 与 A2A_=+05:00 同时设置 → 必须用 +09:00',
  env: { CSB_BUSINESS_TZ_OFFSET: '+09:00', A2A_BUSINESS_TZ_OFFSET: '+05:00' },
  ms: Date.parse('2026-12-07T15:00:00.000Z'),
  want: {
    // 15:00Z + 9h = 次日 00:00 CST(+09:00)
    cstIso: '2026-12-08T00:00:00.000+09:00',
    businessDayOf: '2026-12-08',
  },
};

const KEYS = ['CSB_BUSINESS_TZ_OFFSET', 'A2A_BUSINESS_TZ_OFFSET'];

function _withEnv(env, fn) {
  const saved = KEYS.map((k) => [k, process.env[k]]);
  for (const k of KEYS) delete process.env[k];
  for (const [k, v] of Object.entries(env || {})) process.env[k] = v;
  try { return fn(); } finally {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
}

/**
 * @param {object} mod 待检模块（需提供 cstIso / businessDayOf / businessMonthOf / cstStamp）
 * @returns {{ok:boolean, failures:string[], checked:number}}
 */
function check(mod) {
  const failures = [];
  let checked = 0;

  for (const c of CASES) {
    _withEnv({}, () => {
      for (const [fn, want] of Object.entries(c.want)) {
        checked++;
        if (typeof mod[fn] !== 'function') { failures.push(`${c.name} · ${fn}: 模块未导出该函数`); continue; }
        const got = mod[fn](c.ms);
        if (got !== want) failures.push(`${c.name} · ${fn}(): 期望 ${want}，实际 ${got}`);
      }
    });
  }

  _withEnv(ENV_CASE.env, () => {
    for (const [fn, want] of Object.entries(ENV_CASE.want)) {
      checked++;
      if (typeof mod[fn] !== 'function') { failures.push(`${ENV_CASE.name} · ${fn}: 模块未导出该函数`); continue; }
      const got = mod[fn](ENV_CASE.ms);
      if (got !== want) failures.push(`${ENV_CASE.name} · ${fn}(): 期望 ${want}，实际 ${got}`);
    }
  });

  return { ok: failures.length === 0, failures, checked };
}

module.exports = { check, CASES, ENV_CASE };
