







import { integrityReport } from '../guard.mjs';
import { BUILTIN_MANIFEST } from '../attest.mjs';
import { attestAll } from './selfattest.mjs';
import { rearmAll } from './rearm.mjs';
import { systemTierReport } from './systemtier.mjs';
import { manifestStats } from './manifest.mjs';
import { budgetAll } from './budget.mjs';
import { scanTarget as scanStructTarget } from './structcheck.mjs';
import { resolveTargetFile } from './injector.mjs';
import { TARGET_IDS, targetById } from './targets.mjs';
import { journalState } from './journal.mjs';
import { readMaintenanceLock } from './maintenance-lock.mjs';
import fs from 'node:fs';
import path from 'node:path';
import { STATE_DIR } from './config.mjs';

const CODE = Object.freeze({
  ok: 0,
  fixable: 1,
  manual: 2,
});

function maintenanceView(lock) {
  return {
    locked: Boolean(lock.locked),
    stale: Boolean(lock.stale),
    action: lock.owner?.action || null,
    pid: lock.owner?.pid ?? null,
    dir: lock.dir,
    damaged: Boolean(lock.error),
  };
}



function structReport() {
  const bad = [];
  let broken = 0;
  for (const id of TARGET_IDS) {
    try {
      const report = scanStructTarget(id, targetById(id), (t, root, rel) => resolveTargetFile(t, root, rel));
      if (!report || !report.counts) continue;
      broken += report.counts.broken || 0;
      for (const file of report.files || []) {
        if (!file.ok && !file.missing && !file.skipped) bad.push(`${id}:${file.rel}`);
      }
    } catch {
      continue;
    }
  }
  return { broken, bad };
}

function staleSnapshotStaging() {
  const graceMs = 10 * 60 * 1000;
  let stale = 0;
  for (const id of TARGET_IDS) {
    const base = path.join(STATE_DIR, 'backups', id, 'snapshots');
    let entries = [];
    try { entries = fs.readdirSync(base, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      if (!entry.isDirectory() || !entry.name.startsWith('.partial-')) continue;
      let stat;
      try { stat = fs.statSync(path.join(base, entry.name)); } catch { continue; }
      const match = /^\.partial-.+-(\d+)-(\d+)$/.exec(entry.name);
      const created = match ? Number(match[2]) : stat.mtimeMs;
      const ageMs = Math.max(0, Date.now() - created);
      if (Number.isFinite(ageMs) && ageMs >= graceMs) stale += 1;
    }
  }
  return stale;
}

export function qualityGate() {
  const maintenance = readMaintenanceLock();
  const maintenanceLock = maintenanceView(maintenance);
  if (maintenance.locked) {
    const who = maintenanceLock.action ? `（action=${maintenanceLock.action}，pid=${maintenanceLock.pid ?? '未知'}）` : '（锁记录不可读）';
    return {
      at: new Date().toISOString(),
      ok: false,
      code: CODE.manual,
      label: 'MANUAL',
      deferred: true,
      issues: [`维护任务占用中${who}：状态可能正在变化，门禁不出具可自动修复结论；等待结束后重跑 --gate。`],
      detail: {
        maintenanceLock,
        integrity: null,
        attest: null,
        rearmMissing: null,
        paused: [],
        systemTierPending: null,
        systemTierPatched: null,
        systemTierBlocked: null,
        snapshotStagingStale: null,
        budgetOver: [],
        structBroken: null,
        journalPending: null,
      },
      manifest: null,
    };
  }
  const integrity = integrityReport(BUILTIN_MANIFEST, {});
  const attest = attestAll();
  const rearm = rearmAll({ dryRun: true });
  const tier = systemTierReport();
  const budget = budgetAll();

  const issues = [];
  let code = CODE.ok;

  if (!integrity.ok) {
    code = Math.max(code, CODE.manual);
    issues.push(`完整性校验失败：${(integrity.issues || []).slice(0, 3).join('；') || '清单或绊线不一致'}`);
  }

  if (attest.verdict === 'suspect' || attest.verdict === 'error') {
    code = Math.max(code, CODE.manual);
    issues.push(`载荷自证可疑：${attest.targets.filter(t => t.verdict === 'suspect' || t.verdict === 'error').map(t => t.target).join(' / ')}`);
  } else if (attest.verdict !== 'loaded' && attest.verdict !== 'not-installed') {
    
    code = Math.max(code, CODE.fixable);
    issues.push(`载荷自证未载入：${attest.verdict}`);
  }

  
  const activeRearm = rearm.targets.filter(t => !t.paused);
  const missingTotal = activeRearm.reduce((sum, t) => sum + (t.missing ? t.missing.length : 0), 0);
  if (missingTotal > 0) {
    code = Math.max(code, CODE.fixable);
    issues.push(`受管块缺失 ${missingTotal} 处，执行 --rearm --yes 可修`);
  }

  if (budget.over.length) {
    code = Math.max(code, CODE.manual);
    issues.push(`指令预算超限：${budget.over.join(' / ')}（后半段指令会被宿主截断）`);
  }

  const tierBlocked = tier.preflight?.blockers?.length || 0;
  if (tierBlocked > 0) {
    code = Math.max(code, CODE.manual);
    const codes = [...new Set(tier.preflight.blockers.map(item => item.code))].slice(0, 3).join('、');
    issues.push(`系统模板基准或现场核验未通过 ${tierBlocked} 处（${codes}），需人工核对原始基准与外部改动后重试`);
  } else if (tier.totals.pending > 0) {
    code = Math.max(code, CODE.fixable);
    issues.push(`系统层待补 ${tier.totals.pending} 个文件，执行 --system-tier-apply --yes 可修`);
  }

  
  
  const struct = structReport();
  if (struct.broken > 0) {
    code = Math.max(code, CODE.manual);
    issues.push(`落盘结构不合格 ${struct.broken} 处（${struct.bad.slice(0, 3).join('，')}），执行 --struct-check 看明细`);
  }

  
  const journal = journalState();
  if (journal.present) {
    code = Math.max(code, CODE.fixable);
    issues.push(`写入日志有 ${journal.count} 条未收尾，执行 --recover --yes 可收尾`);
  }

  const staleStaging = staleSnapshotStaging();
  if (staleStaging > 0) {
    code = Math.max(code, CODE.fixable);
    issues.push(`发现 ${staleStaging} 个陈旧快照临时目录，先 --cleanup --kinds snapshots 预览，确认后 --yes 清理`);
  }

  return {
    at: new Date().toISOString(),
    ok: code === CODE.ok,
    code,
    label: code === 0 ? 'PASS' : (code === 1 ? 'FIXABLE' : 'MANUAL'),
    issues,
    detail: {
      integrity: integrity.ok,
      attest: attest.verdict,
      rearmMissing: missingTotal,
      paused: rearm.targets.filter(t => t.paused).map(t => t.target),
      systemTierPending: tier.totals.pending,
      systemTierPatched: tier.totals.patched,
      systemTierBlocked: tierBlocked,
      snapshotStagingStale: staleStaging,
      budgetOver: budget.over,
      structBroken: struct.broken,
      journalPending: journal.count,
      maintenanceLock,
    },
    manifest: manifestStats(),
  };
}
