





import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

import { STATE_DIR } from './config.mjs';
import { TARGET_IDS, targetById } from './targets.mjs';
import { passportState, resolveTargetFile } from './injector.mjs';
import { withMaintenanceLock } from './maintenance-lock.mjs';

const ROOT = path.join(STATE_DIR, 'backups');
const SNAP_DIRNAME = 'snapshots';


const VERIFY_LOG = path.join(STATE_DIR, 'snapshot-verify.json');
const VERIFY_KEEP = 20;
const TRANSACTION_DIR = path.join(STATE_DIR, 'snapshot-transactions');
const TRANSACTION_SCHEMA = 'saw-snapshot-rollback/1';

function snapStamp() {
  return new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
}

function sha256(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}



function absoluteMap(target) {
  const map = new Map();
  for (const layer of target.layers) {
    const prefix = target.rootPrefix(layer.root);
    for (const rel of layer.files) {
      const logical = (prefix ? path.join(prefix, rel) : rel).replace(/\\/g, '/');
      try { map.set(logical, resolveTargetFile(target.id, layer.root, rel)); } catch { }
    }
  }
  return map;
}

function snapshotRoot(targetId) {
  return path.join(ROOT, targetId, SNAP_DIRNAME);
}

function readIndexes(targetId) {
  const base = snapshotRoot(targetId);
  let entries = [];
  try { entries = fs.readdirSync(base, { withFileTypes: true }); } catch { return []; }
  const out = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith('.partial-')) continue;
    try {
      const index = JSON.parse(fs.readFileSync(path.join(base, entry.name, 'index.json'), 'utf8'));
      out.push({ ...index, dir: path.join(base, entry.name) });
    } catch { }
  }
  return out.sort((a, b) => String(b.at).localeCompare(String(a.at)));
}

function createSnapshotUnlocked(targetId = 'wb', label = '', opts = {}) {
  const target = targetById(targetId);
  const map = absoluteMap(target);
  let passport;
  try { passport = passportState(target.id); } catch { passport = { files: [] }; }

  const root = snapshotRoot(target.id);
  const baseId = snapStamp();
  let id = baseId;
  let dir = path.join(root, id);
  for (let suffix = 2; fs.existsSync(dir); suffix += 1) {
    id = `${baseId}-${suffix}`;
    dir = path.join(root, id);
  }
  const staging = path.join(root, `.partial-${id}-${process.pid}-${Date.now()}`);
  const io = {
    mkdirSync: opts._mkdirSync || fs.mkdirSync,
    writeFileSync: opts._writeFileSync || fs.writeFileSync,
    renameSync: opts._renameSync || fs.renameSync,
  };
  const cleanup = () => { try { fs.rmSync(staging, { recursive: true, force: true }); } catch {  } };
  const files = [];
  let bytes = 0;
  let skipped = 0;

  for (const entry of passport.files) {
    const logical = entry.rel.replace(/\\/g, '/');
    const abs = map.get(logical);
    if (!abs) { skipped += 1; continue; }
    let content;
    try { content = fs.readFileSync(abs); } catch { skipped += 1; continue; }
    const name = logical.replace(/[^\w.-]+/g, '_');
    try {
      io.mkdirSync(staging, { recursive: true, mode: 0o700 });
      io.writeFileSync(path.join(staging, name), content, { mode: 0o600 });
    } catch (error) {
      cleanup();
      return { ok: false, id, error: String(error?.message || error).slice(0, 160) };
    }
    files.push({ rel: logical, name, sha256: sha256(content), size: content.length });
    bytes += content.length;
  }

  if (!files.length) {
    cleanup();
    return { ok: false, target: target.id, id, reason: '没有可快照的已注入文件（先注入再拍快照）' };
  }

  const index = { id, target: target.id, label: label || '', at: new Date().toISOString(), bytes, files };
  try {
    io.mkdirSync(staging, { recursive: true, mode: 0o700 });
    io.writeFileSync(path.join(staging, 'index.json'), `${JSON.stringify(index, null, 2)}\n`, 'utf8');
    io.renameSync(staging, dir);
  } catch (error) {
    cleanup();
    return { ok: false, id, error: String(error?.message || error).slice(0, 160) };
  }
  return { ok: true, target: target.id, id, dir, label: index.label, bytes, count: files.length, skipped };
}

export function createSnapshot(targetId = 'wb', label = '', opts = {}) {
  return withMaintenanceLock('snapshot-create', () => createSnapshotUnlocked(targetId, label, opts));
}

export function listSnapshots(targetId = null) {
  const ids = targetId ? [targetById(targetId).id] : TARGET_IDS;
  const rows = [];
  for (const id of ids) {
    for (const index of readIndexes(id)) {
      const missing = index.files.filter(file => !fs.existsSync(path.join(index.dir, file.name))).length;
      rows.push({
        id: index.id,
        target: index.target,
        label: index.label,
        at: index.at,
        bytes: index.bytes,
        files: index.files.length,
        intact: missing === 0,
        missing,
      });
    }
  }
  rows.sort((a, b) => String(b.at).localeCompare(String(a.at)));
  return { snapshots: rows, count: rows.length };
}



function verifyOne(index) {
  const files = [];
  let bytes = 0;
  for (const file of Array.isArray(index.files) ? index.files : []) {
    const stored = path.join(index.dir, file.name);
    let content;
    try { content = fs.readFileSync(stored); } catch {
      files.push({ rel: file.rel, name: file.name, state: 'missing', reason: '快照文件缺失' });
      continue;
    }
    if (content.length !== file.size) {
      files.push({ rel: file.rel, name: file.name, state: 'corrupt', reason: `字节数不符（记 ${file.size}，实 ${content.length}）` });
      continue;
    }
    if (sha256(content) !== file.sha256) {
      files.push({ rel: file.rel, name: file.name, state: 'corrupt', reason: '哈希不符' });
      continue;
    }
    files.push({ rel: file.rel, name: file.name, state: 'ok', size: content.length, sha256: file.sha256 });
    bytes += content.length;
  }
  const missing = files.filter(item => item.state === 'missing').length;
  const corrupt = files.filter(item => item.state === 'corrupt').length;
  return {
    id: index.id,
    target: index.target,
    label: index.label || '',
    at: index.at,
    dir: index.dir,
    ok: files.length > 0 && missing === 0 && corrupt === 0,
    files: files.length,
    bytes,
    counts: { ok: files.length - missing - corrupt, missing, corrupt },
    details: files.filter(item => item.state !== 'ok'),
  };
}

function readVerifyLog() {
  try {
    const raw = JSON.parse(fs.readFileSync(VERIFY_LOG, 'utf8'));
    if (raw && Array.isArray(raw.entries)) return raw.entries.filter(item => item && typeof item === 'object');
  } catch { }
  return [];
}

function recordVerification(summary) {
  const entries = readVerifyLog();
  entries.push({
    at: summary.at,
    id: summary.id || null,
    target: summary.target || null,
    mode: summary.mode || 'one',
    ok: Boolean(summary.ok),
    checked: Number(summary.checked) || 0,
    broken: Number(summary.broken) || 0,
    missing: Number(summary.missing) || 0,
    corrupt: Number(summary.corrupt) || 0,
  });
  const kept = entries.slice(-VERIFY_KEEP);
  try {
    fs.mkdirSync(path.dirname(VERIFY_LOG), { recursive: true });
    const temp = `${VERIFY_LOG}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(temp, `${JSON.stringify({ schema: 'saw-snapshot-verify/1', keep: VERIFY_KEEP, entries: kept }, null, 2)}\n`, 'utf8');
    fs.renameSync(temp, VERIFY_LOG);
  } catch { }
  return kept.length;
}

function verifySnapshotUnlocked(id, opts = {}) {
  const wanted = String(id || '').trim();
  if (!wanted) throw new Error('缺少快照 id');
  const ids = opts.target ? [targetById(opts.target).id] : TARGET_IDS;
  let index = null;
  for (const targetId of ids) {
    index = readIndexes(targetId).find(item => item.id === wanted);
    if (index) break;
  }
  if (!index) throw new Error(`找不到快照：${wanted}（先 --snapshot list）`);
  const summary = { ...verifyOne(index), mode: 'one', checked: 1, broken: 0 };
  summary.broken = summary.ok ? 0 : 1;
  summary.at = new Date().toISOString();
  summary.recorded = recordVerification(summary);
  summary.hint = summary.ok ? '快照完整，可直接回滚。' : '快照已损坏，回滚会被拒绝；重新注入后再拍一份。';
  return summary;
}


function verifySnapshotsUnlocked(opts = {}) {
  const ids = opts.target ? [targetById(opts.target).id] : TARGET_IDS;
  const results = [];
  for (const targetId of ids) {
    for (const index of readIndexes(targetId)) results.push(verifyOne(index));
  }
  const brokenRows = results.filter(item => !item.ok);
  const summary = {
    at: new Date().toISOString(),
    mode: 'all',
    target: opts.target || null,
    checked: results.length,
    broken: brokenRows.length,
    ok: brokenRows.length === 0,
    missing: results.reduce((sum, item) => sum + item.counts.missing, 0),
    corrupt: results.reduce((sum, item) => sum + item.counts.corrupt, 0),
    intact: results.length - brokenRows.length,
    brokenPoints: brokenRows.map(item => ({
      id: item.id,
      target: item.target,
      label: item.label,
      counts: item.counts,
      details: item.details,
    })),
  };
  summary.recorded = recordVerification(summary);
  return summary;
}

export function verifyHistory(limit = 10) {
  const num = Number(limit);
  const take = Number.isInteger(num) && num > 0 ? Math.min(num, VERIFY_KEEP) : 10;
  const entries = readVerifyLog();
  return {
    file: VERIFY_LOG,
    keep: VERIFY_KEEP,
    total: entries.length,
    items: entries.slice(-take).reverse(),
  };
}

function rollbackError(error) {
  return String(error?.message || error).slice(0, 240);
}

function findSnapshot(id, targetId) {
  const ids = targetId ? [targetById(targetId).id] : TARGET_IDS;
  for (const candidate of ids) {
    const index = readIndexes(candidate).find(item => item.id === id);
    if (index) return index;
  }
  throw new Error(`找不到快照：${id}（先 --snapshot list）`);
}

function transactionFile(transactionId) {
  return path.join(TRANSACTION_DIR, `${transactionId}.json`);
}

function writeTransaction(record) {
  record.updatedAt = new Date().toISOString();
  fs.mkdirSync(TRANSACTION_DIR, { recursive: true });
  const temp = `${record.file}.tmp-${process.pid}`;
  fs.writeFileSync(temp, `${JSON.stringify(record, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temp, record.file);
  return record.file;
}

function readTransaction(file) {
  const resolved = path.resolve(String(file));
  const record = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  if (record?.schema !== TRANSACTION_SCHEMA || !record.snapshot?.id || !record.snapshot?.target || !Array.isArray(record.files)) {
    throw new Error('快照回滚检查点格式无效');
  }
  if (path.resolve(record.file) !== resolved) throw new Error('检查点路径与记录不一致');
  return record;
}

function readCurrent(abs) {
  try {
    const stat = fs.statSync(abs);
    if (!stat.isFile()) throw new Error('当前落点不是普通文件');
    return fs.readFileSync(abs);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

function cleanTransactionTemps(plans, io) {
  const errors = [];
  for (const plan of plans) {
    for (const file of [plan.temp, plan.compensationTemp]) {
      if (!file) continue;
      try { io.unlinkSync(file); } catch (error) { if (error?.code !== 'ENOENT') errors.push({ file, error }); }
    }
  }
  return errors;
}

function rollbackSnapshotUnlocked(id, opts = {}) {
  const retryFile = typeof opts.checkpoint === 'string' ? opts.checkpoint : opts.checkpoint?.path;
  if (!id && !retryFile) throw new Error('缺少快照 id');
  const previous = retryFile ? readTransaction(retryFile) : null;
  const snapshotId = String(id || previous.snapshot.id);
  const index = findSnapshot(snapshotId, opts.target || previous?.snapshot.target);
  if (previous && (previous.snapshot.id !== index.id || previous.snapshot.target !== index.target)) {
    throw new Error('检查点与快照不匹配');
  }

  const apply = previous ? true : Boolean(opts.apply);
  const target = targetById(index.target);
  const map = absoluteMap(target);
  const io = {
    renameSync: opts._renameSync || fs.renameSync,
    readFileSync: opts._readFileSync || fs.readFileSync,
    writeFileSync: opts._writeFileSync || fs.writeFileSync,
    unlinkSync: opts._unlinkSync || fs.unlinkSync,
    copyFileSync: opts._copyFileSync || fs.copyFileSync,
  };
  const restored = [];
  const failed = [];
  const corrupt = [];
  const contents = new Map();
  const preflight = {
    at: new Date().toISOString(),
    ok: false,
    snapshot: false,
    mapped: 0,
    currentRead: 0,
    total: Array.isArray(index.files) ? index.files.length : 0,
    resumed: Boolean(previous),
  };
  const base = {
    id: index.id,
    target: target.id,
    label: index.label,
    dryRun: !apply,
    created: index.at,
    restored,
    failed,
    changed: 0,
    preflight,
    verified: { ok: false, count: 0, files: [] },
    transaction: null,
    checkpoint: null,
    rolledBack: null,
  };

  
  if (!Array.isArray(index.files) || !index.files.length) corrupt.push({ rel: null, reason: '快照文件清单为空或无效' });
  const seen = new Set();
  for (const file of Array.isArray(index.files) ? index.files : []) {
    if (!file || typeof file.rel !== 'string' || typeof file.name !== 'string' || !/^[a-f0-9]{64}$/.test(file.sha256) || !Number.isSafeInteger(file.size) || file.size < 0) {
      corrupt.push({ rel: file?.rel || null, reason: '快照索引字段无效' });
      continue;
    }
    if (seen.has(file.rel)) {
      corrupt.push({ rel: file.rel, reason: '快照包含重复落点' });
      continue;
    }
    seen.add(file.rel);
    const stored = path.join(index.dir, file.name);
    if (path.dirname(stored) !== path.resolve(index.dir) && path.dirname(stored) !== index.dir) {
      corrupt.push({ rel: file.rel, reason: '快照文件名越界' });
      continue;
    }
    let content;
    try { content = fs.readFileSync(stored); } catch { corrupt.push({ rel: file.rel, reason: '快照文件缺失' }); continue; }
    if (content.length !== file.size || sha256(content) !== file.sha256) {
      corrupt.push({ rel: file.rel, reason: content.length !== file.size ? '快照文件字节数不符' : '快照文件哈希不符' });
      continue;
    }
    contents.set(file.rel, content);
  }
  preflight.snapshot = corrupt.length === 0;
  if (corrupt.length) {
    return { ...base, ok: false, corrupt, hint: '快照已损坏，拒绝回滚；换一个快照或重新注入。' };
  }

  const transactionId = previous?.transactionId || `${snapStamp()}-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const checkpointPath = previous?.file || transactionFile(transactionId);
  const stampNow = previous?.stamp || snapStamp();
  const plans = [];
  for (const file of index.files) {
    const abs = map.get(file.rel);
    if (!abs) {
      failed.push({ rel: file.rel, phase: 'preflight', reason: '当前目标没有这个落点（版本或目标变了）' });
      continue;
    }
    preflight.mapped += 1;
    const old = previous?.files.find(item => item.rel === file.rel);
    if (previous && !old) {
      failed.push({ rel: file.rel, phase: 'preflight', reason: '检查点缺少该落点的原始现场' });
      continue;
    }
    if (old && (path.resolve(old.abs) !== path.resolve(abs) || old.name !== file.name || old.sha256 !== file.sha256)) {
      failed.push({ rel: file.rel, phase: 'preflight', reason: '检查点落点或快照哈希与当前映射不符' });
      continue;
    }
    let current;
    try {
      current = old ? (old.original === null ? null : Buffer.from(old.original, 'base64')) : readCurrent(abs);
      if (old && current && (sha256(current) !== old.originalSha256 || current.length !== old.originalSize)) {
        throw new Error('检查点内现场哈希不符');
      }
    } catch (error) {
      failed.push({ rel: file.rel, phase: 'preflight', reason: `现场预读失败：${rollbackError(error)}` });
      continue;
    }
    preflight.currentRead += 1;
    const currentHash = current ? sha256(current) : null;
    const action = old?.action || (currentHash === file.sha256 ? 'unchanged' : (current ? 'overwrite' : 'create'));
    const state = old?.state === 'compensated' || old?.state === 'compensation-failed' ? 'pending' : (old?.state || 'pending');
    plans.push({
      rel: file.rel,
      name: file.name,
      abs,
      temp: old?.temp || `${abs}.wbps-rollback.${transactionId}.tmp`,
      compensationTemp: old?.compensationTemp || `${abs}.wbps-rollback.${transactionId}.compensate.tmp`,
      keep: old?.keep || (current ? path.join(path.dirname(abs), `${path.basename(abs)}.${stampNow}.pre-rollback.bak`) : null),
      action,
      sha256: file.sha256,
      size: file.size,
      original: current,
      originalSha256: currentHash,
      originalSize: current ? current.length : 0,
      state,
    });
  }
  preflight.ok = preflight.snapshot && preflight.mapped === index.files.length && preflight.currentRead === index.files.length && failed.length === 0;
  if (!preflight.ok) {
    return { ...base, ok: false, corrupt, hint: '全计划预读未通过，未改动任何现场。' };
  }

  for (const plan of plans) {
    if (!apply || plan.action === 'unchanged' || plan.state === 'unchanged') {
      plan.state = 'unchanged';
      restored.push({ rel: plan.rel, action: 'unchanged', sha256: plan.sha256 });
      if (apply) {
        base.verified.files.push({ rel: plan.rel, sha256: plan.sha256 });
        base.verified.count += 1;
      }
    }
  }
  base.changed = plans.filter(item => item.action !== 'unchanged').length;
  if (!apply) {
    return { ...base, ok: true, preflight, transaction: { id: transactionId, status: 'dry-run', changed: base.changed }, hint: '演练结果：确认无误后带 --yes 再跑一次。' };
  }

  const record = previous || {
    schema: TRANSACTION_SCHEMA,
    transactionId,
    file: checkpointPath,
    stamp: stampNow,
    createdAt: new Date().toISOString(),
    snapshot: { id: index.id, target: target.id, label: index.label || '', created: index.at, dir: index.dir },
  };
  record.status = 'prepared';
  record.file = checkpointPath;
  record.files = plans.map(plan => ({
    rel: plan.rel,
    name: plan.name,
    abs: plan.abs,
    temp: plan.temp,
    compensationTemp: plan.compensationTemp,
    keep: plan.keep,
    action: plan.action,
    sha256: plan.sha256,
    size: plan.size,
    original: plan.original ? plan.original.toString('base64') : null,
    originalSha256: plan.originalSha256,
    originalSize: plan.originalSize,
    state: plan.state,
  }));
  try {
    writeTransaction(record);
  } catch (error) {
    failed.push({ rel: null, phase: 'checkpoint', reason: `预写检查点失败：${rollbackError(error)}` });
    return { ...base, ok: false, checkpoint: { path: checkpointPath, status: 'unavailable', retryable: false }, hint: '检查点未落盘，未改动任何现场。' };
  }
  base.transaction = { id: transactionId, status: 'prepared', applied: 0, compensated: 0 };
  base.checkpoint = { path: checkpointPath, status: 'prepared', retryable: true };

  const syncState = (plan, state) => {
    plan.state = state;
    record.files.find(item => item.rel === plan.rel).state = state;
    writeTransaction(record);
  };
  const compensate = () => {
    record.status = 'compensating';
    try { writeTransaction(record); } catch (error) {
      failed.push({ rel: null, phase: 'checkpoint', reason: `补偿开始状态落盘失败：${rollbackError(error)}` });
    }
    let rolledBack = true;
    let compensated = 0;
    const touched = plans.filter(plan => plan.state === 'applied' || plan.state === 'applying');
    for (const plan of [...touched].reverse()) {
      try {
        if (plan.original) {
          fs.mkdirSync(path.dirname(plan.abs), { recursive: true });
          io.writeFileSync(plan.compensationTemp, plan.original, { mode: 0o600 });
          io.renameSync(plan.compensationTemp, plan.abs);
          const back = io.readFileSync(plan.abs);
          if (back.length !== plan.originalSize || sha256(back) !== plan.originalSha256) throw new Error('补偿后现场哈希不符');
        } else {
          try { io.unlinkSync(plan.abs); } catch (error) { if (error?.code !== 'ENOENT') throw error; }
          if (fs.existsSync(plan.abs)) throw new Error('补偿后新建文件仍存在');
        }
        syncState(plan, 'compensated');
        compensated += 1;
      } catch (error) {
        rolledBack = false;
        try { syncState(plan, 'compensation-failed'); } catch { }
        failed.push({ rel: plan.rel, phase: 'compensation', reason: rollbackError(error) });
      }
    }
    record.status = rolledBack ? 'rolled-back' : 'compensation-failed';
    writeTransaction(record);
    if (rolledBack) {
      for (const item of cleanTransactionTemps(plans, io)) {
        failed.push({ rel: null, phase: 'cleanup', file: item.file, reason: rollbackError(item.error) });
      }
    }
    return { rolledBack, compensated };
  };

  let failure = null;
  for (const plan of plans) {
    if (plan.state === 'unchanged') continue;
    if (plan.state === 'applied') {
      try {
        const back = io.readFileSync(plan.abs);
        if (back.length !== plan.size || sha256(back) !== plan.sha256) throw new Error('已应用文件哈希不符');
        restored.push({ rel: plan.rel, action: plan.action, sha256: plan.sha256 });
        base.verified.files.push({ rel: plan.rel, sha256: plan.sha256 });
        base.verified.count += 1;
        base.transaction.applied += 1;
        continue;
      } catch { plan.state = 'pending'; }
    }
    try {
      if (plan.original && plan.keep && !fs.existsSync(plan.keep)) io.copyFileSync(plan.abs, plan.keep);
      fs.mkdirSync(path.dirname(plan.abs), { recursive: true });
      io.writeFileSync(plan.temp, contents.get(plan.rel), { mode: 0o600 });
      syncState(plan, 'applying');
      io.renameSync(plan.temp, plan.abs);
      const back = io.readFileSync(plan.abs);
      if (back.length !== plan.size || sha256(back) !== plan.sha256) throw new Error('回写后 sha256 不符');
      syncState(plan, 'applied');
      restored.push({ rel: plan.rel, action: plan.action, sha256: plan.sha256 });
      base.verified.files.push({ rel: plan.rel, sha256: plan.sha256 });
      base.verified.count += 1;
      base.transaction.applied += 1;
    } catch (error) {
      failure = error;
      failed.push({ rel: plan.rel, phase: 'apply', reason: rollbackError(error) });
      break;
    }
  }

  if (failure) {
    try {
      const compensation = compensate();
      base.rolledBack = compensation.rolledBack;
      base.transaction.status = compensation.rolledBack ? 'rolled-back' : 'compensation-failed';
      base.transaction.compensated = compensation.compensated;
      base.checkpoint.status = base.transaction.status;
      base.ok = false;
      base.hint = compensation.rolledBack
        ? '写入失败，已按逆序恢复全部已触及现场；检查点保留，可重试。'
        : '补偿未完成，rolledBack=false；检查点保留，修复原因后从检查点重试。';
    } catch (error) {
      failed.push({ rel: null, phase: 'checkpoint', reason: `补偿状态落盘失败：${rollbackError(error)}` });
      base.ok = false;
      base.rolledBack = false;
      base.transaction.status = 'compensation-failed';
      base.checkpoint.status = 'compensation-failed';
      base.hint = '补偿状态无法完整落盘；检查点保留，禁止当作已恢复。';
    }
    return base;
  }

  base.verified.ok = base.verified.count === plans.length;
  record.status = 'completed';
  try {
    writeTransaction(record);
    const cleanupErrors = cleanTransactionTemps(plans, io);
    if (cleanupErrors.length) throw cleanupErrors[0].error;
    if (opts.archiveCheckpoint) {
      const archiveDir = path.join(TRANSACTION_DIR, 'archive');
      fs.mkdirSync(archiveDir, { recursive: true });
      const archived = path.join(archiveDir, path.basename(checkpointPath));
      fs.renameSync(checkpointPath, archived);
      base.checkpoint = { path: archived, status: 'completed', retryable: false, archived: true };
    } else {
      fs.unlinkSync(checkpointPath);
      base.checkpoint = null;
    }
  } catch (error) {
    failed.push({ rel: null, phase: 'cleanup', reason: rollbackError(error) });
    record.status = 'cleanup-failed';
    try { writeTransaction(record); } catch { }
    base.transaction.status = 'cleanup-failed';
    base.checkpoint = { path: checkpointPath, status: 'cleanup-failed', retryable: true };
    base.ok = false;
    base.hint = '快照已写入并校验，但临时文件或检查点清理失败；检查点保留。';
    return base;
  }
  base.ok = true;
  base.rolledBack = null;
  base.transaction.status = 'completed';
  base.hint = '';
  return base;
}

export function rollbackSnapshot(id, opts = {}) {
  return withMaintenanceLock('snapshot-rollback', () => rollbackSnapshotUnlocked(id, opts));
}

export function verifySnapshot(id, opts = {}) {
  return withMaintenanceLock('snapshot-verify', () => verifySnapshotUnlocked(id, opts));
}

export function verifySnapshots(opts = {}) {
  return withMaintenanceLock('snapshot-verify', () => verifySnapshotsUnlocked(opts));
}
