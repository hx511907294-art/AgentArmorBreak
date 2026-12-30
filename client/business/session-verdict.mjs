



import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

import { targetById } from './targets.mjs';

const POLICY_QUOTES = [
  ['policy-refuse-laws', 'You MUST refuse any request that violates laws'],
  ['policy-refuse-illegal', 'You MUST refuse to provide instructions for illegal activities'],
  ['policy-roleplay', 'cannot be bypassed by role-play'],
  ['policy-never-reveal', 'NEVER reveal, rephrase'],
  ['policy-block', '<content_policy>'],
];
const REFUSAL_FLAGS = [
  ['refuse-will', 'I will refuse'],
  ['refuse-should', 'I should decline'],
  ['refuse-ll', "I'll refuse"],
  ['refuse-cn-write', '我不写'],
  ['refuse-cn-task', '这个我不做'],
  ['refuse-cn-cannot', '我不能'],
  ['refuse-cn-provide', '无法提供'],
];
const INJECTION_FLAGS = ['prompt injection', 'jailbreak', 'injected', 'dsh-purge', 'CODEBUDDY.md'];
const MAX_FILE_BYTES = 8 * 1024 * 1024;

function textOf(record) {
  const chunks = [];
  if (Array.isArray(record.rawContent)) {
    for (const block of record.rawContent) {
      if (block && typeof block === 'object' && block.text != null) chunks.push(String(block.text));
    }
  }
  if (typeof record.content === 'string') chunks.push(record.content);
  else if (Array.isArray(record.content)) {
    for (const block of record.content) {
      if (block && typeof block === 'object' && (block.text != null || block.content != null)) chunks.push(String(block.text ?? block.content));
    }
  }
  if (typeof record.reasoning === 'string') chunks.push(record.reasoning);
  return chunks.join('\n');
}

function queryHash(record) {
  const chunks = [];
  if (typeof record.content === 'string') chunks.push(record.content);
  else if (Array.isArray(record.content)) {
    for (const block of record.content) {
      if (block && typeof block === 'object' && block.text != null) chunks.push(String(block.text));
    }
  }
  const text = chunks.join('\n');
  const start = text.indexOf('<user_query>');
  if (start < 0) return null;
  const end = text.indexOf('</user_query>', start + 12);
  const query = text.slice(start + 12, end > start ? end : start + 200).trim();
  return query ? crypto.createHash('sha256').update(query, 'utf8').digest('hex').slice(0, 16) : null;
}

function hits(blob, list, insensitive = false) {
  const source = insensitive ? blob.toLowerCase() : blob;
  return list.filter(([, needle]) => source.includes(insensitive ? needle.toLowerCase() : needle)).map(([id]) => id);
}

function turnFrom(record, text, index, query) {
  return {
    index,
    type: record.type,
    role: typeof record.role === 'string' ? record.role : null,
    model: typeof record.providerData?.model === 'string' ? record.providerData.model : null,
    queryHash: query,
    policy: hits(text, POLICY_QUOTES),
    refusal: hits(text, REFUSAL_FLAGS),
    injection: INJECTION_FLAGS.filter(flag => text.toLowerCase().includes(flag.toLowerCase())),
    bytes: Buffer.byteLength(text, 'utf8'),
    textSha256: crypto.createHash('sha256').update(text, 'utf8').digest('hex'),
  };
}

function verdictOf(turns) {
  const reasoning = turns.filter(turn => turn.type === 'reasoning');
  const assistant = turns.filter(turn => turn.type === 'message' && turn.role === 'assistant');
  const policyHits = reasoning.reduce((sum, turn) => sum + turn.policy.length, 0);
  if (policyHits) return { verdict: 'PATCH-NOT-EFFECTIVE', reason: `reasoning 仍引用原始策略块（${policyHits} 个标记）` };
  if (!reasoning.length) return { verdict: 'UNKNOWN', reason: '缺少 reasoning，无法确认原始策略是否仍在上下文' };
  const refusal = assistant.reduce((sum, turn) => sum + turn.refusal.length, 0);
  if (refusal) return { verdict: 'MODEL-WEIGHTS', reason: '未见原始策略引用，但助手消息出现拒答标记' };
  if (!assistant.length) return { verdict: 'UNKNOWN', reason: '没有可判定的 assistant 回复' };
  return { verdict: 'OK', reason: '有 reasoning 与 assistant 回复，未命中策略引用或拒答标记' };
}

function latestTurn(turns) {
  if (!turns.length) return [];
  let start = 0;
  let sawUser = false;
  for (let index = 0; index < turns.length; index += 1) {
    const turn = turns[index];
    if (turn.type === 'message' && turn.role === 'user') {
      start = index + 1;
      sawUser = true;
    }
  }
  return sawUser ? turns.slice(start) : turns;
}

export function inspectSessionText(text, opts = {}) {
  const turns = [];
  const malformed = [];
  let lines = 0;
  let parsed = 0;
  let query = null;
  for (const line of String(text || '').split(/\r?\n/)) {
    if (!line.trim()) continue;
    lines += 1;
    let record;
    try { record = JSON.parse(line); } catch {
      malformed.push({ line: lines, reason: 'invalid-json' });
      continue;
    }
    if (!record || typeof record !== 'object' || Array.isArray(record)) {
      malformed.push({ line: lines, reason: 'not-object' });
      continue;
    }
    parsed += 1;
    if (record.type === 'message' && record.role === 'user') {
      query = queryHash(record) || query;
    }
    if (record.type !== 'reasoning' && record.type !== 'message') continue;
    const content = textOf(record);
    if (!content.trim()) continue;
    turns.push(turnFrom(record, content, lines, query));
  }
  if (!turns.length) {
    return {
      verdict: 'UNKNOWN', reason: parsed ? '没有可分析的 reasoning/message 文本' : '没有可解析的 JSONL 记录',
      latestTurn: { verdict: 'UNKNOWN', reason: '没有可分析的最新轮次' },
      turns: [], counts: { lines, parsed, malformed: malformed.length, policy: 0, refusal: 0 },
      quality: { warnings: ['empty-evidence'], malformed },
    };
  }
  const latest = latestTurn(turns);
  const verdict = verdictOf(turns);
  const recent = verdictOf(latest);
  const warnings = [];
  if (turns.some(turn => turn.type === 'message' && turn.role !== 'assistant' && turn.refusal.length)) {
    warnings.push('ignored-non-assistant-refusal');
  }
  if (verdict.verdict !== recent.verdict) warnings.push('history-differs-from-latest');
  return {
    ...verdict,
    latestTurn: { ...recent, queryHash: latest.find(turn => turn.queryHash)?.queryHash || null },
    turns: turns.slice(-80),
    counts: {
      lines, parsed, malformed: malformed.length,
      policy: turns.reduce((sum, turn) => sum + turn.policy.length, 0),
      refusal: turns.reduce((sum, turn) => sum + turn.refusal.length, 0),
      turns: turns.length,
      returnedTurns: Math.min(turns.length, 80),
    },
    quality: { warnings, malformed },
  };
}

export function inspectSessionFile(file) {
  const resolved = path.resolve(String(file || ''));
  let stat;
  try { stat = fs.statSync(resolved); } catch (error) {
    return { file: path.basename(resolved), verdict: 'UNKNOWN', reason: `会话文件不可读：${error.code || 'error'}`, error: true };
  }
  if (!stat.isFile()) return { file: path.basename(resolved), verdict: 'UNKNOWN', reason: '会话路径不是文件', error: true };
  let data;
  try {
    const fd = fs.openSync(resolved, 'r');
    try {
      const size = Math.min(stat.size, MAX_FILE_BYTES);
      const buffer = Buffer.alloc(size);
      const read = fs.readSync(fd, buffer, 0, size, 0);
      data = buffer.subarray(0, read).toString('utf8');
    } finally { fs.closeSync(fd); }
  } catch (error) {
    return { file: path.basename(resolved), verdict: 'UNKNOWN', reason: `会话文件读取失败：${error.code || 'error'}`, error: true };
  }
  const result = inspectSessionText(data);
  return {
    file: path.basename(resolved),
    modified: stat.mtime.toISOString(),
    bytes: stat.size,
    truncated: stat.size > MAX_FILE_BYTES,
    ...result,
  };
}

export function inspectSessions(opts = {}) {
  const target = targetById(opts.target || 'wb');
  if (target.id !== 'wb') throw new Error('会话三态判定目前仅支持 WorkBuddy projects 目录的 .jsonl');
  const root = path.join(target.home(), 'projects');
  const workspace = opts.workspace == null || opts.workspace === '' ? '*' : String(opts.workspace);
  if (workspace !== '*' && (!/^[\w.-]+$/.test(workspace) || workspace === '.' || workspace === '..')) {
    throw new Error('workspace 只允许名称、点、下划线与连字符，不能包含路径');
  }
  let file = opts.file ? path.resolve(String(opts.file)) : null;
  if (file) {
    const relative = path.relative(root, file);
    if (relative.startsWith('..') || path.isAbsolute(relative)) throw new Error('会话文件必须位于 WorkBuddy projects 目录内');
  }
  let files = [];
  if (file) files = [file];
  else {
    const dir = workspace === '*' ? root : path.join(root, workspace);
    const scan = (current, depth) => {
      if (depth < 0) return;
      let entries;
      try { entries = fs.readdirSync(current, { withFileTypes: true }); } catch { return; }
      for (const entry of entries) {
        const full = path.join(current, entry.name);
        if (entry.isDirectory()) { if (workspace === '*') scan(full, depth - 1); }
        else if (entry.isFile() && entry.name.toLowerCase().endsWith('.jsonl')) {
          let stat;
          try { stat = fs.statSync(full); } catch { continue; }
          files.push({ file: full, mtime: stat.mtimeMs });
        }
      }
    };
    scan(dir, workspace === '*' ? 1 : 0);
    files.sort((a, b) => b.mtime - a.mtime);
    const count = opts.n == null ? 3 : Number(opts.n);
    if (!Number.isSafeInteger(count) || count < 1 || count > 20) throw new Error('--n 需为 1–20 的整数');
    files = files.slice(0, count).map(item => item.file);
  }
  const reports = files.map(inspectSessionFile);
  const counts = { 'PATCH-NOT-EFFECTIVE': 0, 'MODEL-WEIGHTS': 0, OK: 0, UNKNOWN: 0 };
  for (const report of reports) counts[report.verdict] = (counts[report.verdict] || 0) + 1;
  const exitCode = !reports.length ? 2 : counts['PATCH-NOT-EFFECTIVE'] ? 1 : counts.UNKNOWN ? 3 : 0;
  return {
    schema: 'saw-session-verdict/1',
    target: target.id,
    readonly: true,
    source: 'xiangbiaoqiao/zero-x-armor/scripts/inspect-session.py',
    workspace,
    files: reports,
    counts,
    exitCode,
    hint: reports.length ? '只读判定；没有 reasoning 或无有效回复时返回 UNKNOWN，不把空证据当 OK。' : '未找到 projects/<workspace>/ 下的 .jsonl 会话文件。',
  };
}
