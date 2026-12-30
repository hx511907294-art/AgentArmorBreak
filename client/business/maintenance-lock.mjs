import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';

import { STATE_DIR } from './config.mjs';

const OWNER_FILE = 'owner.json';
const WINDOWS_EPOCH_TICKS = 621355968000000000n;

function optionsWithLockDir(options) {
  if (typeof options === 'string') return { lockDir: path.resolve(options) };
  return options && typeof options === 'object' ? options : {};
}

function lockDirectory(options) {
  const opts = optionsWithLockDir(options);
  return path.resolve(opts.lockDir || path.join(STATE_DIR, 'maintenance.lock'));
}

function ownerPath(dir) {
  return path.join(dir, OWNER_FILE);
}

function normalizeAcquireArgs(action, options) {
  if (action && typeof action === 'object') {
    return { action: action.action || 'maintenance', options: action };
  }
  return { action: String(action || 'maintenance'), options: optionsWithLockDir(options) };
}

function readOwner(dir) {
  let text;
  try {
    text = fs.readFileSync(ownerPath(dir), 'utf8');
  } catch (error) {
    return { owner: null, error };
  }
  try {
    const owner = JSON.parse(text);
    if (!owner || typeof owner !== 'object' || Array.isArray(owner)
      || !Number.isSafeInteger(owner.pid) || owner.pid <= 0
      || typeof owner.token !== 'string' || !owner.token
      || typeof owner.action !== 'string' || !owner.action
      || (typeof owner.createdAt !== 'string' && typeof owner.createdAt !== 'number')
      || !(owner.startTime === null || (typeof owner.startTime === 'string' && /^\d+$/.test(owner.startTime)))) {
      return { owner: null, error: new Error('owner.json 字段无效') };
    }
    return { owner, error: null };
  } catch (error) {
    return { owner: null, error };
  }
}

function processAlive(pid) {
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    
    return error?.code !== 'ESRCH';
  }
}

function processStartTime(pid) {
  if (process.platform !== 'win32') return null;
  try {
    const output = execFileSync('powershell', [
      '-NoProfile', '-NonInteractive', '-Command',
      `(Get-Process -Id ${pid} -ErrorAction Stop).StartTime.ToUniversalTime().Ticks`,
    ], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      windowsHide: true,
      timeout: 5000,
    });
    const ticks = String(output).trim();
    if (!/^\d+$/.test(ticks) || BigInt(ticks) <= WINDOWS_EPOCH_TICKS) return null;
    return ticks;
  } catch {
    
    return null;
  }
}

function ownerIsStale(owner) {
  if (!processAlive(owner.pid)) return true;
  const actualStart = processStartTime(owner.pid);
  if (actualStart === null || owner.startTime === null) return false;
  return owner.startTime !== actualStart;
}

function busyError(dir, owner) {
  const pid = owner?.pid ?? '未知';
  const action = owner?.action ?? '未知';
  const error = new Error(`维护锁被占用（pid=${pid}，action=${action}）：${dir}。请等待当前维护任务结束后重试。`);
  error.code = 'MAINTENANCE_BUSY';
  error.lockDir = dir;
  if (owner) error.owner = owner;
  return error;
}

function restoreDir(isolated, dir) {
  try {
    fs.renameSync(isolated, dir);
    return true;
  } catch {
    return false;
  }
}

function removeOwnedDir(dir, token) {
  const current = readOwner(dir);
  if (!current.owner || current.owner.token !== token) return false;
  try {
    fs.unlinkSync(ownerPath(dir));
    fs.rmdirSync(dir);
    return true;
  } catch {
    return false;
  }
}


function isolateAndRemove(dir, token, requireStale) {
  const isolated = `${dir}.reclaim-${process.pid}-${randomUUID()}`;
  try {
    fs.renameSync(dir, isolated);
  } catch {
    return false;
  }

  const current = readOwner(isolated);
  const owned = current.owner && current.owner.token === token;
  const removable = owned && (!requireStale || ownerIsStale(current.owner));
  if (!removable) {
    restoreDir(isolated, dir);
    return false;
  }
  return removeOwnedDir(isolated, token);
}

export function readMaintenanceLock(options = {}) {
  const dir = lockDirectory(options);
  let stat;
  try {
    stat = fs.statSync(dir);
  } catch (error) {
    if (error?.code === 'ENOENT') return { locked: false, stale: false, dir, owner: null };
    return { locked: true, stale: false, dir, owner: null, error };
  }
  if (!stat.isDirectory()) return { locked: true, stale: false, dir, owner: null };

  const current = readOwner(dir);
  if (!current.owner) {
    
    return { locked: true, stale: false, dir, owner: null, error: current.error };
  }
  const stale = ownerIsStale(current.owner);
  return { locked: !stale, stale, dir, owner: current.owner };
}

export function acquireMaintenanceLock(action = 'maintenance', options = {}) {
  const args = normalizeAcquireArgs(action, options);
  const dir = lockDirectory(args.options);
  fs.mkdirSync(path.dirname(dir), { recursive: true, mode: 0o700 });

  for (let attempt = 0; attempt < 100; attempt += 1) {
    const owner = {
      pid: process.pid,
      startTime: processStartTime(process.pid),
      token: randomUUID(),
      createdAt: new Date().toISOString(),
      action: args.action,
    };
    try {
      fs.mkdirSync(dir, { mode: 0o700 });
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      const current = readOwner(dir);
      if (!current.owner) throw busyError(dir, null);
      if (!ownerIsStale(current.owner)) throw busyError(dir, current.owner);
      if (!isolateAndRemove(dir, current.owner.token, true)) throw busyError(dir, current.owner);
      continue;
    }

    try {
      fs.writeFileSync(ownerPath(dir), `${JSON.stringify(owner)}\n`, {
        encoding: 'utf8', flag: 'wx', mode: 0o600,
      });
    } catch (error) {
      
      try { fs.unlinkSync(ownerPath(dir)); } catch {  }
      try { fs.rmdirSync(dir); } catch {  }
      throw error;
    }

    const handle = {
      dir,
      lockDir: dir,
      owner,
      token: owner.token,
      released: false,
      release() {
        return release(handle);
      },
    };
    return handle;
  }
  throw busyError(dir, null);
}

export function release(handle) {
  if (!handle || typeof handle.token !== 'string' || !handle.token) return false;
  if (handle.released) return true;
  const handleDir = handle.dir || handle.lockDir;
  if (typeof handleDir !== 'string' || !handleDir) return false;
  const dir = path.resolve(handleDir);

  const current = readOwner(dir);
  if (!current.owner || current.owner.token !== handle.token) return false;
  const isolated = `${dir}.release-${process.pid}-${randomUUID()}`;
  try {
    fs.renameSync(dir, isolated);
  } catch (error) {
    if (error?.code === 'ENOENT') {
      handle.released = true;
      return true;
    }
    return false;
  }

  if (!removeOwnedDir(isolated, handle.token)) {
    restoreDir(isolated, dir);
    return false;
  }
  handle.released = true;
  return true;
}

export function withMaintenanceLock(action, fn, options = {}) {
  if (typeof fn !== 'function') throw new TypeError('fn 必须是函数');
  const handle = acquireMaintenanceLock(action, options);
  let result;
  try {
    result = fn(handle);
  } catch (error) {
    releaseOrThrow(handle, error);
    throw error;
  }
  if (result && typeof result.then === 'function') {
    return Promise.resolve(result).then((value) => {
      releaseOrThrow(handle);
      return value;
    }, (error) => {
      releaseOrThrow(handle, error);
      throw error;
    });
  }
  releaseOrThrow(handle);
  return result;
}

export function releaseOrThrow(handle, cause = null) {
  if (release(handle)) return;
  const error = new Error(`维护锁释放失败，请核对 owner 后重试：${handle.dir}`);
  error.code = 'MAINTENANCE_RELEASE_FAILED';
  error.lockDir = handle.dir;
  if (cause) {
    cause.releaseError = error;
    return;
  }
  throw error;
}
