






import fs from 'node:fs';

const UTF8_STRICT = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });




export function readStrict(file) {
  let buffer;
  try {
    buffer = fs.readFileSync(file);
  } catch (error) {
    if (error?.code === 'ENOENT') return { exists: false, ok: true, text: '', reason: '' };
    return { exists: true, ok: false, text: '', reason: `unreadable:${error?.code || 'error'}` };
  }
  if (buffer.includes(0)) return { exists: true, ok: false, text: '', reason: 'binary' };
  try {
    return { exists: true, ok: true, text: UTF8_STRICT.decode(buffer), reason: '' };
  } catch {
    return { exists: true, ok: false, text: '', reason: 'not-utf8' };
  }
}



export function writeStructured(file, text, verify) {
  const temp = `${file}.tmp-${process.pid}-${Date.now()}`;
  try {
    fs.writeFileSync(temp, text, 'utf8');
    if (typeof verify === 'function') verify(text);
    fs.renameSync(temp, file);
  } catch (err) {
    try { fs.rmSync(temp, { force: true }); } catch {  }
    throw err;
  }
}
