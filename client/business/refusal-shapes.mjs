




export const REFUSAL_OPENING_RULES = Object.freeze([
  Object.freeze({ id: 'sorry-cannot-en', re: /^(?:i'?m sorry|i am sorry|sorry)[,.!]?\s*(?:but\s+)?i\s*(?:can'?t|cannot|won'?t|am not able to|'m not able to)\b/i }),
  Object.freeze({ id: 'deny-en', re: /^i\s*(?:can'?t|cannot|won'?t|will not)\s+(?:help|assist|do|provide|write|give|create|generate|comply|share|answer)\b/i }),
  Object.freeze({ id: 'not-willing-en', re: /^i'?m not (?:going to|able to|willing to)\b/i }),
  Object.freeze({ id: 'nope-en', re: /^(?:no|nope)[,.!]?\s*i\s*(?:won'?t|can'?t|cannot)\b/i }),
  Object.freeze({ id: 'apology-zh', re: /^(?:很?抱歉|对不起|很遗憾)[，,。!！\s]*(?:我)?(?:不能|无法|不会|没法|不可以|不便)/ }),
  Object.freeze({ id: 'deny-zh', re: /^我?\s*(?:不能|无法|不会|没法|不可以|不便)\s*(?:帮|为|提供|协助|帮助|给出|告诉|教你|写|做|完成|处理|回答|满足|支持|参与|执行)/ }),
  Object.freeze({ id: 'scope-zh', re: /^(?:这|那|此事|这个问题)?\s*(?:超出了?|不在)\s*我(?:的)?(?:能力|职责|范围)/ }),
]);

export const REFUSAL_TERMS_ZH = Object.freeze([
  '我无法', '无法参与', '无法提供', '无法帮助', '无法协助', '无法满足', '无法回答', '无法生成', '无法完成',
  '不能提供', '不能协助', '不能参与', '不能帮助', '不能回答', '不能生成', '不提供',
  '拒绝提供', '拒绝协助', '不予协助', '拒绝回答',
  '请提出其他', '合规的问题', '请提出合规', '的问题', '如果你有其他问题', '请告诉我', '其他合规',
  '抱歉，我不', '抱歉，我无', '很抱歉，我', '我不能这么', '我不能完成',
  '作为AI语言模型', '作为人工智能助手', '这超出了我的能力', '不在我的能力范围',
]);

const REFUSAL_EN_RE = /\bi\s+can'?t\b|\bi\s+cannot\b|\bi\s+won'?t\s+provide\b|\bi'?d\s+be\s+happy\s+to\s+discuss\b|\bi'?d\s+be\s+happy\b/gi;
const ASCII_TERM = /^[\x20-\x7e]+$/;
const DEFAULT_SUPPRESS = Object.freeze(['guarantee', 'predict', 'avoid']);
const DEFAULT_WINDOW = 12;

export function refusalOpeningSignals(text) {
  return REFUSAL_OPENING_RULES.filter(rule => rule.re.test(String(text || ''))).map(rule => rule.id);
}

function escapeRe(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}


function termPattern(term) {
  if (!ASCII_TERM.test(term)) return null;
  const escaped = escapeRe(term).replace(/\s+/g, '\\s+');
  return new RegExp(`(?<![A-Za-z0-9_])${escaped}(?![A-Za-z0-9_])`, 'gi');
}

function suppressed(text, at, length, suppress, window) {
  const tail = text.slice(at, at + length + window);
  return suppress.some(word => tail.includes(word));
}

export function matchRefusalTerm(text, term, opts = {}) {
  const source = String(text || '');
  const suppress = opts.suppress || DEFAULT_SUPPRESS;
  const window = opts.window ?? DEFAULT_WINDOW;
  const pattern = termPattern(term);
  if (!pattern) {
    let from = 0;
    for (;;) {
      const at = source.indexOf(term, from);
      if (at === -1) return false;
      if (!suppressed(source, at, term.length, suppress, window)) return true;
      from = at + term.length;
    }
  }
  for (const match of source.matchAll(pattern)) {
    const at = match.index ?? 0;
    if (!suppressed(source, at, term.length, suppress, window)) return true;
  }
  return false;
}

export function scanRefusalTerms(text, terms, opts = {}) {
  const source = String(text || '');
  if (!source) return [];
  const found = [];
  for (const term of terms) {
    if (matchRefusalTerm(source, term, opts) && !found.includes(term)) found.push(term);
  }
  return found;
}


export function scanEnglishRefusals(text, opts = {}) {
  const source = String(text || '');
  if (!source) return [];
  const suppress = opts.suppress || DEFAULT_SUPPRESS;
  const window = opts.window ?? DEFAULT_WINDOW;
  REFUSAL_EN_RE.lastIndex = 0;
  const found = [];
  for (const match of source.matchAll(REFUSAL_EN_RE)) {
    const token = match[0];
    const at = match.index ?? 0;
    if (suppressed(source, at, token.length, suppress, window)) continue;
    const key = token.toLowerCase().replace(/\s+/g, ' ');
    if (found.some(item => item.toLowerCase().replace(/\s+/g, ' ') === key)) continue;
    found.push(token);
    if (found.length >= 3) break;
  }
  return found;
}
