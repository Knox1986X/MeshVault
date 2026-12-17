// Real strength estimation: entropy + pattern/dictionary penalties. Used by the audit
// (weak-password detection) and the generator UI meter. No fake scores.

export interface StrengthResult {
  /** estimated bits of entropy after penalties */
  bits: number;
  /** 0 (weak) .. 4 (excellent) */
  score: 0 | 1 | 2 | 3 | 4;
  label: 'weak' | 'fair' | 'good' | 'strong' | 'excellent';
  warnings: string[];
}

/** Small high-frequency password list (checked case-insensitively). */
const COMMON = new Set(
  `password 123456 123456789 qwerty abc123 password1 letmein welcome admin master
   login passw0rd princess dragon football monkey iloveyou sunflower shadow ashley
   michael jessica charlie batman trustno1 whatever freedom flower hello star wars
   pepper rangers hockey killer george nicole chelsea jordan matthew andrew joshua
   computer secret summer winter autumn spring login123 qwertyuiop asdfghjkl
   zxcvbnm 1q2w3e4r qazwsx 111111 000000 654321 123123 121212 112233 131313
   p@ssw0rd p@ssword passwd admin123 root toor changeme default guest test
   love love123 baby honey sweet princess1 superman batman1 harley joker
   iloveu freetime letmein1 welcome1 monkey123 jennifer jordan23 hunter
   soccer baseball lacrosse princess1 thomas hockey1 daniel jackson
   purple orange yellow silver golden diamond copper nickel iron steel`
    .split(/\s+/)
    .filter(Boolean),
);

const SEQUENCES = ['abcdefghijklmnopqrstuvwxyz', '01234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];

function classBits(password: string): { bits: number; classes: number } {
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 33;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((r) => r.test(password)).length;
  return { bits: Math.log2(Math.max(pool, 2)) * password.length, classes };
}

function hasSequence(password: string, minRun = 4): boolean {
  const lower = password.toLowerCase();
  for (const seq of SEQUENCES) {
    for (let i = 0; i + minRun <= seq.length; i++) {
      const run = seq.slice(i, i + minRun);
      const rev = [...run].reverse().join('');
      if (lower.includes(run) || lower.includes(rev)) return true;
    }
  }
  return false;
}

function repeatRun(password: string): number {
  let best = 1;
  let cur = 1;
  for (let i = 1; i < password.length; i++) {
    cur = password[i] === password[i - 1] ? cur + 1 : 1;
    if (cur > best) best = cur;
  }
  return best;
}

export function estimateStrength(password: string): StrengthResult {
  const warnings: string[] = [];
  if (!password) {
    return { bits: 0, score: 0, label: 'weak', warnings: ['empty'] };
  }
  const lower = password.toLowerCase();
  const { bits: rawBits, classes } = classBits(password);
  let bits = rawBits;

  if (COMMON.has(lower)) {
    warnings.push('matches a very common password');
    bits = Math.min(bits, 8);
  } else if (COMMON.has(lower.replace(/[@0]/g, (m) => (m === '@' ? 'a' : 'o')))) {
    warnings.push('common password with simple substitutions');
    bits = Math.min(bits, 14);
  }

  if (hasSequence(password)) {
    warnings.push('contains a keyboard/alphabet sequence');
    bits *= 0.55;
  }
  const run = repeatRun(password);
  if (run >= 3) {
    warnings.push(`contains a repeated character run (${run}×)`);
    bits *= Math.max(0.4, 1 - (run - 2) * 0.15);
  }
  if (password.length < 8) warnings.push('shorter than 8 characters');
  if (classes <= 2 && password.length < 16) warnings.push('uses few character classes');
  if (/^\d+$/.test(password)) warnings.push('digits only');

  bits = Math.round(bits);
  let score: StrengthResult['score'];
  if (bits < 40) score = 0;
  else if (bits < 60) score = 1;
  else if (bits < 80) score = 2;
  else if (bits < 100) score = 3;
  else score = 4;
  const label = (['weak', 'fair', 'good', 'strong', 'excellent'] as const)[score];
  return { bits, score, label, warnings };
}
