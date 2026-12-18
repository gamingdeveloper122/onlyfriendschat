export function normalizeNumber(v) {
 if (typeof v !== 'string' || !/^\+[0-9 ()-]{5,24}$/.test(v)) return null;
 const n='+'+v.slice(1).replace(/[ ()-]/g,'');
 return /^\+\d{7,15}$/.test(n) ? n : null;
}
export function username(v) { return typeof v === 'string' && /^[a-z0-9_]{3,30}$/.test(v) ? v : null; }
export function displayName(v) { return typeof v === 'string' && v.trim().length >= 1 && v.trim().length <= 80 ? v.trim() : null; }
export function password(v) { return typeof v === 'string' && v.length >= 12 && Buffer.byteLength(v) <= 72; }
export function uuid(v) { return typeof v === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(v); }
