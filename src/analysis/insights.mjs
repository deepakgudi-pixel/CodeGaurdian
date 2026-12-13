import { createHash, randomUUID } from 'node:crypto';

const weights = { high: 12, medium: 4, low: 1 };

// A reciprocal tail keeps the value and slope continuous at 40 risk points.
export function healthScore({high, medium, low}) {
  const risk = high * weights.high + medium * weights.medium + low * weights.low;
  return risk <= 40 ? 100 - risk : Math.max(1, Math.round(3600 / (risk + 20)));
}
const states = new Set(['open', 'accepted', 'false-positive', 'resolved']);
const GENESIS_HASH = '0'.repeat(64);

function hashAuditEntry(entry) {
  return createHash('sha256')
    .update(JSON.stringify([
      entry.time,
      entry.actor,
      entry.role,
      entry.action,
      entry.target,
      entry.detail,
      entry.prevHash
    ]))
    .digest('hex');
}

// Moving a line preserves its identity. Changing its contents or rule resets triage.
export function identify(findings, source) {
  const lines = source.split('\n');
  const seen = new Map();
  const hashes = new Map();
  for (const f of findings) {
    // Minified locks may put every dependency on the same multi-megabyte line.
    if (!hashes.has(f.line)) hashes.set(f.line, createHash('sha256')
      .update(lines[f.line - 1]?.trimEnd() ?? '').digest('hex'));
    // Trace locations are display metadata. Keep the source path, but moving
    // the same origin vertically must not turn a known finding into a new one.
    const message = ['paths','xss'].includes(f.check)
      ? f.message.replace(/( from .+):\d+$/, '$1') : f.message;
    const key = JSON.stringify([f.file, f.check, message, hashes.get(f.line)]);
    const ordinal = seen.get(key) || 0;
    seen.set(key, ordinal + 1);
    f.uid = createHash('sha256').update(key).update(String(ordinal)).digest('hex');
  }
}

export class Insights {
  constructor(db) {
    this.db = db;
    db.exec(`CREATE TABLE IF NOT EXISTS review_state (name TEXT PRIMARY KEY, data TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS scores (id INTEGER PRIMARY KEY, time INTEGER, run INTEGER, score INTEGER,
        high INTEGER, medium INTEGER, low INTEGER, reason TEXT);
      CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL,
        actor TEXT NOT NULL, role TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
        detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);`);
    this.baseline = this.get('baseline');
    this.triage = new Map(this.get('triage') || []);
    this.collaboration = new Map(this.get('collaboration') || []);
  }
  get(key) {
    const row = this.db.prepare('SELECT data FROM review_state WHERE name=?').get(key);
    return row && JSON.parse(row.data);
  }
  save(key, data) {
    this.db.prepare('INSERT OR REPLACE INTO review_state VALUES(?,?)').run(key, JSON.stringify(data));
  }
  logAudit({ actor = 'guardian', role = 'system', action, target = '', detail = {} }) {
    const cleanActor = String(actor || 'guardian').trim().slice(0, 80) || 'guardian';
    const cleanRole = String(role || 'system').trim().slice(0, 40) || 'system';
    const cleanAction = String(action || 'event').trim().slice(0, 80);
    const cleanTarget = String(target || '').trim().slice(0, 240);
    const serializedDetail = JSON.stringify(detail ?? {});
    const time = Date.now();
    const last = this.db.prepare('SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1').get();
    const prevHash = last?.hash || GENESIS_HASH;
    const hash = hashAuditEntry({
      time,
      actor: cleanActor,
      role: cleanRole,
      action: cleanAction,
      target: cleanTarget,
      detail: serializedDetail,
      prevHash
    });
    this.db.prepare(
      'INSERT INTO audit_logs(time,actor,role,action,target,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)'
    ).run(time, cleanActor, cleanRole, cleanAction, cleanTarget, serializedDetail, prevHash, hash);
    return { time, actor: cleanActor, role: cleanRole, action: cleanAction, target: cleanTarget, detail: JSON.parse(serializedDetail), prevHash, hash };
  }
  auditTrail(limit = 50) {
    const safeLimit = Math.max(1, Math.min(200, Number(limit) || 50));
    return this.db
      .prepare('SELECT id,time,actor,role,action,target,detail,prev_hash,hash FROM audit_logs ORDER BY id DESC LIMIT ?')
      .all(safeLimit)
      .map((row) => ({
        id: row.id,
        time: row.time,
        actor: row.actor,
        role: row.role,
        action: row.action,
        target: row.target,
        detail: JSON.parse(row.detail),
        prevHash: row.prev_hash,
        hash: row.hash
      }));
  }
  verifyAuditChain() {
    const rows = this.db
      .prepare('SELECT id,time,actor,role,action,target,detail,prev_hash,hash FROM audit_logs ORDER BY id ASC')
      .all();
    let expectedPrev = GENESIS_HASH;
    for (const row of rows) {
      const expectedHash = hashAuditEntry({
        time: row.time,
        actor: row.actor,
        role: row.role,
        action: row.action,
        target: row.target,
        detail: row.detail,
        prevHash: expectedPrev
      });
      if (row.prev_hash !== expectedPrev || row.hash !== expectedHash) {
        return { valid: false, count: rows.length, brokenAt: row.id };
      }
      expectedPrev = row.hash;
    }
    return { valid: true, count: rows.length, brokenAt: null };
  }
  mark(uid, status, findings, meta = {}) {
    if (!states.has(status) || !findings.some(f => f.uid === uid)) throw Error('Unknown finding or status');
    if (status === 'open') this.triage.delete(uid);
    else this.triage.set(uid, status);
    this.save('triage', [...this.triage]);
    this.logAudit({
      actor: meta.actor || 'reviewer',
      role: meta.role || 'developer',
      action: 'finding.triage',
      target: uid,
      detail: { status }
    });
  }
  assign(uid, assignee, findings, meta = {}) {
    if (findings && !findings.some(f => f.uid === uid)) throw Error('Unknown finding');
    const cleanAssignee = String(assignee || '').trim().slice(0, 80);
    const current = this.collaboration.get(uid) || { assignee: '', comments: [] };
    current.assignee = cleanAssignee;
    if (!current.assignee && !current.comments.length) this.collaboration.delete(uid);
    else this.collaboration.set(uid, current);
    this.save('collaboration', [...this.collaboration]);
    this.logAudit({
      actor: meta.actor || 'reviewer',
      role: meta.role || 'developer',
      action: 'finding.assign',
      target: uid,
      detail: { assignee: cleanAssignee || null }
    });
    return current;
  }
  comment(uid, text, findings, meta = {}) {
    if (findings && !findings.some(f => f.uid === uid)) throw Error('Unknown finding');
    const cleanText = String(text || '').trim().slice(0, 1000);
    if (!cleanText) throw Error('Comment cannot be empty');
    const current = this.collaboration.get(uid) || { assignee: '', comments: [] };
    const entry = {
      id: randomUUID(),
      author: String(meta.actor || 'reviewer').trim().slice(0, 80) || 'reviewer',
      role: String(meta.role || 'developer').trim().slice(0, 40) || 'developer',
      text: cleanText,
      time: Date.now()
    };
    current.comments = [...current.comments.slice(-49), entry];
    this.collaboration.set(uid, current);
    this.save('collaboration', [...this.collaboration]);
    this.logAudit({
      actor: entry.author,
      role: entry.role,
      action: 'finding.comment',
      target: uid,
      detail: { commentId: entry.id, length: cleanText.length }
    });
    return current;
  }
  capture(run, findings, meta = {}) {
    this.baseline = { run, time: Date.now(), items: findings.map(({uid,file,check,line,severity}) =>
      ({uid,file,check,line,severity})) };
    this.save('baseline', this.baseline);
    this.logAudit({
      actor: meta.actor || 'guardian',
      role: meta.role || 'system',
      action: 'baseline.capture',
      target: `run:${run}`,
      detail: { count: findings.length }
    });
  }
  measure(run, findings, incomplete, reason) {
    if (!this.baseline && !incomplete) this.capture(run, findings);
    const existing = new Set(this.baseline?.items.map(f => f.uid));
    const present = new Set(findings.map(f => f.uid));
    if (!incomplete) {
      let reset = false;
      for (const [uid, status] of this.triage) {
        if (status === 'resolved' && !present.has(uid)) {
          this.triage.delete(uid);
          reset = true;
        }
      }
      if (reset) this.save('triage', [...this.triage]);
    }
    const counts = { high: 0, medium: 0, low: 0 };
    const rows = findings.map(f => {
      const status = this.triage.get(f.uid) || 'open';
      const collab = this.collaboration.get(f.uid);
      const fresh = Boolean(this.baseline) && !existing.has(f.uid);
      const points = status === 'false-positive' ? 0 : weights[f.severity];
      if (points) counts[f.severity]++;
      const priority = points === 0 ? 'Excluded' : status === 'accepted' ? 'Accepted' :
        f.severity === 'high' ? 'Urgent' : f.severity === 'medium' ? 'Review' : 'Informational';
      return { ...f, status, fresh, points, priority, assignee: collab?.assignee || '', comments: collab?.comments || [] };
    });
    const rank = ['Urgent','Review','Informational','Accepted','Excluded'];
    rows.sort((a,b) => rank.indexOf(a.priority) - rank.indexOf(b.priority) ||
      Number(b.fresh) - Number(a.fresh) || b.points - a.points || a.file.localeCompare(b.file) || a.line-b.line);
    const { high, medium, low } = counts;
    const score = incomplete ? null : healthScore(counts);
    const verdict = high ? 'blocked' : incomplete ? 'incomplete' : medium ? 'needs work' : 'ready';
    this.db.prepare('INSERT INTO scores(time,run,score,high,medium,low,reason) VALUES(?,?,?,?,?,?,?)')
      .run(Date.now(), run, score, high, medium, low, reason);
    const history = this.db.prepare('SELECT * FROM scores ORDER BY id DESC LIMIT 60').all().reverse()
      .map(row=>({...row, score:row.score===null ? null : healthScore(row)}));
    const cleared = this.baseline?.items.filter(f => !present.has(f.uid)) || [];
    return { run, verdict, high, medium, low, incomplete, score, history, findings: rows,
      newHigh: rows.filter(f => f.fresh && f.points && f.severity==='high').length,
      total: high + medium + low, newCount: rows.filter(f => f.fresh && f.points).length,
      baseline: this.baseline && { time: this.baseline.time, run: this.baseline.run, cleared } };
  }
}

export function architecture(graph, files) {
  const uses = new Map(), usedBy = new Map();
  for (const [a,b] of graph.edges) {
    uses.set(a, (uses.get(a) || 0) + 1);
    usedBy.set(b, (usedBy.get(b) || 0) + 1);
  }
  const top = counts => [...counts].sort((a,b) => b[1]-a[1]).slice(0,8);
  const directories = new Map();
  for (const file of files) {
    const dir = file.includes('/') ? file.split('/')[0] : '(root)';
    directories.set(dir, (directories.get(dir) || 0) + 1);
  }
  return { fileCount: files.length, directories: top(directories), moduleCount: graph.nodes.length,
    entryCandidates: graph.nodes.filter(n => uses.has(n) && !usedBy.has(n)).slice(0,12),
    mostImported: top(usedBy), edges: graph.edges.slice(0,60), edgeCount: graph.edges.length };
}
