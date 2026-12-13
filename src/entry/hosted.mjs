import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { allowed } from '../integrations/delivery.mjs';

const publishToken = process.env.GUARDIAN_PUBLISH_TOKEN;
const viewPassword = process.env.GUARDIAN_VIEW_PASSWORD;
const stateDir = process.env.GUARDIAN_STATE;

if (
  !publishToken ||
  !viewPassword ||
  publishToken === viewPassword ||
  Math.min(publishToken.length, viewPassword.length) < 20 ||
  !stateDir
) {
  throw Error(
    'Configure durable GUARDIAN_STATE and distinct 20+ character publish/view credentials'
  );
}

fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
const db = new DatabaseSync(path.join(stateDir, 'published.sqlite'));
db.exec(
  'PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, uid TEXT UNIQUE, data TEXT NOT NULL)'
);

const streams = new Set();
const timingSafeEquals = (a, b) =>
  crypto.timingSafeEqual(
    crypto.createHash('sha256').update(a || '').digest(),
    crypto.createHash('sha256').update(b).digest()
  );

const VALID_REASONS = new Set([
  'initial scan',
  'save',
  'commit',
  'GitHub push',
  'GitHub pull request'
]);
const VALID_VERDICTS = new Set(['blocked', 'needs work', 'ready']);
const VALID_SEVERITIES = new Set(['high', 'medium', 'low']);

http
  .createServer(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    );

    try {
      if (req.url === '/reports' && req.method === 'POST') {
        if (!timingSafeEquals(req.headers.authorization, `Bearer ${publishToken}`)) {
          res.writeHead(403).end();
          return;
        }

        let body = '';
        for await (const chunk of req) {
          body += chunk;
          if (body.length > 150000) {
            res.writeHead(413).end();
            return;
          }
        }

        const payload = JSON.parse(body);
        if (
          payload.version !== 1 ||
          !/^[-a-f0-9]{36}$/.test(payload.uid) ||
          !VALID_REASONS.has(payload.reason) ||
          !VALID_VERDICTS.has(payload.verdict) ||
          (payload.repositoryVerdict !== undefined && payload.repositoryVerdict !== 'incomplete' &&
            !VALID_VERDICTS.has(payload.repositoryVerdict)) ||
          !Number.isSafeInteger(payload.time) ||
          !Number.isSafeInteger(payload.fileCount) ||
          !Array.isArray(payload.findings) ||
          payload.findings.length > 500
        ) {
          throw Error();
        }

        const findings = payload.findings.map((f) => {
          if (
            !allowed.has(f.check) ||
            !VALID_SEVERITIES.has(f.severity) ||
            !/^File \d{1,8}$/.test(f.file) ||
            !Number.isSafeInteger(f.line)
          ) {
            throw Error();
          }
          return {
            check: f.check,
            file: f.file,
            line: f.line,
            severity: f.severity,
            message: `${f.check.replaceAll('_', ' ')} finding`,
            suggestion: 'Open the source review for details.'
          };
        });

        const report = {
          reason: payload.reason,
          time: payload.time,
          verdict: payload.verdict,
          repositoryVerdict: payload.repositoryVerdict,
          fileCount: payload.fileCount,
          findings,
          files: [],
          status: 'published',
          notes: payload.incomplete ? ['Source review has notes'] : []
        };

        db.prepare('INSERT OR IGNORE INTO reports(uid,data) VALUES(?,?)').run(
          payload.uid,
          JSON.stringify(report)
        );
        for (const stream of streams) {
          stream.write(
            `data: ${JSON.stringify({ kind: 'run published', detail: report.reason })}\n\n`
          );
        }
        res.writeHead(201).end();
        return;
      }

      const expectedBasic = `Basic ${Buffer.from(`viewer:${viewPassword}`).toString('base64')}`;
      if (!timingSafeEquals(req.headers.authorization, expectedBasic)) {
        res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Code Guardian"' }).end();
        return;
      }

      if (req.method !== 'GET') {
        res.writeHead(405).end();
        return;
      }

      if (req.url === '/') {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.end(fs.readFileSync(new URL('../ui/dashboard.html', import.meta.url)));
        return;
      }

      if (req.url === '/api') {
        const runs = db
          .prepare('SELECT * FROM reports ORDER BY id DESC LIMIT 40')
          .all()
          .map((row) => ({ ...JSON.parse(row.data), id: row.id }));
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            mode: 'Hosted · read only',
            repo: 'Published reviews',
            runs
          })
        );
        return;
      }

      if (req.url === '/events') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        res.write(': connected\n\n');
        streams.add(res);
        req.on('close', () => streams.delete(res));
        return;
      }

      res.writeHead(404).end();
    } catch {
      res.writeHead(400).end();
    }
  })
  .listen(Number(process.env.PORT || 8080), process.env.HOST || '127.0.0.1');
