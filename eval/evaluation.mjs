import { createHash } from 'node:crypto';
import path from 'node:path';

export const fingerprint = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

export function language(file) {
  const ext = path.extname(file).slice(1).toLowerCase();
  return ({ js:'JavaScript', jsx:'JavaScript', mjs:'JavaScript', cjs:'JavaScript',
    ts:'TypeScript', tsx:'TypeScript', mts:'TypeScript', cts:'TypeScript', html:'HTML', css:'CSS' })[ext] || ext || 'unknown';
}

export function metrics(rows) {
  const counts = { tp:0, fp:0, tn:0, fn:0 };
  for (const {expected, warning} of rows) counts[expected ? warning ? 'tp' : 'fn' : warning ? 'fp' : 'tn']++;
  const {tp,fp,tn,fn} = counts;
  const ratio = (n,d) => d ? n/d : null;
  return {total:rows.length, ...counts, precision:ratio(tp,tp+fp), recall:ratio(tp,tp+fn),
    falsePositiveRate:ratio(fp,fp+tn), f1:ratio(2*tp,2*tp+fp+fn), accuracy:ratio(tp+tn,rows.length)};
}

export function summarize(rows) {
  const group = key => Object.fromEntries(Object.entries(Object.groupBy(rows,key))
    .map(([name, items]) => [name, metrics(items)]));
  return { overall:metrics(rows), byLanguage:group(r=>r.language), byRule:group(r=>r.check),
    byLanguageAndRule:group(r=>r.language + '/' + r.check),
    failures:rows.filter(r=>r.expected !== r.warning).map(r=>r.id).sort() };
}

export function regressions(report, baseline) {
  if (!report.digest || baseline.digest !== report.digest) throw Error('Corpus or policy changed. Review the baseline before comparing.');
  const known = new Set(baseline.failures);
  return report.failures.filter(id=>!known.has(id));
}
