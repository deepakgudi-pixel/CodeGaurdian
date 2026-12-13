import { execFileSync } from 'node:child_process';

// Git's index is the commit candidate. Read its object IDs directly so unstaged
// edits, deletions, smudge filters and symlinks cannot change review input.
export function stagedWorkspace(repo) {
  const entries = new Map();
  for (const record of repo.git('ls-files', '--stage', '-z').split('\0')) {
    if (!record) continue;
    const tab = record.indexOf('\t');
    const [mode, oid, stage] = record.slice(0, tab).split(' ');
    if (stage !== '0') throw Error('Resolve index conflicts before reviewing staged files');
    if (mode === '100644' || mode === '100755') entries.set(record.slice(tab + 1), oid);
  }
  const changes = repo.git('diff', '--cached', '--no-renames', '--name-only', '-z', '--')
    .split('\0').filter(Boolean);
  const sizes = new Map();
  const ids = [...new Set(entries.values())];
  if (ids.length) {
    const lines = execFileSync('git', ['cat-file', '--batch-check=%(objecttype) %(objectsize)'], {
      cwd:repo.root, input:ids.join('\n')+'\n', encoding:'utf8', maxBuffer:32<<20
    }).trimEnd().split('\n');
    ids.forEach((oid,i)=>{
      const match = /^blob (\d+)$/.exec(lines[i]);
      if (!match) throw Error('Staged object unavailable');
      sizes.set(oid, Number(match[1]));
    });
  }
  let cachedId, cachedText;
  function readBlob(file, limit) {
    const oid = entries.get(file);
    if (!oid || sizes.get(oid) > limit) throw Error('Unsupported size or file type');
    if (oid === cachedId) return cachedText;
    const bytes = execFileSync('git', ['cat-file','blob',oid],{cwd:repo.root,maxBuffer:limit+1});
    if (bytes.includes(0)) throw Error('Binary file');
    const text = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
    cachedId = oid;
    cachedText = text;
    return text;
  }
  return {...repo, changes, files:()=>[...entries.keys()], has:file=>entries.has(file),
    read:file=>readBlob(file,524288),
    readForReview:file=>readBlob(file,repo.lockFile(file)?8388608:524288)};
}
