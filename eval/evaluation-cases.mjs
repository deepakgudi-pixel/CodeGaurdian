// Synthetic coverage matrix. Each pair changes one policy decision. Never execute the snippets.
export function syntheticCases() {
  const cases = [];
  function pair(ext, check, family, safe, warn) {
    const file = 'case.' + ext;
    for (const expected of [false, true]) {
      cases.push({ id: [ext,check,family,expected ? 'warn' : 'safe'].join('/'),
        file, check, expected, files: { [file]: expected ? warn : safe } });
    }
  }
  const contexts = {
    js: ['const K = V;', 'let K = V;', 'config.K = V;', 'const config = { K: V };',
      'config["K"] = V;', 'function load(K = V) { return K; }'],
    ts: ['const K: string = V;', 'let K: string = V;', 'config.K = V as string;',
      'const config = { K: V } as const;', 'config["K"] = V as string;', 'function load(K: string = V) { return K; }'],
  };
  const urls = [
    ['https://example.invalid', 'http://example.invalid'],
    ['http://localhost:3000/api', 'http://localhost.example.invalid/api'],
    ['http://127.0.0.1/', 'http://127.0.0.1.example.invalid/'],
    ['http://[::1]:8080', 'http://example.invalid:8080'],
    ['http://www.w3.org/2000/svg', 'http://example.invalid/2000/svg'],
    ['HTTPS://example.invalid/a?x=1', 'HTTP://example.invalid/a?x=1']
  ];
  for (const [ext, templates] of Object.entries(contexts)) {
    for (const [i, template] of templates.entries()) {
      const render = (name, value) =>
        template.replaceAll('K', name).replace('V', JSON.stringify(value));
      for (const [j, [safe, warn]] of urls.entries()) {
        pair(ext, 'network', i + '-' + j, render('endpoint', safe), render('endpoint', warn));
      }
      // A field containing a credential label or lookup key is distinct from the credential.
      for (const key of ['password','passwd','token','apiKey','api_key','secret']) {
        pair(ext, 'secrets', i + '-' + key, render(key + 'Label', 'Demo label'), render(key, 'synthetic-only'));
      }
    }
  }
  const sinks = ['el.innerHTML = V;', 'el.outerHTML = V;', "el['innerHTML'] = V;", 'el.innerHTML += V;',
    "el.insertAdjacentHTML('beforeend', V);", 'document.write(V);', 'window.document.writeln(V);',
    'document.write("prefix", V);', 'el.setHTMLUnsafe(V);', 'range.createContextualFragment(V);',
    'el.replaceWithHTMLUnsafe(V);', 'el.appendHTMLUnsafe(V);'];
  const values = [
    ['""','input'], ['"<b>Welcome</b>"','request.query.name'], ['("text")','(input)'],
    ['"a" + "b"','"a" + input'], ['true','render()'], ['42','location.hash'],
    ['ready ? "Y" : "N"', 'ready ? "Y" : input'], ['`<p>Title</p>`','`<p>${input}</p>`']
  ];
  for (const ext of ['js','ts']) {
    for (const [i, sink] of sinks.entries()) {
      const render = value => ext === 'js' ? sink.replace('V', value)
        : 'function show(input: string) { ' + sink.replace('V', value) + ' }';
      for (const [j, [safe, warn]] of values.entries()) {
        pair(ext, 'xss', i + '-' + j, render(safe), render(warn));
      }
    }
  }
  for (const ext of ['js','ts']) {
    const calls = ['fs.readFile','fs.readFileSync','fs.open'];
    const sources = ['req.query.name','request.body.name','req.params.name','request.headers.name'];
    for (const call of calls) {
      for (const [j, input] of sources.entries()) {
        for (const alias of [true,false]) {
          const render = source => {
            const decl = ext === 'ts' ? 'const name: string = ' : 'const name = ';
            const arg = alias ? 'name' : source;
            const flags = call === 'fs.open' ? ', "r", done' :
              call === 'fs.readFile' ? ', done' : '';
            const body = (alias ? decl + source + '\n' : '') + call + '(' + arg + flags + ')';
            return ext === 'ts' ? 'function read(request: Request, req: Request) {\n' + body + '\n}' : body;
          };
          // Distinct constant forms mirror each source's property without changing its trust.
          pair(ext, 'paths', [call,j,alias].join('-'), render('"' + input.split('.')[1].split('[')[0] + '.txt"'), render(input));
        }
      }
    }
  }
  for (const ext of ['js', 'ts']) {
    const header = ext === 'ts' ? 'import * as cp from "child_process";\nfunction run(req: any) {\n' : 'const cp = require("child_process");\nfunction run(req) {\n';
    pair(ext, 'injection', 'cp-exec',
      `${header}  cp.execFileSync("git", ["status"]);\n}`,
      `${header}  cp.exec("ls " + req.query.dir);\n}`);
    pair(ext, 'injection', 'sqli',
      `${header}  db.query("SELECT * FROM users WHERE id = ?", [req.query.id]);\n}`,
      `${header}  const q = "SELECT * FROM users WHERE name = \x27" + req.query.name + "\x27"; db.query(q);\n}`);
  }
  return cases;
}
