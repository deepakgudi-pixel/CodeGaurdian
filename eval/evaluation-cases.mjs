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
    py: ['K = V', 'K: str = V', 'config.K = V', 'config = {"K": V}', 'config["K"] = V', 'def load(K=V):\n    return K'],
    go: ['var K = V', 'const K string = V', 'func load() { config.K = V }',
      'var config = Settings{K: V}', 'var config = map[string]string{"K": V}', 'func load() string { K := V; return K }']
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
      const render = (name, value) => (ext === 'go' ? 'package demo\n' : '') +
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
  for (const ext of ['js','ts','py']) {
    const py = ext === 'py';
    const calls = py ? ['open','io.open','os.open'] : ['fs.readFile','fs.readFileSync','fs.open'];
    const sources = py ? ['request.args["name"]','request.form["name"]','request.GET["name"]','request.cookies["name"]']
      : ['req.query.name','request.body.name','req.params.name','request.headers.name'];
    for (const call of calls) {
      for (const [j, input] of sources.entries()) {
        for (const alias of [true,false]) {
          const render = source => {
            const decl = py ? 'name = ' : ext === 'ts' ? 'const name: string = ' : 'const name = ';
            const arg = alias ? 'name' : source;
            const flags = call === 'os.open' ? ', os.O_RDONLY' : call === 'fs.open' ? ', "r", done' :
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
  // Go path traversal pairs (sanitized filepath.Base / filepath.Rel vs raw request input)
  for (const fn of ['os.Open', 'os.ReadFile', 'os.Create']) {
    for (const [j, src] of ['r.URL.Query().Get("f")', 'r.FormValue("f")', 'r.PathValue("f")'].entries()) {
      pair('go', 'paths', fn + '-' + j,
        `package p\nimport ("net/http"; "os"; "path/filepath")\nfunc h(r *http.Request) { p := filepath.Base(${src}); _, _ = ${fn}(filepath.Join("/srv", p)) }`,
        `package p\nimport ("net/http"; "os")\nfunc h(r *http.Request) { _, _ = ${fn}(${src}) }`);
    }
  }
  // Multi-language command, deserialization, and SQL injection pairs
  for (const ext of ['js', 'ts']) {
    const header = ext === 'ts' ? 'import * as cp from "child_process";\nfunction run(req: any) {\n' : 'const cp = require("child_process");\nfunction run(req) {\n';
    pair(ext, 'injection', 'cp-exec',
      `${header}  cp.execFileSync("git", ["status"]);\n}`,
      `${header}  cp.exec("ls " + req.query.dir);\n}`);
    pair(ext, 'injection', 'sqli',
      `${header}  db.query("SELECT * FROM users WHERE id = ?", [req.query.id]);\n}`,
      `${header}  const q = "SELECT * FROM users WHERE name = \x27" + req.query.name + "\x27"; db.query(q);\n}`);
  }
  for (const [id, safe, warn] of [
    ['py-yaml', 'import yaml\ndef load_cfg(data):\n    return yaml.load(data, yaml.SafeLoader)', 'from yaml import unsafe_load\ndef load_cfg(data):\n    return unsafe_load(data)'],
    ['py-sub', 'from subprocess import run\ndef run_safe(cmd):\n    return run(["ls", cmd])', 'from subprocess import Popen\ndef run_bad(request):\n    return Popen(request.GET["cmd"], shell=True)'],
    ['py-sqli', 'def q_ok(cur, u):\n    query = "SELECT * FROM t" % ()\n    cur.execute(query)', 'def q_bad(cur, request):\n    tmpl = "SELECT * FROM t WHERE a = %s"\n    cur.execute(tmpl % request.GET["a"])']
  ]) {
    pair('py', 'injection', id, safe, warn);
  }
  pair('go', 'injection', 'go-exec',
    'package p\nimport ("os/exec"; "net/http")\nfunc h(r *http.Request) { _ = exec.Command("ls", r.URL.Query().Get("f")) }',
    'package p\nimport (osexec "os/exec"; "net/http")\nfunc h(r *http.Request) { _ = osexec.Command("sh", "-c", r.URL.Query().Get("c")) }');
  pair('go', 'injection', 'go-sql',
    'package p\nimport ("database/sql"; "net/http")\nfunc h(db *sql.DB, r *http.Request) { _, _ = db.Query("SELECT id FROM t WHERE k = $1", r.FormValue("k")) }',
    'package p\nimport ("database/sql"; "fmt"; "net/http")\nfunc h(db *sql.DB, r *http.Request) { _, _ = db.Query(fmt.Sprintf("SELECT id FROM t WHERE k = %s", r.FormValue("k"))) }');
  return cases;
}
