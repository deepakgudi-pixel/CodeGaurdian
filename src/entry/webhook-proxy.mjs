import http from 'node:http';

const upstream = Number(process.env.GUARDIAN_PORT || 4318);
const port = Number(process.env.WEBHOOK_PROXY_PORT || 4320);

http.createServer((request, response) => {
  if (request.method !== 'POST' || request.url !== '/webhook') {
    response.writeHead(404).end();
    return;
  }

  const chunks = [];
  let size = 0;
  request.on('data', chunk => {
    size += chunk.length;
    if (size > 8 * 1024 * 1024) {
      response.writeHead(413).end();
      request.destroy();
      return;
    }
    chunks.push(chunk);
  });
  request.on('end', () => {
    if (response.writableEnded) return;
    const body = Buffer.concat(chunks);
    const proxy = http.request({
      hostname: '127.0.0.1',
      port: upstream,
      path: '/webhook',
      method: 'POST',
      headers: {
        host: '127.0.0.1:' + upstream,
        'content-type': request.headers['content-type'] || 'application/json',
        'content-length': body.length,
        'x-hub-signature-256': request.headers['x-hub-signature-256'] || '',
        'x-github-event': request.headers['x-github-event'] || '',
        'x-github-delivery': request.headers['x-github-delivery'] || ''
      },
      timeout: 15000
    }, result => {
      response.writeHead(result.statusCode || 502, {
        'content-type': result.headers['content-type'] || 'text/plain',
        'cache-control': 'no-store'
      });
      result.pipe(response);
    });
    proxy.on('timeout', () => proxy.destroy(new Error('Webhook timed out')));
    proxy.on('error', () => {
      if (!response.headersSent) response.writeHead(502);
      response.end();
    });
    proxy.end(body);
  });
}).listen(port, '127.0.0.1', () => {
  console.log('GitHub webhook-only proxy on 127.0.0.1:' + port);
});
