const MAX = 1024 * 1024;

function bad(req) {
  let body = '';
  // ruleid: unbounded-request-body
  req.on('data', chunk => {
    body += chunk;
  });
}

function good(req, res) {
  let body = '';
  // ok: unbounded-request-body
  req.on('data', chunk => {
    body += chunk;
    if (Buffer.byteLength(body) > MAX) {
      res.writeHead(413);
      res.end();
      req.destroy();
    }
  });
}

function alsoGood(req, res) {
  const parts = [];
  let size = 0;
  // ok: unbounded-request-body
  req.on('data', chunk => {
    parts.push(chunk);
    if ((size += chunk.length) > MAX) {
      res.writeHead(413);
      res.end();
    }
  });
}
