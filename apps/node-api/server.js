const http = require('http');
const os = require('os');
const fs = require('fs');
const crypto = require('crypto');

const PORT = process.env.PORT || 8080;
const VERSION = process.env.VERSION || '1.0.0';
const APP_NAME = process.env.APP_NAME || 'ckad-app';
const ENVIRONMENT = process.env.ENVIRONMENT || 'development';
const DB_HOST = process.env.DB_HOST || 'localhost';
const CACHE_ENABLED = process.env.CACHE_ENABLED === 'true';

// Application state
let requestCount = 0;
let errorCount = 0;
let isHealthy = true;
let isReady = true;
let startTime = Date.now();

// Simulated database
const database = new Map();
const cache = new Map();
const logs = [];

// Initialize with sample data
for (let i = 1; i <= 10; i++) {
  database.set(`user-${i}`, {
    id: `user-${i}`,
    name: `User ${i}`,
    email: `user${i}@example.com`,
    created: new Date().toISOString()
  });
}

// Logging function
function log(level, message, meta = {}) {
  const logEntry = {
    timestamp: new Date().toISOString(),
    level,
    message,
    hostname: os.hostname(),
    pid: process.pid,
    ...meta
  };
  logs.push(logEntry);
  if (logs.length > 100) logs.shift(); // Keep last 100 logs
  console.log(JSON.stringify(logEntry));
}

const server = http.createServer((req, res) => {
  requestCount++;
  const startTime = Date.now();
  log('info', `${req.method} ${req.url}`, { method: req.method, url: req.url });
  
  // Health check endpoint (liveness)
  if (req.url === '/health') {
    const healthStatus = {
      status: isHealthy ? 'healthy' : 'unhealthy',
      timestamp: new Date().toISOString(),
      uptime: process.uptime(),
      memory: process.memoryUsage().heapUsed,
      checks: {
        database: database.size > 0,
        memory: process.memoryUsage().heapUsed < 500 * 1024 * 1024
      }
    };
    res.writeHead(isHealthy ? 200 : 503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(healthStatus));
    return;
  }
  
  // Readiness check endpoint
  if (req.url === '/ready') {
    const readyStatus = {
      status: isReady ? 'ready' : 'not ready',
      timestamp: new Date().toISOString(),
      dependencies: {
        database: database.size > 0,
        cache: CACHE_ENABLED ? cache.size >= 0 : true
      }
    };
    res.writeHead(isReady ? 200 : 503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(readyStatus));
    return;
  }
  
  // Toggle health endpoint
  if (req.url === '/toggle-health') {
    isHealthy = !isHealthy;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ health: isHealthy ? 'enabled' : 'disabled' }));
    return;
  }
  
  // Toggle readiness endpoint
  if (req.url === '/toggle-ready') {
    isReady = !isReady;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ readiness: isReady ? 'enabled' : 'disabled' }));
    return;
  }
  
  // Metrics endpoint (Prometheus-style)
  if (req.url === '/metrics') {
    const memUsage = process.memoryUsage();
    const metrics = {
      app: {
        name: APP_NAME,
        version: VERSION,
        environment: ENVIRONMENT,
        hostname: os.hostname(),
        pid: process.pid
      },
      runtime: {
        uptime_seconds: Math.floor(process.uptime()),
        start_time: new Date(startTime).toISOString(),
        node_version: process.version
      },
      requests: {
        total: requestCount,
        errors: errorCount,
        success_rate: requestCount > 0 ? ((requestCount - errorCount) / requestCount * 100).toFixed(2) + '%' : '100%'
      },
      memory: {
        rss_bytes: memUsage.rss,
        rss_mb: Math.round(memUsage.rss / 1024 / 1024),
        heap_used_bytes: memUsage.heapUsed,
        heap_used_mb: Math.round(memUsage.heapUsed / 1024 / 1024),
        heap_total_bytes: memUsage.heapTotal,
        heap_total_mb: Math.round(memUsage.heapTotal / 1024 / 1024),
        external_bytes: memUsage.external
      },
      cpu: {
        load_average: os.loadavg(),
        cores: os.cpus().length
      },
      database: {
        records: database.size,
        cache_size: cache.size,
        cache_enabled: CACHE_ENABLED
      }
    };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(metrics, null, 2));
    return;
  }
  
  // API: Get all users
  if (req.url === '/api/users' && req.method === 'GET') {
    const users = Array.from(database.values());
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ count: users.length, users }));
    return;
  }
  
  // API: Get user by ID
  if (req.url.startsWith('/api/users/') && req.method === 'GET') {
    const userId = req.url.split('/')[3];
    
    // Check cache first
    if (CACHE_ENABLED && cache.has(userId)) {
      log('info', 'Cache hit', { userId });
      res.writeHead(200, { 'Content-Type': 'application/json', 'X-Cache': 'HIT' });
      res.end(JSON.stringify(cache.get(userId)));
      return;
    }
    
    const user = database.get(userId);
    if (user) {
      if (CACHE_ENABLED) cache.set(userId, user);
      res.writeHead(200, { 'Content-Type': 'application/json', 'X-Cache': 'MISS' });
      res.end(JSON.stringify(user));
    } else {
      errorCount++;
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'User not found' }));
    }
    return;
  }
  
  // API: Create user
  if (req.url === '/api/users' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      try {
        const userData = JSON.parse(body);
        const userId = `user-${crypto.randomBytes(4).toString('hex')}`;
        const user = {
          id: userId,
          name: userData.name || 'Unknown',
          email: userData.email || 'unknown@example.com',
          created: new Date().toISOString()
        };
        database.set(userId, user);
        log('info', 'User created', { userId });
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(user));
      } catch (err) {
        errorCount++;
        log('error', 'Failed to create user', { error: err.message });
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }
  
  // API: Delete user
  if (req.url.startsWith('/api/users/') && req.method === 'DELETE') {
    const userId = req.url.split('/')[3];
    if (database.delete(userId)) {
      cache.delete(userId);
      log('info', 'User deleted', { userId });
      res.writeHead(204);
      res.end();
    } else {
      errorCount++;
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'User not found' }));
    }
    return;
  }
  
  // Logs endpoint
  if (req.url === '/logs') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ count: logs.length, logs: logs.slice(-50) }));
    return;
  }
  
  // Config endpoint
  if (req.url === '/config') {
    const config = {
      app_name: APP_NAME,
      version: VERSION,
      environment: ENVIRONMENT,
      port: PORT,
      db_host: DB_HOST,
      cache_enabled: CACHE_ENABLED,
      node_env: process.env.NODE_ENV || 'development'
    };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(config, null, 2));
    return;
  }
  
  // Simulate slow endpoint
  if (req.url === '/slow') {
    setTimeout(() => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ message: 'Slow response after 3 seconds' }));
    }, 3000);
    return;
  }
  
  // Simulate error
  if (req.url === '/error') {
    errorCount++;
    log('error', 'Simulated error endpoint called');
    res.writeHead(500, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Internal Server Error', message: 'Simulated error for testing' }));
    return;
  }
  
  // Simulate memory leak (for testing)
  if (req.url === '/leak') {
    const leak = [];
    for (let i = 0; i < 100000; i++) {
      leak.push(new Array(1000).fill('x'));
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ message: 'Memory allocated', size: leak.length }));
    return;
  }
  
  // Root endpoint
  if (req.url === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>CKAD Practice App</title>
        <style>
          body { font-family: Arial, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
          h1 { color: #FF9900; }
          .info { background: #f4f4f4; padding: 15px; border-radius: 5px; margin: 10px 0; }
          .endpoint { background: #e8f4f8; padding: 10px; margin: 5px 0; border-left: 4px solid #0073bb; }
          code { background: #333; color: #fff; padding: 2px 6px; border-radius: 3px; }
        </style>
      </head>
      <body>
        <h1>🚀 CKAD Practice Application</h1>
        <div class="info">
          <strong>Hostname:</strong> ${os.hostname()}<br>
          <strong>Version:</strong> ${VERSION}<br>
          <strong>Requests:</strong> ${requestCount}<br>
          <strong>Uptime:</strong> ${Math.round(process.uptime())}s
        </div>
        
        <h2>Available Endpoints:</h2>
        <h2>Health & Monitoring:</h2>
        <div class="endpoint"><code>GET /</code> - This page</div>
        <div class="endpoint"><code>GET /health</code> - Health check (liveness probe)</div>
        <div class="endpoint"><code>GET /ready</code> - Readiness check (readiness probe)</div>
        <div class="endpoint"><code>GET /metrics</code> - Application metrics (Prometheus-style)</div>
        <div class="endpoint"><code>GET /logs</code> - Application logs (last 50)</div>
        <div class="endpoint"><code>GET /config</code> - Application configuration</div>
        
        <h2>API Endpoints:</h2>
        <div class="endpoint"><code>GET /api/users</code> - List all users</div>
        <div class="endpoint"><code>GET /api/users/:id</code> - Get user by ID</div>
        <div class="endpoint"><code>POST /api/users</code> - Create new user</div>
        <div class="endpoint"><code>DELETE /api/users/:id</code> - Delete user</div>
        
        <h2>Testing & Control:</h2>
        <div class="endpoint"><code>GET /toggle-health</code> - Toggle health status</div>
        <div class="endpoint"><code>GET /toggle-ready</code> - Toggle readiness status</div>
        <div class="endpoint"><code>GET /slow</code> - Slow endpoint (3s delay)</div>
        <div class="endpoint"><code>GET /error</code> - Simulate 500 error</div>
        <div class="endpoint"><code>GET /leak</code> - Simulate memory leak</div>
        
        <p><em>Perfect for CKAD labs: probes, services, deployments, and more!</em></p>
      </body>
      </html>
    `);
    return;
  }
  
  // 404 for unknown routes
  errorCount++;
  log('warn', '404 Not Found', { url: req.url });
  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not Found', path: req.url }));
  
  // Log request duration
  const duration = Date.now() - startTime;
  log('info', 'Request completed', { duration: `${duration}ms`, status: res.statusCode });
});

// Graceful shutdown
process.on('SIGTERM', () => {
  log('info', 'SIGTERM received, shutting down gracefully');
  server.close(() => {
    log('info', 'Server closed');
    process.exit(0);
  });
});

process.on('SIGINT', () => {
  log('info', 'SIGINT received, shutting down gracefully');
  server.close(() => {
    log('info', 'Server closed');
    process.exit(0);
  });
});

server.listen(PORT, () => {
  console.log(`CKAD Practice App v${VERSION} listening on port ${PORT}`);
  console.log(`Hostname: ${os.hostname()}`);
  console.log(`Ready for CKAD exercises!`);
});
