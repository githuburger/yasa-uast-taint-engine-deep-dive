const express = require('express');
const child_process = require('child_process');
const app = express();

app.get('/api/uptime', (req, res) => {
  const brief = req.query.mode === 'short';
  const staticCmd = brief ? 'uptime -s' : 'uptime';
  const out = child_process.execSync(staticCmd);
  res.end(out);
});
module.exports = app;
