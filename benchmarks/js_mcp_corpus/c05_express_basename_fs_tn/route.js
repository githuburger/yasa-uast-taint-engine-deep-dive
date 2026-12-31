const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();

app.get('/api/manual', (req, res) => {
  const cleanName = path.basename(req.query.name);
  const fullPath = path.join('/var/app/manuals', cleanName);
  const content = fs.readFileSync(fullPath, 'utf8');
  res.end(content);
});
module.exports = app;
