const express = require('express');
const child_process = require('child_process');
const { formatTaskCommand } = require('./helper');
const app = express();

app.get('/api/unit', (req, res) => {
  const unit = req.query.unit;
  const cmd = formatTaskCommand(unit);
  child_process.exec(cmd, (_err, out) => res.end(out));
});
module.exports = app;
