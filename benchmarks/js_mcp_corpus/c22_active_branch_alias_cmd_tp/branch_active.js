const child_process = require('child_process');

function runConditional(req, res) {
  const allowCustom = true;
  let cmd = 'echo ready';
  if (allowCustom) {
    cmd = 'diag ' + req.query.diagArg;
  }
  child_process.exec(cmd);
  res.end('done');
}
module.exports = { runConditional };
