const child_process = require('child_process');

function runOverwritten(req, res) {
  let cmd = req.query.rawInput;
  if (false) {
    child_process.exec(cmd);
  }
  cmd = 'uptime';
  child_process.exec(cmd);
  res.end('safe');
}
module.exports = { runOverwritten };
