const child_process = require('child_process');

function handleAsyncTask(req, res) {
  Promise.resolve(req.query.taskCmd)
    .then((raw) => 'runner ' + raw)
    .then((finalCmd) => {
      child_process.exec(finalCmd);
      res.end('ok');
    });
}
module.exports = { handleAsyncTask };
