const { dispatchJob } = require('./runner');
function handleHttp(req, res) {
  const headerTag = req.headers['x-worker-tag'];
  const buf = dispatchJob(headerTag);
  res.end(buf);
}
module.exports = { handleHttp };
