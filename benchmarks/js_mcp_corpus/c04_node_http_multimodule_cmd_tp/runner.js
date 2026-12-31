const child_process = require('child_process');
function dispatchJob(jobTag) {
  return child_process.execSync('run-worker --tag ' + jobTag);
}
module.exports = { dispatchJob };
