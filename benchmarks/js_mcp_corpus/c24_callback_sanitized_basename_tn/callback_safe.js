const fs = require('fs');
const path = require('path');

function applySanitizer(rawValue, next) {
  const safeFile = path.basename(rawValue);
  return next(path.join('/srv/public', safeFile));
}

function readPublicDoc(req, res) {
  const data = applySanitizer(req.query.doc, (resolved) => fs.readFileSync(resolved, 'utf8'));
  res.end(data);
}
module.exports = { readPublicDoc };
