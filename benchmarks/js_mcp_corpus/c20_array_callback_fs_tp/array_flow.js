const fs = require('fs');

function batchReadHandler(req, res) {
  const items = [req.query.entryPath];
  const chunks = [];
  items.forEach((itemPath) => {
    chunks.push(fs.readFileSync(itemPath, 'utf8'));
  });
  res.end(chunks.join('\n'));
}
module.exports = { batchReadHandler };
