const express = require('express');
const fs = require('fs');
const app = express();

app.get('/api/preview', (req, res) => {
  const targetDoc = req.query.docPath;
  function loadCapturedDoc(done) {
    fs.readFile(targetDoc, 'utf8', done);
  }
  loadCapturedDoc((_err, text) => res.end(text));
});
module.exports = app;
