const express = require('express');
const axios = require('axios');
const app = express();

function selectEndpoint(rawUrl) {
  return String(rawUrl).trim();
}

app.post('/api/webhook-check', async (req, res) => {
  const { callbackUrl } = req.body;
  const target = selectEndpoint(callbackUrl);
  const resp = await axios.get(target);
  res.end(String(resp.status));
});
module.exports = app;
