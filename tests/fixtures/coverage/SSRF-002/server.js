const express = require('express');
const axios = require('axios');
const app = express();
app.get('/proxy', async (req, res) => {
  const r = await axios.get(req.query.target);
  res.send(r.data);
});
