const express = require('express');
const db = require('./db');
const app = express();
app.get('/item', (req, res) => {
  db.query('SELECT * FROM items WHERE id = ' + req.query.id, (e, rows) => res.json(rows));
});
