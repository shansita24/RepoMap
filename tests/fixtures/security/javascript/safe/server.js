const express = require("express");
const app = express();

app.get("/users/:id", (req, res) => {
  const id = parseInt(req.params.id, 10);             // cast
  db.query("SELECT * FROM users WHERE id = ?", [id],  // parameterised
    (e, rows) => res.json(rows));
});

module.exports = app;
