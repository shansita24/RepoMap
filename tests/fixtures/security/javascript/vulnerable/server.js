const express = require("express");
const cp = require("child_process");
const app = express();

app.get("/users/:id", (req, res) => {
  const id = req.params.id;
  const q = "SELECT * FROM users WHERE id = " + id;   // SQLi
  db.query(q, (e, rows) => res.json(rows));
});

app.get("/ping", (req, res) => {
  const host = req.query.host;
  cp.exec("ping -c1 " + host);                        // command injection
  res.send("ok");
});

module.exports = app;
