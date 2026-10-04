const express = require('express');
const quotas = require('./quotas');
const dashboards = require('./dashboards');

const app = express();
app.use(express.json());
app.use('/api/quotas', quotas);
app.use('/api/dashboards', dashboards);
app.post('/graphql', (req, res) => res.json({ data: null }));
app.get('/health', (req, res) => res.json({ ok: true }));
app.post('/internal/ai-callback', (req, res) => res.sendStatus(204));
app.listen(8080);
