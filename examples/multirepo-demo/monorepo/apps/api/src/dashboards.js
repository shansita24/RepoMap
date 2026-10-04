const router = require('express').Router();
const fetch = require('node-fetch');

router.post('/guest-token', async (req, res) => {
  const r = await fetch(process.env.SUPERSET_URL + '/api/v1/security/guest_token/', {
    method: 'POST',
    body: JSON.stringify({ user: req.user }),
  });
  res.json(await r.json());
});

module.exports = router;
