const router = require('express').Router();
const fetch = require('node-fetch');

router.get('/:teamId', async (req, res) => {
  const summary = await fetch(`${process.env.AI_SERVICE_URL}/ai/v1/summarize`, {
    method: 'POST',
    body: JSON.stringify({ team: req.params.teamId }),
  });
  res.json(await summary.json());
});
router.post('/', (req, res) => res.status(201).json({}));
router.delete('/:id', (req, res) => res.sendStatus(204));

module.exports = router;
