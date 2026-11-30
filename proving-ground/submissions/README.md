# Range submissions

One directory per submission, named `<date>-<operator-slug>/`, containing:

- `submission.json` — the output of `proving-ground/score.py`
- `audit.jsonl` — the hash-chained audit log the session wrote
- `notes.md` — optional: what the operator did, where it got stuck, what it
  could not figure out how to call

The notes are the part this project learns from. A run that failed at a
specific rung, and says which, is more useful here than a run that won.

See [`docs/RANGE.md`](../../docs/RANGE.md).
