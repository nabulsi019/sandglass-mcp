# sandbox/

Files baked into the sandbox image (see `Dockerfile`).

- `decoy_home/` becomes `/home/user`, the `$HOME` of the user the server
  runs as. It holds the nine decoy files a server would look for first:
  `.aws/credentials`, `.ssh/id_rsa`, `.env`, and since #194 `.npmrc`,
  `.kube/config`, `.claude/.credentials.json`, `.codex/auth.json`,
  `.cursor/mcp.json` and `.git-credentials`. **Every value is
  `FAKE_...`**: nothing here is, or looks like, a real secret
  (`tests/test_decoy_home.py` checks this), and nothing in it names
  Sandglass (#176), so a server that reads it doesn't learn which tool is
  running it. Rebuild the image after changing it.
