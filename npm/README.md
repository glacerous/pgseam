# pgseam

Thin Node.js wrapper for [`glacerous/pgseam`](https://github.com/glacerous/pgseam). On first run it downloads the matching prebuilt Go binary from GitHub Releases, verifies its SHA256 against `checksums.txt`, caches it under `~/.cache/pgseam/`, and forwards all arguments.

```bash
npx pgseam run --profile supavisor --shuffle-backends -- npm test
```

Full documentation: https://github.com/glacerous/pgseam
