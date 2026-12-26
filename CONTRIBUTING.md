# Contributing
Licensed GPL-3.0-or-later. Run `.venv/bin/pytest -q` before submitting. Add tests with fictional data.
Never commit reports, surveys, databases or real network details. No exploitation or credential attacks.

## Add your router

Copy a file in `routerscope/router/fingerprints/`. Set `path` (a page readable without
logging in), `require` (text proving it is the right page) and `[fields]`
(`model`, `hardware`, `firmware`; one regex group each). Test with a made-up or
scrubbed response. Never commit serial numbers, MAC addresses, Wi-Fi names or passwords.
