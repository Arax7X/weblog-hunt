# weblog-hunt

Find attack attempts in web server access logs, and show which ones got an answer.

**Why:** Every public server gets attacked; what matters is which attempts were answered.

## Install

```sh
pip install git+https://github.com/Arax7X/weblog-hunt
```

## Use

```sh
weblog-hunt /var/log/nginx/access.log*
weblog-hunt examples/access.log --json
```

For a scheduled job, `--answered-only` exits with 1 only when something got an answer.

`--addresses` prints just the attacking addresses, to feed a block list. Check them before blocking: your own scanner or a shared office address can be among them.

## What it does

Reads common and combined log format, gzip too. Reports SQL injection, path traversal, script and command injection, probes for secret files, requests for the cloud metadata address, Log4Shell, scanners and password guessing. A login that succeeds after many failed ones counts as answered, and `--ignore` leaves out your own addresses. `ANSWERED` means the server replied with success, so look at those first.

## Licence

MIT
