# logsentry

Point it at your SSH and web server logs and it tells you **who is attacking you, and whether they got in**. Pure Python, no dependencies.

## Install

```bash
pip install git+https://github.com/slimecoding2025/logsentry
```

## Use

```bash
sudo logsentry /var/log/auth.log /var/log/nginx/access.log
logsentry sample/auth.log sample/access.log --year 2026     # try it on the sample data
logsentry access.log.2.gz --format html -o report.html
journalctl -u ssh -o short-iso | logsentry -
logsentry auth.log --block                                  # firewall commands to review
```

Exit code: `0` nothing found, `1` alerts, `2` error.

## Detections

| Alert | Severity | Trigger |
| --- | --- | --- |
| login-after-brute-force | critical | A successful SSH login right after repeated failures |
| ssh-brute-force | high | 5 failures from one address within 5 minutes |
| password-spraying | medium | One address trying 5 or more user names |
| sql-injection, path-traversal | high | Known patterns in the request |
| xss, sensitive-file | medium | Known patterns in the request |
| scanner-tool | medium | sqlmap, nikto, gobuster and others in the user agent |
| directory-scan | medium | 20 missing pages within 5 minutes |

`--block` only **prints** commands, for public addresses with high or critical alerts. Nothing is executed.

## Limits

* Signature and threshold based: a slow or novel attack can pass unnoticed.
* Reads OpenSSH lines and the Common / Combined access log formats.
* Behind a proxy, log the real client address or every alert will point at the proxy.
* The files are read into memory: split very large logs.

The files in `sample/` are invented data.

## Test

```bash
python -m unittest discover -s tests
```
