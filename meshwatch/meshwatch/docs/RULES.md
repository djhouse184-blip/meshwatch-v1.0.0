# Detection rules

| rule | severity | MITRE | trigger |
|------|----------|-------|---------|
| proc_reverse_shell | critical | T1059 | cmdline matches `/dev/tcp`, `nc -e`, `ncat -e`, `socat exec`, `pty.spawn`, `mkfifo`, `curl\|sh`, `base64\|sh`, `bash -i` |
| proc_deleted_binary | high | T1070.004 | `/proc/*/exe` ends with ` (deleted)` |
| proc_from_temp | high | T1036 | executable path under `/tmp/`, `/var/tmp/`, `/dev/shm/`, `%TEMP%` |
| proc_new | info | – | process key not in baseline (process key = exe path, or exe + script arg for interpreters) |
| listener_from_temp | high | T1571 | listening socket owned by binary from temp path |
| listener_new | medium | T1571 | new non-loopback listening socket after baseline |
| persistence_suspicious | critical | T1547 | autostart/cron/systemd/LaunchAgents/Run key/schtask value contains temp path or shell one-liner pattern |
| persistence_added | high | T1547 | new persistence key after baseline |
| file_new / file_modified / file_deleted | medium/low/info | T1105/T1565/T1070 | watched directory hash change |
| remote_new_endpoint | medium | T1041 | first-seen external TCP peer after baseline |

First scan records a baseline and still runs suspicious checks against existing state.