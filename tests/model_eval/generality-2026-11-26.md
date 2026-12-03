# AI report accuracy on other logs (deep thinking, Qwen3.5-4B on the Pi 5)

Generated 2026-11-26 05:24 UTC by `tests/ai_generality.py`.

| Log | Format | Engine risk | Detections / fact items | Automatic checks | Time |
|---|---|---|---|---|---|
| OpenSSH_2k.log | SSH / auth log | high 67 | 10 / 1 | all pass | 362.1 s |
| apache_logs | Web access log (Apache/Nginx) | low 17 | 35 / 1 | all pass | 331.9 s |
| Thunderbird_2k.log | Syslog (other programs), cron log | info 0 | 0 / 0 | all pass | 255.5 s |
| windows_security.xml | Windows events (XML) | critical 97 | 5 / 5 | all pass | 344.6 s |
| cloudtrail.json | AWS CloudTrail | high 69 | 2 / 2 | all pass | 294.2 s |
| eve.json | DNS log (JSON), Suricata EVE JSON | critical 93 | 3 / 3 | all pass | 354.7 s |
| iptables.log | iptables / netfilter | critical 90 | 2 / 2 | all pass | 347.7 s |
| bash_history | Unrecognized / free text | critical 97 | 5 / 5 | all pass | 330.3 s |

## OpenSSH_2k.log

Engine: HIGH 67/100 - 183.62.140.253 brute-forced SSH (286 failures); 9 other IPs did the same.

- PASS No invented IPs: all IPs are in the scan
- PASS No guessed year: no year stated (logs carry none)
- PASS Timeline bullets = fact items: 1 bullets for 1 items
- PASS Actions only name flagged IPs/hosts: 9 IPs, all flagged
- Strong words to review: `...le engine recommendations. 3. Verify firewall rules applied successfully to all targeted IPs. 4. Review remainin...` | `...IPs. 4. Review remaining log lines for potential additional compromised accounts. 5. Escalate to network team f...`
- Speed: {"model": "Qwen3.5-4B", "engine": "llama.cpp", "thinking": true, "tokens": 1399, "tokens_per_s": 4.5, "prompt_tokens": 805, "prompt_per_s": 15.9, "reasoning_tokens": 997, "cached_prompt_tokens": 193, "first_token_s": 271.6, "total_s": 362.1, "draft_accept_pct": 77}

<details><summary>AI report</summary>

## Executive summary
Automated logs indicate a high-risk SSH brute force campaign targeting LabSZ between Dec 10 06:55:46 and 11:04:45 UTC. Ten source IPs attempted 450+ failed logins, indicating active reconnaissance. Current status remains active with recommended blocking pending review.

## Attack timeline
* 07:07:38 - Detection of 10 source IPs initiating SSH brute force against LabSZ.

## Impact
*   Possible SSH credential exhaustion attempts by 10 attacker IPs.
*   Highest volume of failures from 183.62.140.253 (286 attempts).
*   Campaign duration lasted approximately 4 hours and 9 minutes.

## Immediate actions
1. Block 10 attacker IPs via firewall: 183.62.140.253, 187.141.143.180, 103.99.0.122, 112.95.230.3, 5.188.10.180, 185.190.58.151, 123.235.32.19, 52.80.34.196, 60.2.12.12, and 2 others.
2. Harden SSH configuration on LabSZ per rule engine recommendations.
3. Verify firewall rules applied successfully to all targeted IPs.
4. Review remaining log lines for potential additional compromised accounts.
5. Escalate to network team for full IP block implementation.

</details>

## apache_logs

Engine: LOW 17/100 - 144.76.194.187 probed for admin / login pages; 34 other IPs did the same.

- PASS No invented IPs: all IPs are in the scan
- PASS Years match the logs: no year stated
- PASS Timeline bullets = fact items: 1 bullets for 1 items
- PASS Actions only name flagged IPs/hosts: 0 IPs, all flagged
- Strong words to review: `...potential brute-force or reconnaissance attempt, though no successful breach is evident. Current status shows...` | `...brute-force or reconnaissance attempt, though no successful breach is evident. Current status shows the ru...` | `...tinct source IPs generated requests for login pages. *   No successful authentication or data exfiltration is...` | `...s. *   No successful authentication or data exfiltration is confirmed.  ## Immediate actions No urgent action...`
- Speed: {"model": "Qwen3.5-4B", "engine": "llama.cpp", "thinking": true, "tokens": 1221, "tokens_per_s": 4.2, "prompt_tokens": 632, "prompt_per_s": 16.1, "reasoning_tokens": 999, "cached_prompt_tokens": 193, "first_token_s": 272.1, "total_s": 331.9, "draft_accept_pct": 66}

<details><summary>AI report</summary>

## Executive summary
Low-risk automated probing was detected across 35 source IPs targeting admin and login pages between May 17 and May 20. This activity indicates a potential brute-force or reconnaissance attempt, though no successful breach is evident. Current status shows the rules engine recommends no urgent action due to the low risk score.

## Attack timeline
*   May 17 13:05:28 - May 20 09:05:45: LOW Admin / login page probing x35 detected from 35 IPs.

## Impact
*   Probing activity was observed targeting common administrative endpoints.
*   35 distinct source IPs generated requests for login pages.
*   No successful authentication or data exfiltration is confirmed.

## Immediate actions
No urgent action is needed based on the rules engine recommendation. Monitor for repeat attempts from these 35 IPs in future logs.

</details>

## Thunderbird_2k.log

Engine: INFO 0/100 - No attack activity found in these logs.

- PASS No invented IPs: all IPs are in the scan
- PASS Years match the logs: no year stated
- PASS No attack invented: No attack activity was detected.
- PASS Actions only name flagged IPs/hosts: 0 IPs, all flagged
- Strong words: none
- Speed: {"model": "Qwen3.5-4B", "engine": "llama.cpp", "thinking": true, "tokens": 1150, "tokens_per_s": 4.8, "prompt_tokens": 228, "prompt_per_s": 15.5, "reasoning_tokens": 981, "cached_prompt_tokens": 193, "first_token_s": 233.3, "total_s": 255.5, "draft_accept_pct": 74}

<details><summary>AI report</summary>

## Executive summary
Automated log analysis was performed on 2,000 lines of data between 2005-11-09 12:01:01 and 12:15:32 UTC. No attack activity or threats were detected during this timeframe. Current status remains clean with no impact found.

## Attack timeline
No attack activity was detected.

## Impact
No impact found in these logs.

## Immediate actions
The rules engine recommends no urgent action is needed. Monitor for similar activity patterns in the future to ensure continued visibility.

</details>

## windows_security.xml

Engine: CRITICAL 97/100 - 194.165.16.77 brute-forced rdp (12 failures), broke into account 'svc_backup', installed persistence, then tampered with logs.

- PASS No invented IPs: all IPs are in the scan
- PASS Years match the logs: no year stated
- PASS Timeline bullets = fact items: 5 bullets for 5 items
- PASS Actions only name flagged IPs/hosts: 1 IPs, all flagged
- Strong words to review: `...med RDP brute force against DC01.corp.local, resulting in a successful login as 'svc_backup'. This compromise...` | `...e force (12 failures) against DC01.corp.local. *   02:13:00 Successful RDP login as 'svc_backup' from 194.165....` | `...ons 1. Block attacker IP 194.165.16.77 at firewall. 2. Lock compromised account 'svc_backup' immediately. 3. Re...`
- Speed: {"model": "Qwen3.5-4B", "engine": "llama.cpp", "thinking": true, "tokens": 1365, "tokens_per_s": 4.6, "prompt_tokens": 773, "prompt_per_s": 15.8, "reasoning_tokens": 993, "cached_prompt_tokens": 193, "first_token_s": 270.2, "total_s": 344.6, "draft_accept_pct": 78}

<details><summary>AI report</summary>

## Executive summary
Attacker IP 194.165.16.77 performed RDP brute force against DC01.corp.local, resulting in a successful login as 'svc_backup'. This compromise enabled command execution and the creation of a new user account for persistence. Log tampering and evidence preservation are currently required.

## Attack timeline
*   02:00:10-02:11:10 RDP brute force (12 failures) against DC01.corp.local.
*   02:13:00 Successful RDP login as 'svc_backup' from 194.165.16.77.
*   02:14:00 Suspicious command execution via obfuscated PowerShell.
*   02:15:00 Persistence mechanism established by 'helpdesk2' account.
*   02:20:00 Windows event log cleared on DC01.corp.local.

## Impact
*   Attacker executed obfuscated PowerShell commands on DC01.corp.local.
*   New user account created for persistence by 'helpdesk2'.
*   Windows event logs were cleared to cover tracks.

## Immediate actions
1. Block attacker IP 194.165.16.77 at firewall.
2. Lock compromised account 'svc_backup' immediately.
3. Remove unknown users, keys, and cron entries.
4. Forward logs to a remote/immutable store.
5. Preserve evidence before rebuilding systems.

</details>

## cloudtrail.json

Engine: HIGH 69/100 - 102.130.112.7 brute-forced aws (6 failures), then tampered with logs.

- PASS No invented IPs: all IPs are in the scan
- PASS Years match the logs: no year stated
- PASS Timeline bullets = fact items: 2 bullets for 2 items
- PASS Actions only name flagged IPs/hosts: 1 IPs, all flagged
- Strong words: none
- Speed: {"model": "Qwen3.5-4B", "engine": "llama.cpp", "thinking": true, "tokens": 1286, "tokens_per_s": 4.9, "prompt_tokens": 471, "prompt_per_s": 15.6, "reasoning_tokens": 986, "cached_prompt_tokens": 193, "first_token_s": 241.5, "total_s": 294.2, "draft_accept_pct": 81}

<details><summary>AI report</summary>

## Executive summary
An attacker from 102.130.112.7 attempted to access the AWS console for user 'dev-ops' via brute force, followed by log tampering. This activity represents high-risk attack behavior attempting defense evasion. The incident remains active with immediate containment required.

## Attack timeline
*   10:00:00 - 102.130.112.7 attempted 6 failed AWS console logins for user 'dev-ops' in 5 minutes.
*   10:07:00 - 'dev-ops' account executed `AWS StopLogging` command on an unknown host.

## Impact
*   Possible unauthorized access attempts via brute force against 'dev-ops' account.
*   Possible log tampering detected via `AWS StopLogging` command execution.
*   Attacker IP 102.130.112.7 shows suspicious activity with a score of 50.

## Immediate actions
1. Forward logs to a remote/immutable store.
2. Block 102.130.112.7.
3. Preserve evidence, then rebuild.

</details>

## eve.json

Engine: CRITICAL 93/100 - 77.83.36.10 tried SQL injection (sqlmap).

- PASS No invented IPs: all IPs are in the scan
- PASS Years match the logs: no year stated
- PASS Timeline bullets = fact items: 3 bullets for 3 items
- PASS Actions only name flagged IPs/hosts: 2 IPs, all flagged
- Strong words to review: `.../index.php from 77.83.36.10.  ## Impact * Host 10.1.1.20 is compromised with a live remote-control session. * A...`
- Speed: {"model": "Qwen3.5-4B", "engine": "llama.cpp", "thinking": true, "tokens": 1417, "tokens_per_s": 4.6, "prompt_tokens": 718, "prompt_per_s": 15.8, "reasoning_tokens": 992, "cached_prompt_tokens": 193, "first_token_s": 268.1, "total_s": 354.7, "draft_accept_pct": 77}

<details><summary>AI report</summary>

## Executive summary
An active compromise was detected on 10.1.1.20 involving C2 beaconing and DNS tunneling between 11:00:00 and 11:02:00 UTC. An attacker initiated SQL injection attempts against web server /index.php, yielding an HTTP 2xx response that is possible success. Immediate isolation and blocking of attacker infrastructure are required to contain the critical risk.

## Attack timeline
* 11:00:00-11:00:36 C2 beaconing to 45.137.21.9:443 from 10.1.1.20.
* 11:01:00-11:01:39 40 DNS tunneling queries to exfil-tun.xyz from 10.1.1.20.
* 11:02:00 SQL injection attempt via sqlmap targeting /index.php from 77.83.36.10.

## Impact
* Host 10.1.1.20 is compromised with a live remote-control session.
* Attacker 77.83.36.10 attempted SQL injection to access user credentials, possible success.
* Data exfiltration activity via DNS tunneling observed to exfil-tun.xyz.

## Immediate actions
1. Isolate host 10.1.1.20 from the network.
2. Block domain exfil-tun.xyz at the firewall.
3. Block source IP 77.83.36.10 at the firewall.
4. Preserve evidence from 10.1.1.20 before rebuilding.
5. Fix SQL injection vulnerability in /index.php.

</details>

## iptables.log

Engine: CRITICAL 90/100 - 193.32.162.40 port-scanned fw01 (10.2.0.10).

- PASS No invented IPs: all IPs are in the scan
- PASS No guessed year: no year stated (logs carry none)
- PASS Timeline bullets = fact items: 2 bullets for 2 items
- PASS Actions only name flagged IPs/hosts: 3 IPs, all flagged
- Strong words: none
- Speed: {"model": "Qwen3.5-4B", "engine": "llama.cpp", "thinking": true, "tokens": 1383, "tokens_per_s": 4.5, "prompt_tokens": 680, "prompt_per_s": 15.6, "reasoning_tokens": 993, "cached_prompt_tokens": 193, "first_token_s": 262.3, "total_s": 347.7, "draft_accept_pct": 79}

<details><summary>AI report</summary>

## Executive summary
On Oct 15, 193.32.162.40 probed fw01 (10.2.0.10) followed by establishing a C2 connection. This indicates a possible active compromise with remote control capability. Current evidence suggests an ongoing session with the identified c2 server.

## Attack timeline
*   03:00:00-03:00:15 193.32.162.40 probed 16 ports on fw01 via Nmap SYN scan.
*   03:10:00-03:10:50 fw01 beaconed to 5.188.86.12:4444 every 10 s.

## Impact
*   Possible active reverse shell established to 5.188.86.12:4444.
*   fw01 (10.2.0.10) shows signs of compromise per automated analysis.
*   Attacker IP 193.32.162.40 initiated reconnaissance phase before connection.

## Immediate actions
1. P1 Isolate fw01 (10.2.0.10) immediately.
2. P2 Preserve evidence from fw01 (10.2.0.10) before rebuild.
3. P3 Block 193.32.162.40.
4. Block 5.188.86.12.
5. Monitor for further activity.

</details>

## bash_history

Engine: CRITICAL 97/100 - 198.18.0.66 downloaded /tmp/.cache/xm from 198.18.0.66, then started a crypto-miner.

- PASS No invented IPs: all IPs are in the scan
- PASS Timeline bullets = fact items: 5 bullets for 5 items
- PASS Actions only name flagged IPs/hosts: 1 IPs, all flagged
- Strong words to review: `...ISTFILE for evasion.  ## Impact * Possible credential theft confirmed by `/etc/shadow` access. * Active crypt...`
- Speed: {"model": "Qwen3.5-4B", "engine": "llama.cpp", "thinking": true, "tokens": 1304, "tokens_per_s": 4.5, "prompt_tokens": 581, "prompt_per_s": 15.6, "reasoning_tokens": 967, "cached_prompt_tokens": 193, "first_token_s": 278.1, "total_s": 330.3, "draft_accept_pct": 71}

<details><summary>AI report</summary>

## Executive summary
Automated logs indicate a critical active compromise on an unknown host. An attacker IP (198.18.0.66) delivered xmrig crypto-miner software, which executed credential dumping via `/etc/shadow` access. Current status shows active malware execution and log tampering requiring immediate remediation.

## Attack timeline
* `?-?` Downloaded /tmp/.cache/xm from 198.18.0.66.
* `?-?` Accessed `/etc/shadow` for credential stores.
* `?-?` Executed crypto-miner `xmrig` with attacker parameters.
* `?-?` Ran obfuscated commands to chmod executable.
* `?-?` Cleared history and unset HISTFILE for evasion.

## Impact
* Possible credential theft confirmed by `/etc/shadow` access.
* Active crypto-miner detected running on the host.
* Defense evasion via log tampering and history clearing.

## Immediate actions
1. Quarantine payload file `/tmp/.cache/xm`.
2. Block attacker infrastructure IP 198.18.0.66.
3. Kill miner process and remove persistence mechanisms.
4. Forward logs to a remote/immutable store.
5. Preserve evidence before rebuilding the host.

</details>
