# Foundation-Sec-1.1-8B-Q4_K_M  (thinking=off)

## Summary: SOC lab incident

`366 s · {'model': 'Foundation-Sec-1.1-8B-Q4_K_M', 'engine': 'llama.cpp', 'thinking': False, 'tokens': 376, 'tokens_per_s': 1.8, 'prompt_tokens': 1308, 'prompt_per_s': 8.5, 'reasoning_tokens': 0, 'cached_prompt_tokens': 0, 'first_token_s': 153.8, 'total_s': 365.5}`

## Executive summary
A sophisticated attack was launched from IP 198.51.100.42 against web-srv-01, resulting in a successful compromise of the 'deploy' account, escalation to root, and exfiltration of malware /tmp/.x from 203.0.113.99. The attacker executed SQL injection attempts, port scanning, and SSH brute-forcing leading to a full system compromise.

## Attack timeline
- 10:04:00 Port scan initiated by 198.51.100.42 against web-srv-01.
- 10:06:01 Nikto vulnerability scan conducted by 198.51.100.42 on web-srv-01.
- 10:07:20 SQL injection attempts from 198.51.100.42 against web-server endpoints.
- 10:09:00 SSH brute force attack against 'deploy' account by 198.51.100.42.
- 10:11:24 Successful login as 'deploy' followed by root escalation and malware download.

## Impact
- System integrity compromised with unauthorized root access.
- Sensitive data potentially exfiltrated via C2 channel to 203.0.113.99.
- Web server vulnerabilities exposed leading to SQL injection success.

## Immediate actions
1. **P1 Block attacker 198.51.100.42** to prevent further interaction.
2. **P1 Lock the compromised account 'deploy'** to prevent unauthorized access.
3. **P1 Quarantine the payload /tmp/.x** to contain potential malware.
4. **P1 Block payload host 203.0.113.99** to sever C2 communications.
5. **P1 Isolate web-srv-01 (10.0.1.50)** immediately to halt lateral movement and data exfiltration.

## Question: was the SQL injection successful?

`345 s · {'model': 'Foundation-Sec-1.1-8B-Q4_K_M', 'engine': 'llama.cpp', 'thinking': False, 'tokens': 320, 'tokens_per_s': 1.6, 'prompt_tokens': 945, 'prompt_per_s': 6.5, 'reasoning_tokens': 0, 'cached_prompt_tokens': 1183, 'first_token_s': 145.3, 'total_s': 344.7}`

Yes, the SQL injection was successful. The logs indicate that 7 out of 8 attempts returned HTTP 500 responses, which suggests that the payloads reached the backend and likely caused errors due to the malicious SQL queries. This is a strong indication that the endpoint is vulnerable to SQL injection. Furthermore, one attempt returned an HTTP 200 response with a payload that resulted in the same body size as the error pages (`/login.php?user=deploy' OR '1'='1`), implying that the query was processed and potentially executed successfully, although it did not alter the expected output (same as error page). Therefore, based on the evidence provided, it is reasonable to conclude that SQL injection was successful.

```markdown
**Incident Report Summary**

**Attacker IP:** 198.51.100.42  
**Target Host:** web-srv-01 (10.0.1.50)  
**Compromised Account:** deploy  

**Actions Taken by Attacker:**
- Port scan of web-srv-01
- Ran Nikto vulnerability scan against web server
- Conducted SQL injection attempts against /login.php, /item.php and /search.php
- Performed SSH brute force against web-srv-01
- Successfully compromised 'deploy' account via brute force
- Escalated privileges to root
- Downloaded malware from 203.0.113.99 into /tmp/.x
- Established a C2 channel to 203.0.113.99:4444

**Recommended Actions:**
- Block attacker IP

## Summary: nginx incident (different log)

`365 s · {'model': 'Foundation-Sec-1.1-8B-Q4_K_M', 'engine': 'llama.cpp', 'thinking': False, 'tokens': 419, 'tokens_per_s': 1.8, 'prompt_tokens': 1084, 'prompt_per_s': 8.3, 'reasoning_tokens': 0, 'cached_prompt_tokens': 145, 'first_token_s': 130.0, 'total_s': 364.9}`

## Executive summary
A critical compromise was detected from IPs 91.240.118.5 and 185.220.101.9, attempting multiple exploits including XSS, LFI, Log4Shell, Shellshock, and web shell access. Sensitive data exposure to 103.77.40.2 indicates potential unauthorized access. Immediate action is required to mitigate the threat.

## Attack timeline
- 2022-10-12 08:00:00 - Gobuster scans from 45.155.205.0/24
- 09:00:01 - XSS attempt by 91.240.118.5
- 09:00:05 - LFI attempt by 91.240.118.5
- 09:00:09 - Log4Shell attempt by 91.240.118.5
- 09:00:12 - Shellshock attempt by 91.240.118.5
- 09:05:00 - Web shell access attempt by 185.220.101.9
- 09:10:00 - Sensitive file exposure to 103.77.40.2

## Impact
- Potential unauthorized access to sensitive files.
- Possible compromise of system integrity and confidentiality.

## Immediate actions
1. **P1** Immediately remove exposed secret files from the server and rotate all secrets (targeting IP 103.77.40.2).
2. **P2** Patch Cross-site scripting vulnerability in `/search` endpoint (originating from 91.240.118.5).
3. **P2** Fix Path traversal / LFI vulnerability in `/download.php` (exploited by 91.240.118.5).
4. **P2** Apply patches to prevent Log4Shell exploitation (targeting IP 91.240.118.5).
5. **P2** Secure Shellshock vulnerable CGI in `/cgi-bin/status` against injection attempts (exploited by 91.240.118.5).
