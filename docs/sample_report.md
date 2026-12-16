# Cybersecurity Log Analysis Report

Generated 2026-12-16 11:28. Defensive, read-only analysis. No action was executed.

- Log events analysed: **4,857**
- Alerts raised: **17**
- Incidents: **15** (1 Critical, 6 High, 5 Medium, 3 Low)

| ID | Severity | Incident | Window | Alerts |
|---|---|---|---|---|
| INC-001 | Critical | Account takeover after password attack (203.0.113.88 / account 'priya') | 2026-11-05 15:10:00 to 15:22:25 | 3 |
| INC-002 | High | Suspicious login (impossible travel) (192.0.2.200 / account 'simran') | 2026-11-02 10:20:00 to 10:20:00 | 1 |
| INC-003 | High | Credential stuffing attack (203.0.113.61 / 28 accounts) | 2026-11-04 09:30:00 to 09:35:18 | 1 |
| INC-004 | High | Off-hours privileged login (203.0.113.77 / account 'admin') | 2026-11-06 03:12:00 to 03:15:57 | 1 |
| INC-005 | High | Distributed password-guessing attack (14 IPs / account 'ravi') | 2026-11-06 16:20:11 to 16:27:28 | 1 |
| INC-006 | High | Possible data exfiltration (198.51.100.14 / account 'john') | 2026-11-07 21:40:00 to 22:14:00 | 1 |
| INC-007 | High | Suspicious login (impossible travel) (203.0.113.140 / account 'neha') | 2026-11-08 10:29:00 to 10:29:00 | 1 |
| INC-008 | Medium | Password brute-force attempt (203.0.113.45 / account 'admin') | 2026-11-03 14:05:00 to 14:08:34 | 1 |
| INC-009 | Medium | Low-and-slow password attack (203.0.113.99 / account 'dbadmin') | 2026-11-04 08:00:00 to 15:58:00 | 1 |
| INC-010 | Medium | Unusual behaviour found by the neural network (198.51.100.14 / account 'john') | 2026-11-06 13:05:11 to 16:49:19 | 1 |
| INC-011 | Medium | Web reconnaissance (endpoint probing) (203.0.113.120) | 2026-11-07 11:50:00 to 11:52:17 | 1 |
| INC-012 | Medium | Unusual behaviour found by the neural network (198.51.100.19 / account 'meera') | 2026-11-08 16:39:45 to 16:55:46 | 1 |
| INC-013 | Low | Off-hours privileged login (198.51.100.10 / account 'admin') | 2026-11-02 01:10:00 to 01:57:08 | 1 |
| INC-014 | Low | Off-hours privileged login (198.51.100.10 / account 'admin') | 2026-11-04 02:20:00 to 03:03:39 | 1 |
| INC-015 | Low | Off-hours privileged login (198.51.100.11 / account 'dbadmin') | 2026-11-05 00:40:00 to 01:29:18 | 1 |

## Incident summaries

### INC-001 - Account takeover after password attack (203.0.113.88 / account 'priya')
*Severity: Critical | Rules: breach_after_failures, brute_force, large_data_transfer | Summary source: agents (offline)*

**Verdict:** Likely attack (priority P1). A login succeeded after a burst of failures, so the credentials were probably guessed and the account should be treated as compromised.

**What happened**
- 'priya' logged in successfully from 203.0.113.88 at 2026-11-05 15:14:00 after 16 failed attempts in the previous 15 min; the same IP then made 8 follow-on requests within 30 min (2 downloads, 157.0 MB).
- 203.0.113.88 made 16 failed logins against 'priya' between 2026-11-05 15:10:00 and 15:13:41 (peak 16 within 5 min).
- 'priya' downloaded 2 unusually large file(s) totalling 157.0 MB between 2026-11-05 15:20:46 and 15:22:25; the largest is 95.0 MB versus a typical download of about 478.5 KB for this account.

**Proposed actions (each needs a person's approval)**
- Block this address at the firewall: 203.0.113.88. The address behaved like an attacker and is not one the account normally uses.
- Sign this account out everywhere: priya. The password was probably guessed.
- Make this account choose a new password: priya. The old password is no longer safe.
- Check which files were taken: priya. A large amount of data left the system.
- Save the log lines as evidence: INC-001. The log lines are needed if this is investigated further.

### INC-002 - Suspicious login (impossible travel) (192.0.2.200 / account 'simran')
*Severity: High | Rules: impossible_travel | Summary source: agents (offline)*

**Verdict:** Suspicious, needs a person to check (priority P2). The evidence does not show clearly whether this was the account owner.

**What happened**
- 'simran' logged in from IN (198.51.100.13) and 20 min later from NL (192.0.2.200), which is not physically plausible without a VPN or shared credentials.

**Proposed actions (each needs a person's approval)**
- Ask the account owner whether this was them: simran. The owner can confirm whether this was them.
- Save the log lines as evidence: INC-002. The log lines are needed if this is investigated further.

### INC-003 - Credential stuffing attack (203.0.113.61 / 28 accounts)
*Severity: High | Rules: credential_stuffing | Summary source: agents (offline)*

**Verdict:** Likely attack (priority P2). One source tried many accounts, which suggests leaked credential lists are being tested.

**What happened**
- 203.0.113.61 tried 28 different accounts (28 failed logins) between 2026-11-04 09:30:00 and 09:35:18; no single account was hit hard, which is typical of credential stuffing.

**Proposed actions (each needs a person's approval)**
- Block this address at the firewall: 203.0.113.61. The address behaved like an attacker and is not one the account normally uses.
- Save the log lines as evidence: INC-003. The log lines are needed if this is investigated further.

### INC-004 - Off-hours privileged login (203.0.113.77 / account 'admin')
*Severity: High | Rules: off_hours_privileged_login | Summary source: agents (offline)*

**Verdict:** Suspicious, needs a person to check (priority P2). The evidence does not show clearly whether this was the account owner.

**What happened**
- Privileged account 'admin' logged in at 2026-11-06 03:12 (BR) during off-hours from a source IP never seen for this account in business hours.

**Proposed actions (each needs a person's approval)**
- Ask the account owner whether this was them: admin. The owner can confirm whether this was them.
- Save the log lines as evidence: INC-004. The log lines are needed if this is investigated further.

### INC-005 - Distributed password-guessing attack (14 IPs / account 'ravi')
*Severity: High | Rules: distributed_brute_force | Summary source: agents (offline)*

**Verdict:** Likely attack (priority P2). Failures arrived from many IPs at once, which suggests a coordinated botnet-style attack.

**What happened**
- Account 'ravi' received 42 failed logins from 14 different IPs between 2026-11-06 16:20:11 and 16:27:28, consistent with a distributed (botnet-style) password attack.

**Proposed actions (each needs a person's approval)**
- Turn on two-step login for this account: ravi. This account is being targeted.
- Save the log lines as evidence: INC-005. The log lines are needed if this is investigated further.

### INC-006 - Possible data exfiltration (198.51.100.14 / account 'john')
*Severity: High | Rules: large_data_transfer | Summary source: agents (offline)*

**Verdict:** Suspicious, needs a person to check (priority P2). This is unusual for the account, but it came from its normal address, so only the owner can confirm it.

**What happened**
- 'john' downloaded 7 unusually large file(s) totalling 2.4 GB between 2026-11-07 21:40:00 and 22:14:00; the largest is 449.8 MB versus a typical download of about 407.1 KB for this account.

**Proposed actions (each needs a person's approval)**
- Ask the account owner whether this was them: john. The owner can confirm whether this was them.
- Check which files were taken: john. A large amount of data left the system.
- Save the log lines as evidence: INC-006. The log lines are needed if this is investigated further.

### INC-007 - Suspicious login (impossible travel) (203.0.113.140 / account 'neha')
*Severity: High | Rules: impossible_travel | Summary source: agents (offline)*

**Verdict:** Suspicious, needs a person to check (priority P2). The evidence does not show clearly whether this was the account owner.

**What happened**
- 'neha' logged in from IN (198.51.100.17) and 14 min later from NG (203.0.113.140), which is not physically plausible without a VPN or shared credentials.

**Proposed actions (each needs a person's approval)**
- Ask the account owner whether this was them: neha. The owner can confirm whether this was them.
- Save the log lines as evidence: INC-007. The log lines are needed if this is investigated further.

### INC-008 - Password brute-force attempt (203.0.113.45 / account 'admin')
*Severity: Medium | Rules: brute_force | Summary source: agents (offline)*

**Verdict:** Likely attack (priority P3). Repeated password failures against one account.

**What happened**
- 203.0.113.45 made 40 failed logins against 'admin' between 2026-11-03 14:05:00 and 14:08:34 (peak 40 within 5 min).

**Proposed actions (each needs a person's approval)**
- Block this address at the firewall: 203.0.113.45. The address behaved like an attacker and is not one the account normally uses.
- Turn on two-step login for this account: admin. This account is being targeted.
- Save the log lines as evidence: INC-008. The log lines are needed if this is investigated further.

### INC-009 - Low-and-slow password attack (203.0.113.99 / account 'dbadmin')
*Severity: Medium | Rules: slow_brute_force | Summary source: agents (offline)*

**Verdict:** Likely attack (priority P3). Failures were paced to evade per-minute thresholds.

**What happened**
- 203.0.113.99 spread 25 failed logins against 'dbadmin' over 8.0 hours (2026-11-04 08:00:00 and 15:58:00), slow enough to stay under per-minute thresholds.

**Proposed actions (each needs a person's approval)**
- Block this address at the firewall: 203.0.113.99. The address behaved like an attacker and is not one the account normally uses.
- Turn on two-step login for this account: dbadmin. This account is being targeted.
- Save the log lines as evidence: INC-009. The log lines are needed if this is investigated further.

### INC-010 - Unusual behaviour found by the neural network (198.51.100.14 / account 'john')
*Severity: Medium | Rules: ml_anomaly | Summary source: agents (offline)*

**Verdict:** Suspicious, needs a person to check (priority P3). This is unusual for the account, but it came from its normal address, so only the owner can confirm it.

**What happened**
- The neural network found the behaviour of 198.51.100.14 on 2026-11-06 unusual (anomaly score 1.3, alert level 1.0). Most unusual: files downloaded 9; largest single download (MB) 0.9; different pages requested 18.
- 198.51.100.14 downloaded 23 file(s), 2420.7 MB in total; a typical download here is 0.5 MB.

**Proposed actions (each needs a person's approval)**
- Ask the account owner whether this was them: john. The owner can confirm whether this was them.
- Check which files were taken: john. A large amount of data left the system.
- Save the log lines as evidence: INC-010. The log lines are needed if this is investigated further.

### INC-011 - Web reconnaissance (endpoint probing) (203.0.113.120)
*Severity: Medium | Rules: endpoint_probing | Summary source: agents (offline)*

**Verdict:** Likely attack (priority P3). A burst of not-found requests indicates automated scanning for exposed paths.

**What happened**
- 203.0.113.120 generated 60 '404 Not Found' responses across 12 distinct paths between 2026-11-07 11:50:00 and 11:52:17 (e.g. /server-status, /.git/config, /actuator/env, /backup.zip), a pattern typical of automated scanning.

**Proposed actions (each needs a person's approval)**
- Block this address at the firewall: 203.0.113.120. The address behaved like an attacker and is not one the account normally uses.
- Make sure the requested pages are not public: INC-011. Someone is searching for hidden pages.
- Save the log lines as evidence: INC-011. The log lines are needed if this is investigated further.

### INC-012 - Unusual behaviour found by the neural network (198.51.100.19 / account 'meera')
*Severity: Medium | Rules: ml_anomaly | Summary source: agents (offline)*

**Verdict:** Suspicious, needs a person to check (priority P3). This is unusual for the account, but it came from its normal address, so only the owner can confirm it.

**What happened**
- The neural network found the behaviour of 198.51.100.19 on 2026-11-08 unusual (anomaly score 1.6, alert level 1.0). Most unusual: 404 responses 1; successful logins 1; share of logins that failed 50%.
- 198.51.100.19 downloaded 19 file(s), 17.2 MB in total; a typical download here is 0.5 MB.

**Proposed actions (each needs a person's approval)**
- Ask the account owner whether this was them: meera. The owner can confirm whether this was them.
- Save the log lines as evidence: INC-012. The log lines are needed if this is investigated further.

### INC-013 - Off-hours privileged login (198.51.100.10 / account 'admin')
*Severity: Low | Rules: off_hours_privileged_login | Summary source: agents (offline)*

**Verdict:** Probably harmless (priority P4). The login was at night, but from the address this account normally uses.

**What happened**
- Privileged account 'admin' logged in at 2026-11-02 01:10 (IN) during off-hours from a source IP normally used by this account.
- 198.51.100.10 downloaded 17 file(s), 11.4 MB in total; a typical download here is 0.5 MB.

**Proposed actions (each needs a person's approval)**
- Ask the account owner whether this was them: admin. The owner can confirm whether this was them.

### INC-014 - Off-hours privileged login (198.51.100.10 / account 'admin')
*Severity: Low | Rules: off_hours_privileged_login | Summary source: agents (offline)*

**Verdict:** Probably harmless (priority P4). The login was at night, but from the address this account normally uses.

**What happened**
- Privileged account 'admin' logged in at 2026-11-04 02:20 (IN) during off-hours from a source IP normally used by this account.
- 198.51.100.10 downloaded 17 file(s), 11.4 MB in total; a typical download here is 0.5 MB.

**Proposed actions (each needs a person's approval)**
- Ask the account owner whether this was them: admin. The owner can confirm whether this was them.

### INC-015 - Off-hours privileged login (198.51.100.11 / account 'dbadmin')
*Severity: Low | Rules: off_hours_privileged_login | Summary source: agents (offline)*

**Verdict:** Probably harmless (priority P4). The login was at night, but from the address this account normally uses.

**What happened**
- Privileged account 'dbadmin' logged in at 2026-11-05 00:40 (IN) during off-hours from a source IP normally used by this account.
- 198.51.100.11 downloaded 20 file(s), 7.1 MB in total; a typical download here is 0.5 MB.

**Proposed actions (each needs a person's approval)**
- Ask the account owner whether this was them: dbadmin. The owner can confirm whether this was them.

## Evaluation against ground truth

| Alerts counted | Event precision | Event recall | Event FP rate | Scenario recall | Alert precision | Incidents (real / total) |
|---|---|---|---|---|---|---|
| All severities | 74.6% | 100.0% | 1.7% | 9/9 (100.0%) | 64.7% | 9/15 |
| Medium and above | 94.7% | 100.0% | 0.3% | 9/9 (100.0%) | 78.6% | 9/12 |

### Per-scenario detection

| Attack | Type | Events | Flagged | Detected | Detected by |
|---|---|---|---|---|---|
| ATK-01 | brute_force | 40 | 40 | yes | brute_force |
| ATK-02 | credential_stuffing | 28 | 28 | yes | credential_stuffing |
| ATK-03 | breach_after_failures | 25 | 25 | yes | breach_after_failures, brute_force, large_data_transfer |
| ATK-04 | low_and_slow | 25 | 25 | yes | slow_brute_force |
| ATK-05 | off_hours_admin_login | 4 | 4 | yes | off_hours_privileged_login |
| ATK-06 | endpoint_probing | 60 | 60 | yes | endpoint_probing |
| ATK-07 | data_exfiltration | 7 | 7 | yes | large_data_transfer |
| ATK-08 | impossible_travel | 1 | 1 | yes | impossible_travel |
| ATK-09 | distributed_brute_force | 42 | 42 | yes | distributed_brute_force |

### False-alarm alerts (benign behaviour that was flagged)

- ALR-0001 [Low] off_hours_privileged_login: Privileged account 'admin' logged in at 2026-11-02 01:10 (IN) during off-hours from a source IP normally used by this account.
- ALR-0002 [High] impossible_travel: 'simran' logged in from IN (198.51.100.13) and 20 min later from NL (192.0.2.200), which is not physically plausible without a VPN or shared credentials.
- ALR-0004 [Low] off_hours_privileged_login: Privileged account 'admin' logged in at 2026-11-04 02:20 (IN) during off-hours from a source IP normally used by this account.
- ALR-0007 [Low] off_hours_privileged_login: Privileged account 'dbadmin' logged in at 2026-11-05 00:40 (IN) during off-hours from a source IP normally used by this account.
- ALR-0012 [Medium] ml_anomaly: The neural network found the behaviour of 198.51.100.14 on 2026-11-06 unusual (anomaly score 1.3, alert level 1.0). Most unusual: files downloaded 9; largest single download (MB) 0.9; different pages requested 18.
- ALR-0017 [Medium] ml_anomaly: The neural network found the behaviour of 198.51.100.19 on 2026-11-08 unusual (anomaly score 1.6, alert level 1.0). Most unusual: 404 responses 1; successful logins 1; share of logins that failed 50%.

> The data is synthetic and the rules were written alongside the generator, so high recall is expected. Treat the false-alarm rows as the more informative result.
