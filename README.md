# Wazuh SOC Detection Lab

I built a two VM detection lab to practice how a SOC actually catches attacks. A Wazuh server on Ubuntu collects logs from a Windows 11 machine, I simulate attacks on the Windows machine, check what Wazuh detects, write my own detection rule, and triage the alerts with Python.

## Setup

- Ubuntu Server VM running Wazuh 4.14, the SIEM server. This is where logs are received, rules run, and alerts fire.
- Windows 11 VM with the Wazuh agent and Sysmon (SwiftOnSecurity config) forwarding Windows and Sysmon logs to the server.
- Both VMs on an isolated NAT network. Snapshot taken before attacks. I only attacked my own lab machines.

Windows is the victim, Ubuntu is the brain. Endpoints send logs to a central SIEM, analysts write detection rules on the server. That is the same shape as a real SOC.

## Attacks simulated

I used Atomic Red Team to simulate five MITRE ATT&CK techniques on the Windows VM, then checked the Wazuh dashboard after each one.

1. Scheduled Task, T1053.005. Detected, but only generically. Built in rules flagged suspicious cmd shell activity (92032, 92052), nothing said a scheduled task was created. This gap is why I wrote my own rule.
2. PowerShell Execution, T1059.001, test 17. Detected high severity. Level 15 executable dropped in a folder commonly used by malware (92213), level 12 base64 encoded PowerShell (92057).
3. New Local Account, T1136.001, test 8, created a Windows admin user. Detected. Level 12, net1.exe executed a user creation command (92040).
4. Registry Run Key, T1547.001, test 1. Detected. Registry entry to be executed on next logon was modified using reg.exe (92302), level 10 Base64 like registry value (92041).
5. Password Guessing, T1110.001. Partially detected. The Atomic tests for this technique need Active Directory, Azure, or ESXi, which this lab does not have, so I simulated 8 failed logons locally instead. Wazuh saw the net.exe connections (92037) but fired no specific failed logon or brute force alert.

Every test was cleaned up after running.

## My custom detection rule

The built in rules detected the scheduled task activity but not the technique, so I wrote rule 100100 in local_rules.xml on the Wazuh server. It matches schtasks.exe running with /create in Sysmon process creation logs and fires a level 10 alert, "Scheduled task created with schtasks", mapped to MITRE T1053.005. Full rule is in rules/local_rules.xml.

I restarted the Wazuh manager, re-ran the scheduled task attack, and the rule fired twice. Then I created a harmless scheduled task for notepad.exe and it fired again. That is a false positive. The rule catches the technique, it cannot tell intent. Tuning would mean adding conditions, like only alerting when the task runs something suspicious or comes from an unusual parent process.

## Python triage

triage.py reads the Wazuh alerts file, filters to level 7 and above, counts alerts by rule and host, and prints them ranked HIGH or MEDIUM. Top result from my run was my own rule: HIGH 100100 x3, scheduled task created with schtasks.

## Screenshots

Every screenshot below, in order, with what it shows. Full size versions are in the screenshots folder.

**Screenshot 1: Step 1 network check: Windows VM successfully pings the Ubuntu Wazuh server at 192.168.110.128 with 0% packet loss.**

![Screenshot 1: Step 1 network check: Windows VM successfully pings the Ubuntu Wazuh server at 192.168.110.128 with 0% packet loss.](screenshots/01-ping-ubuntu-server.png)

**Screenshot 2: Step 2 Wazuh install finished on Ubuntu, showing the manager, indexer, Filebeat, and dashboard services installed and started.**

![Screenshot 2: Step 2 Wazuh install finished on Ubuntu, showing the manager, indexer, Filebeat, and dashboard services installed and started.](screenshots/02-wazuh-install-finished-password-redacted.png)

**Screenshot 3: Step 2 Windows agent service started successfully with NET START Wazuh.**

![Screenshot 3: Step 2 Windows agent service started successfully with NET START Wazuh.](screenshots/03-windows-agent-service-started.png)

**Screenshot 4: Step 2 agent enrolled and active in Wazuh as waqas-window-lab (001) on Windows 11, version 4.14.12.**

![Screenshot 4: Step 2 agent enrolled and active in Wazuh as waqas-window-lab (001) on Windows 11, version 4.14.12.](screenshots/04-agent-active-waqas-window-lab.png)

**Screenshot 5: Step 3 Sysmon installed on Windows using the SwiftOnSecurity config, with the Sysmon and Wazuh agent services running.**

![Screenshot 5: Step 3 Sysmon installed on Windows using the SwiftOnSecurity config, with the Sysmon and Wazuh agent services running.](screenshots/05-sysmon-installed.png)

**Screenshot 6: Step 3 log flow confirmed: Wazuh Threat Hunting Events shows 527 hits from the Windows agent.**

![Screenshot 6: Step 3 log flow confirmed: Wazuh Threat Hunting Events shows 527 hits from the Windows agent.](screenshots/06-wazuh-events-527-hits.png)

**Screenshot 7: Step 3 Sysmon forwarding confirmed: searching sysmon in Wazuh returns 49 Sysmon events from waqas-window-lab.**

![Screenshot 7: Step 3 Sysmon forwarding confirmed: searching sysmon in Wazuh returns 49 Sysmon events from waqas-window-lab.](screenshots/07-sysmon-events-49-hits.png)

**Screenshot 8: Step 4 Atomic Red Team installed on the Windows VM after adding the Defender exclusion for C:\AtomicRedTeam, ready to run Invoke-AtomicTest.**

![Screenshot 8: Step 4 Atomic Red Team installed on the Windows VM after adding the Defender exclusion for C:\AtomicRedTeam, ready to run Invoke-AtomicTest.](screenshots/08-atomic-red-team-installed.png)

**Screenshot 9: Step 4 reviewing the T1053.005 scheduled task Atomic tests with -ShowDetailsBrief before running one.**

![Screenshot 9: Step 4 reviewing the T1053.005 scheduled task Atomic tests with -ShowDetailsBrief before running one.](screenshots/09-t1053-005-test-list.png)

**Screenshot 10: Step 4 T1053.005 test 1 executed: OnLogon and OnStartup scheduled tasks created successfully, exit code 0.**

![Screenshot 10: Step 4 T1053.005 test 1 executed: OnLogon and OnStartup scheduled tasks created successfully, exit code 0.](screenshots/10-t1053-005-scheduled-task-created.png)

**Screenshot 11: Step 4 T1053.005 detection check: Wazuh shows generic suspicious Windows cmd shell alerts (rule 92032), but no specific scheduled task alert from the built-in rules.**

![Screenshot 11: Step 4 T1053.005 detection check: Wazuh shows generic suspicious Windows cmd shell alerts (rule 92032), but no specific scheduled task alert from the built-in rules.](screenshots/11-t1053-005-generic-detection.png)

**Screenshot 12: Step 4 T1053.005 cleanup completed, removing the scheduled tasks created by the test.**

![Screenshot 12: Step 4 T1053.005 cleanup completed, removing the scheduled tasks created by the test.](screenshots/12-t1053-005-cleanup.png)

**Screenshot 13: Step 4 Wazuh Events list after the scheduled task test, showing the generic cmd shell, abnormal process, and executable-created alerts the built-in rules produced.**

![Screenshot 13: Step 4 Wazuh Events list after the scheduled task test, showing the generic cmd shell, abnormal process, and executable-created alerts the built-in rules produced.](screenshots/13-t1053-005-events-list.png)

**Screenshot 14: Step 4 reviewing the T1059.001 PowerShell execution Atomic tests with -ShowDetailsBrief before choosing test 17.**

![Screenshot 14: Step 4 reviewing the T1059.001 PowerShell execution Atomic tests with -ShowDetailsBrief before choosing test 17.](screenshots/14-t1059-001-test-list.png)

**Screenshot 15: Step 4 T1059.001 test 17 PowerShell Command Execution ran successfully, exit code 0.**

![Screenshot 15: Step 4 T1059.001 test 17 PowerShell Command Execution ran successfully, exit code 0.](screenshots/15-t1059-001-powershell-test-17.png)

**Screenshot 16: Step 4 T1059.001 test 17 cleanup completed.**

![Screenshot 16: Step 4 T1059.001 test 17 cleanup completed.](screenshots/16-t1059-001-cleanup.png)

**Screenshot 17: Step 4 T1059.001 detected at high severity: level 15 executable dropped in a malware folder (rule 92213) and level 12 base64 encoded PowerShell (rule 92057).**

![Screenshot 17: Step 4 T1059.001 detected at high severity: level 15 executable dropped in a malware folder (rule 92213) and level 12 base64 encoded PowerShell (rule 92057).](screenshots/17-t1059-001-high-severity-detection.png)

**Screenshot 18: Step 4 reviewing the T1136.001 new local account Atomic tests with -ShowDetailsBrief before running test 8.**

![Screenshot 18: Step 4 reviewing the T1136.001 new local account Atomic tests with -ShowDetailsBrief before running test 8.](screenshots/18-t1136-001-test-list.png)

**Screenshot 19: Step 4 T1136.001 test 8 executed: a new Windows admin user was created successfully, exit code 0.**

![Screenshot 19: Step 4 T1136.001 test 8 executed: a new Windows admin user was created successfully, exit code 0.](screenshots/19-t1136-001-admin-account-created.png)

**Screenshot 20: Step 4 T1136.001 test 8 cleanup completed, removing the test admin account.**

![Screenshot 20: Step 4 T1136.001 test 8 cleanup completed, removing the test admin account.](screenshots/20-t1136-001-cleanup.png)

**Screenshot 21: Step 4 T1136.001 detected: Wazuh alerts on the new account creation, including level 12 net1.exe user creation (rule 92040).**

![Screenshot 21: Step 4 T1136.001 detected: Wazuh alerts on the new account creation, including level 12 net1.exe user creation (rule 92040).](screenshots/21-t1136-001-detection.png)

**Screenshot 22: Step 4 reviewing the T1547.001 registry run key Atomic tests with -ShowDetailsBrief before running test 1.**

![Screenshot 22: Step 4 reviewing the T1547.001 registry run key Atomic tests with -ShowDetailsBrief before running test 1.](screenshots/22-t1547-001-test-list.png)

**Screenshot 23: Step 4 T1547.001 test 1 Reg Key Run executed successfully, exit code 0.**

![Screenshot 23: Step 4 T1547.001 test 1 Reg Key Run executed successfully, exit code 0.](screenshots/23-t1547-001-registry-run-key.png)

**Screenshot 24: Step 4 T1547.001 test 1 cleanup completed, removing the registry run key.**

![Screenshot 24: Step 4 T1547.001 test 1 cleanup completed, removing the registry run key.](screenshots/24-t1547-001-cleanup.png)

**Screenshot 25: Step 4 T1547.001 detected: registry logon entry modified using reg.exe (rule 92302) and level 10 Base64-like registry value (rule 92041).**

![Screenshot 25: Step 4 T1547.001 detected: registry logon entry modified using reg.exe (rule 92302) and level 10 Base64-like registry value (rule 92041).](screenshots/25-t1547-001-detection.png)

**Screenshot 26: Step 4 reviewing the T1110.001 password guessing Atomic tests, which required Active Directory, Azure, or ESXi that this lab does not have.**

![Screenshot 26: Step 4 reviewing the T1110.001 password guessing Atomic tests, which required Active Directory, Azure, or ESXi that this lab does not have.](screenshots/26-t1110-001-test-list.png)

**Screenshot 27: Step 4 T1110.001 simulated locally instead: repeated failed net use logon attempts against the Windows VM itself.**

![Screenshot 27: Step 4 T1110.001 simulated locally instead: repeated failed net use logon attempts against the Windows VM itself.](screenshots/27-t1110-001-failed-logons-simulated.png)

**Screenshot 28: Step 4 T1110.001 partially detected: Wazuh saw the repeated net.exe remote connections (rule 92037) but fired no specific failed-logon or brute-force alert.**

![Screenshot 28: Step 4 T1110.001 partially detected: Wazuh saw the repeated net.exe remote connections (rule 92037) but fired no specific failed-logon or brute-force alert.](screenshots/28-t1110-001-partial-detection.png)

**Screenshot 29: Step 5 validation attack repeated after adding custom rule 100100: T1053.005 test 1 creates the OnLogon and OnStartup scheduled tasks again.**

![Screenshot 29: Step 5 validation attack repeated after adding custom rule 100100: T1053.005 test 1 creates the OnLogon and OnStartup scheduled tasks again.](screenshots/29-step5-validation-attack-repeated.png)

**Screenshot 30: Step 5 custom rule works: two level 10 alerts, Scheduled task created with schtasks, rule 100100, next to the generic built-in alerts.**

![Screenshot 30: Step 5 custom rule works: two level 10 alerts, Scheduled task created with schtasks, rule 100100, next to the generic built-in alerts.](screenshots/30-step5-custom-rule-100100-fires.png)

**Screenshot 31: Step 5 T1053.005 validation test cleanup completed.**

![Screenshot 31: Step 5 T1053.005 validation test cleanup completed.](screenshots/31-step5-validation-cleanup.png)

**Screenshot 32: Step 5 false positive test: a harmless scheduled task running notepad.exe is created manually with schtasks /create.**

![Screenshot 32: Step 5 false positive test: a harmless scheduled task running notepad.exe is created manually with schtasks /create.](screenshots/32-step5-harmless-task-created.png)

**Screenshot 33: Step 5 false positive confirmed: custom rule 100100 also fires on the harmless task, showing the rule catches the technique but cannot tell intent.**

![Screenshot 33: Step 5 false positive confirmed: custom rule 100100 also fires on the harmless task, showing the rule catches the technique but cannot tell intent.](screenshots/33-step5-false-positive-confirmed.png)

**Screenshot 34: Step 5 harmless HarmlessTest scheduled task deleted after the false positive test.**

![Screenshot 34: Step 5 harmless HarmlessTest scheduled task deleted after the false positive test.](screenshots/34-step5-harmless-task-deleted.png)

**Screenshot 35: Step 6 Python triage script triage.py written in nano on the Ubuntu server to parse Wazuh alerts and rank them by priority.**

![Screenshot 35: Step 6 Python triage script triage.py written in nano on the Ubuntu server to parse Wazuh alerts and rank them by priority.](screenshots/35-step6-triage-py-script.png)

**Screenshot 36: Step 6 triage.py output ranks the custom rule first: HIGH 100100 x3 Scheduled task created with schtasks, above the medium severity alerts.**

![Screenshot 36: Step 6 triage.py output ranks the custom rule first: HIGH 100100 x3 Scheduled task created with schtasks, above the medium severity alerts.](screenshots/36-step6-triage-output-high-100100.png)

## What broke and how I fixed it

- Searching the dashboard for schtasks after the first attack showed nothing. The Events view only shows alerts that matched a rule, not raw logs. Clearing the search showed the generic alerts that had fired.
- Ubuntu Server has no desktop, so copy and paste into the VM console did not work. I SSHed into the Ubuntu VM from my PC instead and pasted the rule and script that way.
- The password guessing Atomic tests needed Active Directory, Azure, or ESXi. I simulated failed logons locally and documented the result as partial instead of claiming a detection I did not get.
- I almost saved the Python script with a trailing dot in the filename, triage.py. instead of triage.py. Caught it before running.

## How this was made

I followed a lab guide and used AI assistance to walk through the steps, explain what each part does, and draft this writeup. I ran every command, attack, and check myself in my own VMs, and every result above is what actually happened, including the partial detection.
