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

Numbered screenshots with a description for each one are in the screenshots folder, covering setup, Sysmon log flow, every attack and detection, the custom rule firing, the false positive, and the Python triage output.

## What broke and how I fixed it

- Searching the dashboard for schtasks after the first attack showed nothing. The Events view only shows alerts that matched a rule, not raw logs. Clearing the search showed the generic alerts that had fired.
- Ubuntu Server has no desktop, so copy and paste into the VM console did not work. I SSHed into the Ubuntu VM from my PC instead and pasted the rule and script that way.
- The password guessing Atomic tests needed Active Directory, Azure, or ESXi. I simulated failed logons locally and documented the result as partial instead of claiming a detection I did not get.
- I almost saved the Python script with a trailing dot in the filename, triage.py. instead of triage.py. Caught it before running.

## How this was made

I followed a lab guide and used AI assistance to walk through the steps, explain what each part does, and draft this writeup. I ran every command, attack, and check myself in my own VMs, and every result above is what actually happened, including the partial detection.
