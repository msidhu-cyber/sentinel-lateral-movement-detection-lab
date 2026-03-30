# Lateral Movement & Behavioural Detection Investigation – Microsoft Sentinel

## 🎯 Lab Objective

This investigation simulates post-compromise attacker behaviour on a Linux host, focusing on detecting lateral movement patterns and correlated malicious activity using Microsoft Sentinel.

The objective was to identify how attackers operate after initial access by analysing identity pivoting, privilege escalation, and suspicious outbound network activity.

---

## 🧠 Investigation Focus

This investigation emphasised detection of **post-compromise behaviour**, where attackers already possess access and begin expanding control across the system.

Key focus areas included:

- Identity pivoting between multiple user accounts  
- Privilege escalation chains leading to root access  
- Behavioural correlation of authentication and system activity  
- Detection of suspicious outbound network activity  
- Identification of attacker intent through behavioural sequencing  

This reflects real SOC Tier-2 investigation scenarios where attackers operate using legitimate system tools.

---

## 🧪 Simulated Attack Scenario

Following prior compromise, an attacker re-established access to the Linux host and performed the following actions:

- Created a secondary persistence account (`sysbackup2`)  
- Added the account to the sudo group for privilege escalation capability  
- Switched between multiple user identities (`azureuser → sysbackup2 → root`)  
- Established multiple privileged sessions in rapid succession  
- Executed repeated outbound HTTP requests simulating beacon-like behaviour  
- Performed network inspection and session awareness commands  

These actions were designed to replicate **lateral movement preparation and post-compromise attacker behaviour.**

---

## 🛰️ Detection Engineering Approach

Detection focused on **correlating multiple behavioural signals** rather than alerting on individual events.

Key signals analysed included:

- Successful authentication events  
- Privilege escalation activity (sudo / root sessions)  
- User switching and identity pivot behaviour  
- Repeated outbound network activity  
- Command execution patterns consistent with attacker behaviour  

This approach reduces false positives and increases detection confidence.

---

## 🧠 Detection Strategy & Behavioural Correlation Logic

The detection strategy prioritised identifying a **sequence of attacker actions** within a defined timeframe.

### Key Correlated Indicators

- External or remote authentication followed by privilege escalation  
- Rapid switching between user accounts  
- Creation or use of newly privileged accounts  
- Multiple root session initiations  
- Repeated outbound connections to external destinations  

### Detection Logic Insight

Individually, these actions may appear benign.  
However, when correlated together, they indicate:

> **Active attacker behaviour involving privilege expansion and potential lateral movement.**

This reflects modern SOC detection engineering practices focused on behavioural analysis.

---

## 🔎 Investigation Methodology

The investigation followed a structured behavioural analysis workflow:

### Timeline Correlation

- Identified authentication events and mapped subsequent activity  
- Correlated privilege escalation with user session changes  

### Identity Pivot Analysis

- Analysed transitions between user accounts  
- Detected abnormal switching patterns between privileged identities  

### Behavioural Clustering

- Grouped related events across authentication, privilege, and network activity  
- Identified patterns indicative of attacker behaviour  

### Risk Assessment

Indicators suggested:

- Active post-compromise activity  
- Privilege escalation and control expansion  
- Potential staging for lateral movement or external communication  

---

## ⏱️ Attack Timeline Reconstruction

1. Initial Access  
Existing access via compromised account  

2. Persistence Re-establishment  
Creation of `sysbackup2` with elevated privileges  

3. Privilege Escalation  
Transition to root via sudo  

4. Identity Pivoting  
Switching between multiple accounts  

5. Network Activity  
Repeated outbound HTTP requests  

This timeline indicates **active attacker control and expansion of system access.**

---

## 🚨 Incident Severity Assessment

The activity was classified as **high severity** due to:

- Privilege escalation to root  
- Multiple identity pivots  
- Use of newly created privileged account  
- Suspicious outbound network behaviour  

This represents **confirmed post-compromise attacker activity**.

---

## 📊 Skills Demonstrated

- Behaviour-based threat hunting  
- Detection engineering using KQL  
- Identity pivot and lateral movement analysis  
- Correlation of host and network telemetry  
- SOC investigation workflow and severity classification  

---

## 📌 MITRE ATT&CK Techniques Observed

- T1078 – Valid Accounts  
- T1548 – Abuse Elevation Control Mechanism  
- T1098 – Account Manipulation  
- T1059 – Command Execution  
- T1070 – Indicator Removal  
- T1021 – Remote Services (conceptual lateral movement)  

---

## 🔬 Detection Query (KQL)

```kql
let timeframe = 2h;

let logins =
Syslog
| where TimeGenerated > ago(timeframe)
| where SyslogMessage contains "Accepted password"
| extend Account = extract(@"for (\w+)", 1, SyslogMessage)
| project LoginTime = TimeGenerated, Computer, Account;

let privilege =
Syslog
| where TimeGenerated > ago(timeframe)
| where SyslogMessage has_any ("sudo", "session opened for user root")
| project PrivTime = TimeGenerated, Computer;

let user_switch =
Syslog
| where TimeGenerated > ago(timeframe)
| where SyslogMessage contains "session opened for user"
| project SwitchTime = TimeGenerated, Computer, SyslogMessage;

let network =
Syslog
| where TimeGenerated > ago(timeframe)
| where SyslogMessage has_any ("curl", "http")
| project NetTime = TimeGenerated, Computer, SyslogMessage;

logins
| join kind=inner privilege on Computer
| where PrivTime between (LoginTime .. LoginTime + 30m)
| join kind=leftouter user_switch on Computer
| join kind=leftouter network on Computer
| project LoginTime, PrivTime, SwitchTime, NetTime, Computer
| order by LoginTime desc
```

---

## 🧠 SOC Analyst Reflection

This investigation demonstrated how attackers can operate using legitimate system tools, making detection based on individual events difficult.

It reinforced the importance of:

- Behavioural correlation  
- Timeline analysis  
- Identity-based investigation  
- Detection logic refinement  

This approach aligns with real-world SOC practices for identifying advanced attacker behaviour post-compromise.
