# Red Stealer Lab -- Threat Intelligence Investigation

## Overview

This README documents the investigation workflow for the **Red Stealer
Lab** from CyberDefenders. The objective is to analyze a suspicious
executable using its SHA-256 hash, collect indicators of compromise
(IOCs), identify command-and-control (C2) infrastructure, map observed
behavior to MITRE ATT&CK, and investigate the malware's
privilege-escalation-related imports.

> **Safety:** Do not execute the suspicious sample on your everyday
> computer. This investigation uses online threat-intelligence reports
> and static/report-based analysis.

## Sample identification

**SHA-256:**

``` text
248FCC901AFF4E4B4C48C91E4D78A939BF681C9A1BC24ADDC3551B32768F907B
```

The hash was obtained from the text file included in the downloaded ZIP
archive.

## Investigation workflow and findings

### 1. Search the hash in VirusTotal

1.  Open [VirusTotal](https://www.virustotal.com/gui/home/search).
2.  Paste the SHA-256 hash into the search field.
3.  Open the matching file report.
4.  Review the **Detection**, **Details**, and **Behavior** tabs.

#### Q1. What category has Microsoft identified for the malware?

**Where to look:** Detection tab → security vendor results → Microsoft.

**Finding:**

``` text
Trojan:Win32/Redline!rfn
```

Microsoft identifies the sample as a Windows RedLine Trojan.

#### Q2. What is the associated malware filename (without extension)?

**Where to look:** Details tab → Names.

**Finding:**

``` text
Wextract
```

The lab asks for the name without the file extension.

#### Q3. What is the UTC timestamp of the first VirusTotal submission?

**Where to look:** Details tab → History/Dates → First Submission.

**Finding:**

``` text
2023-10-06 04:41:50 UTC
```

The first-submission timestamp records when the sample was first
submitted to VirusTotal.

#### Q4. What MITRE ATT&CK technique describes collecting data from the local system?

**Where to look:** Behavior tab → MITRE ATT&CK Tactics and Techniques →
Collection.

**Finding:**

``` text
T1005 – Data from Local System
```

T1005 describes collecting data from the local system. For an
information stealer, this can include locally stored information such as
browser data and other sensitive files.

#### Q5. Which social-media domain does the malware resolve for its connectivity check?

**Where to look:** Behavior tab → DNS Resolutions.

**Finding:**

``` text
facebook.com
```

Do not confuse this connectivity-check domain with the malware's C2
endpoint.

#### Q6. What IP address and destination port does the malware communicate with?

**Where to look:** Behavior tab → IP Traffic.

**Finding:**

``` text
TCP 77.91.124.55:19071
```

-   Protocol: TCP
-   Destination IP: `77.91.124.55`
-   Destination port: `19071`

Treat this as an observed IOC from the report. Before using it in a live
blocking rule, validate its current reputation and relevance to your
environment.

### 2. Search the sample in MalwareBazaar

Open [MalwareBazaar](https://bazaar.abuse.ch/) and search for the same
SHA-256 hash:

``` text
248FCC901AFF4E4B4C48C91E4D78A939BF681C9A1BC24ADDC3551B32768F907B
```

#### Q7. What is the YARA rule created by Varp0s?

1.  Open the matching sample record in MalwareBazaar.
2.  Locate the YARA rules/signatures associated with the sample.
3.  Find the rule whose author or source is **Varp0s**.
4.  Record the exact rule name, preserving its spelling and
    capitalization.

**Finding:** *To be completed from the MalwareBazaar sample record.*

### 3. Investigate the C2 IP with ThreatFox and Malpedia

Use the IP address identified in Q6:

``` text
77.91.124.55
```

Open [ThreatFox](https://threatfox.abuse.ch/) and search for the IP
address. Review the associated IOC and malware-family information. Then
cross-reference the relevant family or IP information in
[Malpedia](https://malpedia.caad.fkie.fraunhofer.de/).

#### Q8. What different malware alias is associated with the malicious IP according to Malpedia?

1.  Search `77.91.124.55` in ThreatFox.
2.  Note the malware family or threat name associated with the IP.
3.  Follow the relevant family reference or search for it in Malpedia.
4.  Record the alternative alias listed by Malpedia, rather than
    assuming that the VirusTotal label is the requested alias.

**Finding:** *To be completed after cross-referencing ThreatFox and
Malpedia.*

### 4. Identify the DLL related to privilege escalation

Return to the VirusTotal report and inspect the available static and
behavioral information.

#### Q9. Which DLL is utilized by the malware for privilege escalation?

1.  Open the VirusTotal **Details** tab and inspect the imported
    libraries, if available.
2.  Cross-check the Behavior report, including loaded modules and
    relevant API activity.
3.  Identify the DLL associated with the privilege-management or
    elevation behavior described by the lab.
4.  Record the exact DLL name, including its extension.

**Finding:** *To be confirmed from the report's imported DLLs and
behavior.*

## Current answer tracker

  ----------------------------------------------------------------------------
  Question                Finding                      Status
  ----------------------- ---------------------------- -----------------------
  Q1 -- Microsoft         `Trojan:Win32/Redline!rfn`   Complete
  detection                                            

  Q2 -- Filename          `Wextract`                   Complete

  Q3 -- First submission  `2023-10-06 04:41:50 UTC`    Complete
  (UTC)                                                

  Q4 -- MITRE ATT&CK      `T1005` -- Data from Local   Complete
  technique               System                       

  Q5 --                   `facebook.com`               Complete
  Connectivity-check                                   
  domain                                               

  Q6 -- C2 endpoint       `77.91.124.55:19071` (TCP)   Complete

  Q7 -- Varp0s YARA rule  To be verified in            Pending
                          MalwareBazaar                

  Q8 -- Malpedia malware  To be verified using         Pending
  alias                   ThreatFox/Malpedia           

  Q9 --                   To be verified in VirusTotal Pending
  Privilege-escalation                                 
  DLL                                                  
  ----------------------------------------------------------------------------

## IOC summary

  --------------------------------------------------------------------------------------------------------------------
  Type                    Value                                                                Source
  ----------------------- -------------------------------------------------------------------- -----------------------
  SHA-256                 `248FCC901AFF4E4B4C48C91E4D78A939BF681C9A1BC24ADDC3551B32768F907B`   Provided hash file

  Malware filename        `Wextract`                                                           VirusTotal -- Details

  Microsoft detection     `Trojan:Win32/Redline!rfn`                                           VirusTotal -- Detection

  DNS domain              `facebook.com`                                                       VirusTotal -- Behavior
                                                                                               / DNS Resolutions

  C2 IP                   `77.91.124.55`                                                       VirusTotal -- Behavior
                                                                                               / IP Traffic

  C2 port                 `19071/TCP`                                                          VirusTotal -- Behavior
                                                                                               / IP Traffic

  MITRE ATT&CK            `T1005` -- Data from Local System                                    VirusTotal -- Behavior
  --------------------------------------------------------------------------------------------------------------------

## Analyst notes

-   A vendor detection name, an aggregated threat category, and a
    malware-family name are related but are not interchangeable. For Q1,
    use Microsoft's exact vendor result.
-   A DNS lookup for a popular domain may be a connectivity check;
    correlate it with process and network telemetry before treating it
    as malicious.
-   A C2 IP and port observed in a sandbox report are useful
    investigation leads, but should be validated against current
    intelligence and local telemetry.
-   Preserve the exact source, timestamp, and context for each IOC so
    that other SOC analysts can reproduce the findings.
-   Do not claim that a DLL proves privilege escalation by itself.
    Confirm the association using imports, API behavior, or the lab's
    supporting evidence.

## References

-   [VirusTotal](https://www.virustotal.com/gui/home/search)
-   [MalwareBazaar](https://bazaar.abuse.ch/)
-   [ThreatFox](https://threatfox.abuse.ch/)
-   [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/)
-   [MITRE ATT&CK -- T1005: Data from Local
    System](https://attack.mitre.org/techniques/T1005/)
-   [CyberDefenders -- Blue Team CTF
    Challenges](https://cyberdefenders.org/blueteam-ctf-challenges/)

------------------------------------------------------------------------

*Document status: Q1--Q6 recorded from the investigation so far. Q7--Q9
are intentionally left pending until their source evidence is checked.*
