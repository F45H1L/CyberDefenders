# Tusk Infostealer

## Overview

This repository documents my investigation of the **Tusk Infostealer** campaign as part of the CyberDefenders Blue Team Challenge.

The objective was to analyze threat intelligence reports and malware configuration, identify attacker TTPs, extract Indicators of Compromise (IOCs), and investigate cryptocurrency wallet activity associated with the campaign.

**Category:** Threat Intelligence  
**Platform:** CyberDefenders  
**Primary Resources:** Kaspersky Threat Intelligence Portal and Threat Intelligence Reports

---

## Tools & Resources

- [VirusTotal](https://www.virustotal.com/)
- [Kaspersky Threat Intelligence Portal](https://tip.kaspersky.com/)
- [Etherscan](https://etherscan.io/)
- Linux Terminal
- Base64 Decoder
- Text Editor

---

## Investigation Workflow

### 1. Malware Identification

Extracted the provided challenge archive using the password:

```text
cyberdefenders.org
```

Opened the supplied text file and obtained the MD5 hash.

**MD5:**
```text
E5B8B2CF5B244500B22B665C87C11767
```

Searched the hash on VirusTotal to identify the malicious sample.

**Findings:**
- Filename: `madHcNet.dll`
- File Size: `921.36 KB`

### 2. Threat Intelligence Research

Reviewed Kaspersky's Tusk Infostealer research to understand the campaign's infection chain, sub-campaigns, phishing infrastructure, and malware distribution techniques.

**Key Finding:**

The threat actors used the word `Mammoth` in the initial downloader's log messages to describe infected victims.

### 3. Phishing Infrastructure Analysis

Investigated the malicious website impersonating PeerMe, a DAO creation and management platform on the MultiversX blockchain.

**Finding:**
```text
tidyme[.]io
```

The campaign operators also used Dropbox to host malware samples targeting both Windows and macOS systems.

### 4. Malware Configuration Analysis

Examined the malware configuration file containing Base64-encoded URLs and archive extraction information.

**Configuration fields:**
- `archive` – Base64-encoded URL pointing to the archived payload.
- `password` – Password required to decompress the archive.
- `bytes` – Base64-encoded URL associated with byte retrieval.

To decode Base64 data:

```bash
echo 'BASE64_STRING_HERE' | base64 -d
```

**Archive Password:**
```text
newfile2024
```

### 5. Downloader Function Analysis

Investigated the `preload.js` file, which contains the main downloader functionality.

Identified two important functions:

- `downloadAndExtractArchive`
- `loadFile`

The `downloadAndExtractArchive` function retrieves the `archive` field from the configuration file.

### 6. Third Sub-Campaign Investigation

Investigated the third sub-campaign, where threat actors impersonated an AI translator project.

| Type | Name |
|---|---|
| Legitimate Translator | YOUS |
| Legitimate Website | yous.ai |
| Malicious Website | voico[.]io |

### 7. C2 Infrastructure Analysis

Identified the StealC command-and-control servers used in the campaign.

**StealC C2 IP Addresses:**

```text
46.8.238.240
23.94.225.177
```

The downloader was also associated with the delivery of additional malware, including StealC and Danabot.

### 8. Cryptocurrency Wallet Investigation

Investigated the clipper functionality, which monitors clipboard data and replaces copied cryptocurrency wallet addresses with attacker-controlled addresses.

**Identified Bitcoin wallet:**

```text
1DSWHiAW1iSFYVb86WQQUPn57iQ6W1DjGo
```

Additional samples were discovered by pivoting on unique strings found in the malware:

```text
C:/Users/Helheim/
C:/Users/Helheim/Desktop/clipper no autorun/mainTIMER.go
```

The related samples contained the following cryptocurrency addresses.

**Ethereum:**
```text
0xaf0362e215Ff4e004F30e785e822F7E20b99723A
```

**Bitcoin:**
```text
bc1qqkvgqtpwq6g59xgwr2sccvmudejfxwyl8g9xg0
```

---

## Challenge Answers

| Question | Answer |
|---|---|
| Q1 | 921.36 KB |
| Q2 | Mammoth |
| Q3 | tidyme[.]io |
| Q4 | Dropbox |
| Q5 | newfile2024 |
| Q6 | downloadAndExtractArchive |
| Q7 | YOUS / voico[.]io |
| Q8 | 46.8.238.240, 23.94.225.177 |
| Q9 | 0xaf0362e215Ff4e004F30e785e822F7E20b99723A |

---

## Key Takeaways

Through this investigation, I practiced:

- Malware identification using file hashes.
- Threat intelligence research and report analysis.
- Phishing domain and infrastructure identification.
- Base64 decoding and malware configuration analysis.
- Downloader function identification.
- Command-and-control infrastructure extraction.
- IOC correlation and threat hunting through unique strings.
- Cryptocurrency wallet identification and tracking.

## Disclaimer

This repository is intended for educational and defensive cybersecurity research.

All indicators and domains documented here are provided for threat intelligence and malware analysis purposes. Do not access or execute malicious infrastructure or samples on production systems.

**Lab:** CyberDefenders – Tusk Infostealer  
**Focus:** Threat Intelligence | Malware Analysis | IOC Extraction | Threat Hunting