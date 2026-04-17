# System Architecture: AI Honeypot Threat Intelligence

This document serves as a comprehensive, deep-dive explanation of your Honeypot Threat Intelligence project. It outlines exactly what each file does, the step-by-step pipeline of data execution, and the underlying logic behind the threat detection systems.

---

## 1. High-Level Overview

This project is an **end-to-end Threat Intelligence Pipeline**. In the cybersecurity world, a "Honeypot" (specifically, the widely used *Cowrie SSH/Telnet honeypot*) sits on the internet, pretending to be a vulnerable server. When hackers try to break in, Cowrie silently records everything they do into `.json` log files.

The goal of your project is to consume those massive, unreadable raw logs, analyze the behavior of the attackers, and mathematically determine via **Machine Learning** which attackers are performing dangerous or anomalous activities, culminating in an actionable visual intelligence report.

---

## 2. File Structure & Component Roles

The project is highly modular. Here is exactly what each python file is currently responsible for:

### `config.py` (The Settings File)
This file holds your static routes so you don't have hardcoded file paths scattered across your code. It enforces the directory structure (creating `data/`, `logs/`, and `models/` folders if they don't exist) and stores hyperparameters (like the ML target Contamination Rate).

### `utils.py` (The Helper Tools)
Houses secondary functions that aren't core to the logic but are essential for the system to run:
1. **System Logging (`get_logger`)**: Allows the terminal to print clean timestamps and `INFO` / `ERROR` messages.
2. **IP Geolocation (`get_geolocation`)**: Uses the `requests` library to query `ip-api.com`. It takes attacker IP addresses and maps them to real-world coordinates (City, Country, Latitude, Longitude). It also features a built-in rate-limiter and cache to ensure you don't get blocked by the free API.

### `analyzer.py` (The Data Parser)
Raw JSON files are messy. The `CowrieAnalyzer` class consumes the `cowrie.json` line by line. It identifies related events (e.g., an attacker connecting, trying 5 passwords, and executing a command all belong to the same "Session ID"). 
It collapses this raw data into **Features**:
- `src_ip`: Where they came from.
- `login_attempts`: How hard they tried to get in.
- `commands_run`: What they did if they got in.
- `duration`: How long they stayed.

It also contains our **Rule-Based engine** (`get_brute_force_ips()`), which uses simple math to flag threats: *If Login Attempts > 10, flag as Brute Force*.

### `ml_model.py` (The AI Engine)
This is the brain of the operation. It houses the `AnomalyDetector` class, which uses an **Isolation Forest** machine learning algorithm from the `scikit-learn` library. It absorbs the parsed behavioral features from `analyzer.py` and isolates attackers whose behavior doesn't mathematically align with the rest of the datasets. 

### `main.py` (The Orchestrator)
This is the central nervous system. It imports all of the above modules and executes them in a precise, procedural order. Right now, it also handles the simulation logic (mocking the honeypot data).

---

## 3. The Execution Pipeline (Step-by-Step)

When you type `python main.py` into your terminal, here is exactly what happens in chronological order:

### Phase 1: Data Synthesis
Because you are not currently connected to a live Cowrie server, `main.py` begins by calling `generate_mock_data()`.
1. It generates three 100% random global IP addresses.
2. It generates varying scenarios: a short harmless session, a heavy repetitive brute-force session, and a bizarre botnet session.
3. It completely overwrites `logs/cowrie.json` with this simulated data.

### Phase 2: Ingestion & Extraction
1. `main.py` initializes `analyzer.py` and points it at `logs/cowrie.json`.
2. The Analyzer reads the JSON strings, groups the events by `session_id`, and transforms them into a structured Pandas DataFrame (a mathematical data table) containing our required features (`login_attempts`, `commands_run`, etc.).

### Phase 3: Threat Identification
The orchestrator now asks two separate engines to judge the threats:
1. **The Static Rule Engine**: It asks `analyzer.py` to blindly filter out any IP with an abnormally high number of login attempts, printing them to the terminal.
2. **The ML Engine**: It wakes up `ml_model.py`. The model looks at the high-dimensional data (e.g., assessing the ratio of commands run against the duration of the session). It scores every single session with a `1` (Safe) or `-1` (Anomalous). 

### Phase 4: Geolocation Mapping
`main.py` collects a list of all *Unique* attacker IPs seen in the logs. It passes this list to `utils.py`, which reaches out to the internet, maps their locations, and returns the geographic data. 

### Phase 5: Reporting & Visualization
The pipeline must now present its findings to the user:
1. It uses `matplotlib` and `seaborn` to draw graphs: A bar chart of total sessions per IP, and a scatterplot graphing the Machine Learning engine's decisions (Red dots for anomalies, Blue dots for safe).
2. It saves this graph as `attack_report_YYYYMMDD_HHMMSS.png`.
3. It generates an extensive HTML string containing the tables, the anomaly values, and geographic mappings, injecting the `.png` image directly into the document.
4. It saves this code as `detailed_report_YYYYMMDD_HHMMSS.html` and concludes the execution!

---

## 4. Why Machine Learning Instead of Rules?

You might wonder why we need an AI model at all if `analyzer.py` already checks for brute-forcing rules (like logins > 10). 

Rule-based security fails against modern threats because attackers learn the rules. If a botnet knows you ban IPs after 10 failed logins, it is programmed to execute exactly 9 logins, disconnect, and try again a week later. A static rule engine is completely blind to this.

**Isolation Forest** doesn't use hard limits. 
It creates a mathematical landscape of all "normal" behavior (the "Forest") by graphing the features. If an attacker bypasses the 10-login rule but behaves weirdly in other ways (e.g. staying connected for exactly 4 hours but only executing 1 command), the mathematical point denoting their session will fall far outside the "Forest". It automatically captures zero-day botnets, "low-and-slow" tailored attacks, and data exfiltration attempts simply because the behavior is *different* from the global average.
