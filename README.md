# MSSQL_rid_brute

**MSSQL RID brute-forcer** — a small Python utility to enumerate user accounts by brute-forcing Relative Identifiers (RIDs) via an MSSQL Server connection.

---

## Contents
- [**Description**](#description) 
- [**Requirements**](#requirements)
- [**Installation**](#installation)
- [**Usage**](#usage)
- [**Options**](#options)
- [**Notes & Limitations**](#notes--limitations)
- **Ethical / Legal Notice**
- [**Contributing**](#contributing)
- [**License**](#license)

---

## Description
This repository contains `MSSQL_rid_brute.py`, a script that connects to an MSSQL Server and attempts to discover valid accounts by iterating RIDs and calling `SUSER_SNAME` for generated SIDs. It's intended for authorized security testing and research in controlled environments.

## Requirements
- Python 3
- See `requirments.txt` (uses `pymssql`)

To install the dependency:

```bash
pip install -r requirments.txt
```

## Installation
Clone the repo and install requirements:

```bash
git clone https://github.com/BOI1000/MSSQL_rid_brute.git
cd MSSQL_rid_brute
pip install -r requirments.txt
```

## Usage
Basic invocation:

```bash
python MSSQL_rid_brute.py <server> <target> [-u USER] [-p PASS] [--start-rid N] [--end-rid M]
```

Example:

```bash
python MSSQL_rid_brute.py mssql.example.local "Domain Admins" -u "sa" -p 'P@ssw0rd' --start-rid 500 --end-rid 1500
```

The script prints discovered accounts as it finds SUSER_SNAME values for tested RIDs.

## Options
- `server` — MSSQL server address (required)
- `target` — Account name to look up (default: `Domain Admins`)
- `-db`, `--database` — Database name (default: `master`)
- `-u`, `--username` — Username for authentication
- `-p`, `--password` — Password for authentication
- `--start-rid` — Starting RID (default: 495)
- `--end-rid` — Ending RID (default: 1500)

## Notes & Limitations
- The script uses `DEFAULT_DOMAIN()` and `SUSER_SID()` to construct SIDs and iterates RIDs in batches.
- Network latency, server-side restrictions, or rate-limiting can affect performance.
- Use on authorized systems only.

> This tool is provided as-is for defensive research and educational purposes. I am not responsible for misuse gng.

## Contributing
Contributions are welcome. Please open an issue or a pull request with suggested changes. Seriously.

## License
This project is licensed under the terms in `LICENSE`.

---
