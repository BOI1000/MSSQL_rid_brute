# MSSQL-sid-decode

Convert MSSQL VARBINARY/hex SIDs (as returned by `suser_sid()` / `SUSER_SID`) into readable Windows SID strings and extract the domain SID.

---

## Quick summary
- Small CLI utility that decodes MSSQL-style hex/binary SIDs into the standard `S-1-...` text form.
- Prints the **Full SID** (includes RID), the **Domain SID** (the full SID with the last sub-authority removed), and the **RID**.

---

## Install
Clone the repository and run with your Python 3 interpreter:

```bash
git clone https://github.com/BOI1000/MSSQL-sid-decode.git
cd MSSQL-sid-decode
python MSSQL-sid-decode.py 0x0105000000000005150000005b7bb0f398aa22...
```

---

## Usage
```text
usage: MSSQL-sid-decode.py [-h] sid

Decode MSSQL SIDs from hex format to string format.

positional arguments:
  sid         The MSSQL SID in hex format (with or without '0x' prefix).

optional arguments:
  -h, --help  show this help message and exit
```

Example:

```bash
python MSSQL-sid-decode.py 0x0105000000000005150000005b7bb0f398aa2245ad4a1ca451040000
# Output:
# Domain SID: S-1-5-21-4088429403-1159899800-2753317549
# User SID:   S-1-5-21-4088429403-1159899800-2753317549-1105
# RID:        1105
```

Notes:
- Accepts hex with or without a `0x` prefix.
- The script validates input length and will error for truncated or malformed SID data.

---
## Contributing
Contributions welcome! Please open issues or pull requests for bug fixes or features. Follow standard GitHub workflow:
- Fork the repo
- Create a feature branch
- Add tests for changes
- Open a PR

---
## Credits & References
Big thanks to **@Keramas** for giving me the idea to work on this project.

- References:
    - https://keramas.github.io/2020/03/22/mssql-ad-enumeration.html
    - https://github.com/Keramas/mssqli-duet/blob/master/python/mssqli-duet.py
---
## Story line

I was working on a machine on hack the box (not disclosing which )when I realized I needed to do a silver ticket attack to move forward with it. I didn't know how to get the domain sid with just mssql until I stumbled on https://keramas.github.io/2020/03/22/mssql-ad-enumeration.html

Yes, I did pwn the machine.

---
## License
This project is licensed under the terms in the `LICENSE` file in this repository.
