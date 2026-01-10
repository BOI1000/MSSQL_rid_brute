#!/usr/bin/env python3
import sys
import struct
import argparse

def mssql_sid_decode(sid):
    if isinstance(sid, (bytes, bytearray)):
        sid_bytes = sid
    # Accept hex strings with or without an "0x" prefix
    elif isinstance(sid, str):
        if sid.lower().startswith('0x'):
            sid = sid[2:]
        sid_bytes = bytes.fromhex(sid)
    else:
        raise TypeError("SID must be bytes or hex string")

    mod_sid = sid_to_string(sid_bytes)
    # Domain SID is the SID without the last sub-authority (the RID)
    domain_sid = '-'.join(mod_sid.split('-')[:-1])
    rid = mod_sid.split('-')[-1]
    return mod_sid, domain_sid, rid

def sid_to_string(sid):
    if sys.version_info.major < 3:
        revision = ord(sid[0])
        number_of_sub_authorities = ord(sid[1])
    else:
        revision = sid[0]
        number_of_sub_authorities = sid[1]

    if len(sid) < 8:
        raise ValueError("SID data is too short to contain identifier authority")

    # Identifier authority is 6 bytes big-endian
    iav = int.from_bytes(sid[2:8], byteorder='big')

    # Ensure there are enough bytes for the declared sub-authorities
    expected_len = 8 + (4 * number_of_sub_authorities)
    
    if len(sid) < expected_len:
        raise ValueError(f"SID data is too short for {number_of_sub_authorities} sub-authorities")

    sub_ids = [struct.unpack('<I', sid[8 + i*4:12 + i*4])[0] for i in range(number_of_sub_authorities)]
    return 'S-' + str(revision) + '-' + str(iav) + ''.join(['-' + str(sub_id) for sub_id in sub_ids])

def sid_to_hex(sid):
    if not sid.startswith('S-'):
        raise ValueError("Invalid SID format")
    
    parts = sid.split('-')
    revision = int(parts[1])
    iav = int(parts[2])
    sub_ids = [int(part) for part in parts[3:]]
    if len(sub_ids) > 255:
        raise ValueError("Too many sub-authorities in SID")

    sid_bytes = bytearray()
    sid_bytes.append(revision)
    sid_bytes.append(len(sub_ids))
    sid_bytes.extend(iav.to_bytes(6, byteorder='big'))
    
    for sub_id in sub_ids:
        sid_bytes.extend(sub_id.to_bytes(4, byteorder='little'))
    
    return "0x" + sid_bytes.hex()

# TODO: Add a function: get_sid_info(sid), copying the MSSQL's "SUSER_SNAME" function behavior.
# TODO: Add the encode option documentation to README.md

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Decode MSSQL SIDs from hex format to string format.")
    parser.add_argument("sid", help="The MSSQL SID in hex format (with or without '0x' prefix).")
    parser.add_argument("-e", "--encode", action="store_true", help="Encode a string SID to hex format instead of decoding.")
    args = parser.parse_args()
    
    try:
        if args.encode:
            hex_sid = sid_to_hex(args.sid)
            print(f"Hex SID: {hex_sid}")
            sys.exit(0)
    
    except Exception as e:
        print(f"Error encoding SID: {e}")
        sys.exit(1)

    try:
        user_sid, domain_sid, rid = mssql_sid_decode(args.sid)
        # Align labels so values begin in the same column (use ljust to avoid nested format-spec issues)
        label_width = max(len("Domain SID:"), len("User SID:"), len("RID:"))
        label_domain = "Domain SID:".ljust(label_width)
        label_user = "User SID:".ljust(label_width)
        label_rid = "RID:".ljust(label_width)
        print(f"{label_domain} {domain_sid}")
        print(f"{label_user} {user_sid}")
        print(f"{label_rid} {rid}")

    except Exception as e:
        print(f"Error decoding SID: {e}")
        sys.exit(1)
