#!/usr/bin/env python3
import pymssql as mssql
import argparse
import signal
import sys
from scripts.MSSQL_sid_decode import mssql_sid_decode

STOP_REQUESTED = False

def sigint_handler(sig, frame):
    global STOP_REQUESTED
    if not STOP_REQUESTED:
        print("\nCtrl+C received, stopping gracefully...")
        STOP_REQUESTED = True
    else:
        print("Force exit.")
        sys.exit(1)

def bold(text):
    return f"\033[1m{text}\033[0m"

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

def mssql_client(server, database="master", username=None, password=None, query=None):
    return mssql.connect(server=server, user=username, password=password, database=database, timeout=5)
        
def mssql_rid_brute(server, database, username, password, target="Domain Admins", start_rid=495, end_rid=1500):
    try:
        print(f"Connecting to MSSQL server: {bold(server)}...")
        conn = mssql_client(server, database, username, password)
        cursor = conn.cursor()
        print("Connected successfully.\n")

        cursor.execute(f"SELECT DEFAULT_DOMAIN()")
        domain = cursor.fetchone()[0]

        cursor.execute(f"SELECT SUSER_SID('{domain}\\{target}')")
        suser_sid = cursor.fetchone()[0]

        domain_sid = mssql_sid_decode(suser_sid)[1]
        target_sid = mssql_sid_decode(suser_sid)[0]


        print(f"Domain: {bold(domain)}")
        print(f"Domain SID: {bold(domain_sid)}")
        print(f"SID for ACCOUNT: {bold(target)}: {bold(target_sid)}")
        print(f"Starting RID brute-force from {bold(start_rid)} to {bold(end_rid)}\n")

        # reference: NetExec
        simultaneous = 1000
        so_far = start_rid
        max_rid = end_rid
        while so_far <= max_rid and not STOP_REQUESTED:
            remaining = max_rid - so_far + 1
            sids_to_check = min(simultaneous, remaining)

            queries = [
                f"SELECT SUSER_SNAME(SID_BINARY(N'{domain_sid}-{rid}'))" # SELECT SUSER_SNAME(CONVERT(VARBINARY(85), '{sid_to_hex(sid)}', 1))
                for rid in range(so_far, so_far + sids_to_check)
            ]
            
            cursor.execute(";".join(queries))
            results = cursor.fetchall()

            rid = so_far
            while True:
                row = cursor.fetchone()
                if row:
                    name = row[0]
                    if name is not None:
                        print(f"RID: {bold(rid)} -> ACCOUNT: {bold(name)}")
                    rid += 1
                
                else:
                    if not cursor.nextset():
                        break
    
            so_far += sids_to_check

    except mssql.OperationalError as op_err:
        print(f"Operational error: {op_err}")
        return
    
    except mssql.DatabaseError as db_err:
        print(f"Database error: {db_err}")
        return

    except Exception as e:
        print(f"Standard Error: {e}")
        return
    
    finally:
        try:
            cursor.close()
            conn.close()
        except:
            pass

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Brute-force MSSQL RIDs to find valid user accounts.")
    parser.add_argument("server", help="MSSQL server address.")
    parser.add_argument("target", nargs="?", default="Domain Admins", help="Target account name (default: Domain Admins).")
    parser.add_argument("-db", "--database", default="master", help="Database name.")
    parser.add_argument("-u", "--username", help="Username for authentication.")
    parser.add_argument("-p", "--password", help="Password for authentication.")
    parser.add_argument("--start-rid", type=int, default=495, help="Starting RID (default: 495).")
    parser.add_argument("--end-rid", type=int, default=1500, help="Ending RID (default: 1500).")
    args = parser.parse_args()
    # TODO: Add -o option to save usernames to a file.

    signal.signal(signal.SIGINT, sigint_handler)
    mssql_rid_brute(args.server, args.database, args.username, args.password, args.target, args.start_rid, args.end_rid)
