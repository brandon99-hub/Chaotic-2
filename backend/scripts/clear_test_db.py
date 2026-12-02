import os
import sys
import argparse
from pathlib import Path
from dotenv import load_dotenv
from sqlalchemy import text

# Add backend to path and load env from THREE levels up
project_root = Path(__file__).parent.parent.parent
load_dotenv(project_root / ".env")
sys.path.append(os.path.join(project_root, 'backend'))

from database import engine

def clear_db(email=None):
    if email:
        print(f"WARNING: This will delete the user '{email}', their devices, and audit logs.")
    else:
        print("WARNING: This will delete ALL users, devices, and audit logs from the database.")
        
    confirm = input("Are you sure you want to proceed? (y/N): ")
    
    if confirm.lower() != 'y':
        print("Operation cancelled.")
        return

    print("Connecting to database...")
    with engine.connect() as conn:
        if email:
            print(f"Looking for user with email/hr_id '{email}'...")
            user_res = conn.execute(text("SELECT id FROM users WHERE email = :e OR hr_id = :e"), {"e": email}).fetchone()
            if not user_res:
                print(f"User '{email}' not found.")
                return
            user_id = user_res[0]
            print(f"Deleting records for user_id {user_id}...")
            conn.execute(text("DELETE FROM audit_logs WHERE user_id = :u"), {"u": user_id})
            conn.execute(text("DELETE FROM devices WHERE user_id = :u"), {"u": user_id})
            conn.execute(text("DELETE FROM users WHERE id = :u"), {"u": user_id})
        else:
            print("Deleting all records (respecting constraints)...")
            # Delete in order of dependency
            conn.execute(text("DELETE FROM audit_logs"))
            conn.execute(text("DELETE FROM devices"))
            conn.execute(text("DELETE FROM users"))
            
        conn.commit()
        
        if email:
            print(f"Done. Records for '{email}' have been deleted.")
        else:
            print("Done. Database is now empty and ready for fresh registration.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Clear test database records.")
    parser.add_argument("--user", help="Email or hr_id of a specific user to delete", default=None)
    args = parser.parse_args()
    
    clear_db(email=args.user)
