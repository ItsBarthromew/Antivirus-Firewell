import hashlib
import os
import shutil
import time

# Load malware hashes from hash.txt
with open("data/hash.txt", "r") as f:
    MALWARE_HASHES = set(line.strip() for line in f if line.strip() and not line.startswith("#"))

QUARANTINE_DIR = "quarantine"
os.makedirs(QUARANTINE_DIR, exist_ok=True)

def calculate_hash(file_path):
    """Returns SHA-256 hash of a file."""
    sha256 = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except PermissionError:
        return "PERMISSION_DENIED"
    except FileNotFoundError:
        return "FILE_NOT_FOUND"
    except Exception as e:
        return f"ERROR: {e}"

def quarantine_file(file_path):
    """Move file to quarantine folder with a unique name to avoid overwriting."""
    try:
        base_name = os.path.basename(file_path)
        timestamp = int(time.time())
        dest_path = os.path.join(QUARANTINE_DIR, f"{timestamp}_{base_name}")
        shutil.move(file_path, dest_path)
    except Exception as e:
        print(f"[!] Failed to quarantine {file_path}: {e}")

def scan_directory(directory_path):
    """Scan a folder, quarantine malware silently, and report summary."""
    if not os.path.isdir(directory_path):
        print("Invalid directory.")
        return

    malware_found = 0
    for root, dirs, files in os.walk(directory_path):
        for file in files:
            file_path = os.path.join(root, file)
            file_hash = calculate_hash(file_path)
            if file_hash in MALWARE_HASHES:
                malware_found += 1
                quarantine_file(file_path)

    print(f"Scan complete. Malware detected and quarantined: {malware_found} file(s).")

def scan_file(file_path):
    """Scan a single file and report safe or malware."""
    if not os.path.isfile(file_path):
        print("Invalid file path.")
        return

    file_hash = calculate_hash(file_path)
    if file_hash in MALWARE_HASHES:
        quarantine_file(file_path)
        print("Malware detected! File moved to quarantine.")
    else:
        print("File is safe.")

if __name__ == "__main__":
    print("1. Hash a file")
    print("2. Scan a directory")
    print("3. Scan a single file")

    choice = input("Select option (1/2/3): ")

    if choice == "1":
        file_path = input("Enter file path: ")
        print("Hash:", calculate_hash(file_path))

    elif choice == "2":
        directory = input("Enter directory path: ")
        scan_directory(directory)

    elif choice == "3":
        file_path = input("Enter file path: ")
        scan_file(file_path)

    else:
        print("Invalid choice.")
