import hashlib
import pathlib
from datetime import datetime, timezone
import csv
import json

def main():
    while True:
        print("1 - Calculate File SHA256")
        print("2 - Extract File Metadata")
        print("3 - Analyze and Rebuild Timeline")
        print("4 - Full Forensic JSON Report")
        print("5 - Exit")
        choice = input("Select an option: ").strip()
        if choice == "1":
            file_path = input("Enter the file path to calculate SHA256: ").strip()
            try:
                sha256_hash = calculate_sha256(file_path)
                print(f"SHA256: {sha256_hash}")
            except (FileNotFoundError, ValueError) as error:
                print(f"An error occurred: {error}")

        elif choice == "2":
            file_path = input("Enter the file path to extract metadata: ").strip()
            try:
                metadata = extract_metadata(file_path)
                print(json.dumps(metadata, indent=4))
            except (FileNotFoundError, ValueError) as error:
                print(f"An error occurred: {error}")

        elif choice == "3":
            log_path = input("Enter the log file path: ").strip()
            try:
                events = parse_logfile(log_path)
                timeline = build_timeline(events)
                print(json.dumps(timeline, indent=4))
            except (FileNotFoundError, ValueError) as error:
                print(f"An error occurred: {error}")

        elif choice == "4":
            file_path = input("Enter the file path to calculate SHA256: ").strip()
            log_path = input("Enter the log file path: ").strip()
            output_path = input("Enter the output path for the JSON report: ").strip()
            try:
                sha256_hash = calculate_sha256(file_path)
                metadata = extract_metadata(file_path)
                events = parse_logfile(log_path)
                timeline = build_timeline(events)
                report_data = {
                    "sha256": sha256_hash,
                    "metadata": metadata,
                    "timeline": timeline
                }
                result = generate_report(report_data, output_path)
                print(result)
            except (FileNotFoundError, ValueError) as error:
                print(f"An error occurred: {error}")

        elif choice == "5":
            break
        else:
            print("Invalid option. Please select a valid option.")


def calculate_sha256(file_path):
    file_path = pathlib.Path(file_path)
    if not file_path.is_file():
        raise FileNotFoundError(f"The file {file_path} does not exist.")
    with open(file_path, "rb") as file:
        hasher = hashlib.sha256()
        while True:
            chunk = file.read(4096)
            if not chunk:
                break
            hasher.update(chunk)
        return hasher.hexdigest()
            
        

def extract_metadata(file_path):
    file_path = pathlib.Path(file_path)
    if not file_path.is_file():
        raise FileNotFoundError(f"The file {file_path} does not exist.")
    file_stats = file_path.stat()
    modified_time = datetime.fromtimestamp(file_stats.st_mtime, tz=timezone.utc).isoformat()
    return {
        "filename": file_path.name,
        "filesize": file_stats.st_size,
        "extension": file_path.suffix,
        "modified_time": modified_time,
    }


def parse_logfile(log_path):
    log_path = pathlib.Path(log_path)
    if not log_path.is_file():
        raise FileNotFoundError(f"The log file {log_path} does not exist.")
    with open(log_path, "r", newline="") as file:
        reader = csv.DictReader(file)
        required_sections = ["timestamp", "name", "action", "status"]
        if not reader.fieldnames:
            raise ValueError("File is empty.")
        for section in required_sections:
            if section not in reader.fieldnames:
                raise ValueError(f'Missing required section "{section}" in log file.')
        events = []
        for row in reader:
            required_fields = ["timestamp", "name", "action", "status"]
            for field in required_fields:
                if row.get(field) is None or row[field].strip() == "":
                    raise ValueError(f'Missing required field "{field}" in log file.')
            datetime.fromisoformat(row["timestamp"])
            events.append(row)
        return events


def build_timeline(events):
    if not events:
        return []
    sorted_events = sorted(events, key=lambda event: datetime.fromisoformat(event["timestamp"]))
    timeline = []
    for event in sorted_events:
        entry = dict(event)
        if entry["status"].lower() in ["failed", "denied"] or entry["action"].lower() in ["delete_systems", "delete_files"]:
            entry["severity"] = "high"
        else:
            entry["severity"] = "low"
        timeline.append(entry)
    return timeline



def generate_report(report_data, output_path):
    with open(output_path, "w") as file:
        json.dump(report_data, file, indent=4)
    return f"Report generated at {output_path}"


if __name__ == "__main__":
    main()
