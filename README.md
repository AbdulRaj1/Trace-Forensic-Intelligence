 # Trace Forensic Intelligence
#### Video Demo:  <https://youtu.be/uKz9pGh4r2w?si=M67pLl3ID1PGuCTH>
#### Description:
TRACE Forensic Intelligence is a Python based tool designed to perform basic file and log analysis. The program allows users to calculate SHA-256 file hashes, extract metadata, analyze event log files, reconstruct chronological timelines, and generate JSON reports. The project was created to demonstrate how Python can be used to automate basic digital security tasks and organize information that may be useful during an investigation.

This program contains five primary functions:

1. **calculate_sha256():** Uses Python's hashlib library to calculate the SHA-256 hash of a file. SHA-256 is a cryptographic hash function that generates a fixed length digital footprint of the file's contents. The file is opened in binary mode and read in 4096 byte chunks to avoid loading the entire file into memory. This allows investigators to compare hashes against trusted reference values to help identify changes to digital evidence

2. **extract_metadata():** Uses pathlib and datetime to get a file's name, size, extension, and last modified timestamp. The timestamp is then converted into UTC format.

3. **parse_logfile():** Uses Python's csv library to read event logs. It then checks for required columns, validates that important fields are present, and verifies timestamp formatting.

4. **build_timeline():** Uses python's sorted() function and datetime to arrange events chronologically. It also assigns severity classifications based on the event status and action. Failed or denied events and deletion actions are flagged as high severity.

5. **generate_report():** Uses Python's json library to combine the file hash, metadata, and reconstructed timeline into a structured JSON report.

The main() function connects these functions through a menu command line interface(CLI). Users can choose individual analysis operations or generate a complete forensic report. 

I used several Python concepts throughout the project, including functions, dictionaries, lists, loops, conditional statements, exception handling, file operations, and external testing with pytest. I separated each major operation into its own function to make the program easier to work through and test.

For testing, I created test_project.py to verify that each function works as expected. The tests cover hash calculations, metadata extraction, log parsing, timeline recreation, report generation, and expected errors. I used pytest's tmp_path to create a temporary test files and pytest.raises() to verify exception handling.

One important design decision was using Python's built in libraries, including hashlib, pathlib, datetime, csv, and json. This allowed me to implement the main functionality without relying on additional dependencies. I also chose to process files in chunks when calculating hashes to improve memory efficiency.

TRACE is an educational project demonstrating foundational digital forensics concepts. Its metadata extraction does not establish a file's complete history, and its severity classifications use predefined rules rather than a complex detection system. SHA-256 hashing can help identify changes when compared against a trusted reference hash.

In the future, I would like to expand TRACE by supporting additional log formats, adding more analysis capabilities, improving event classification, and developing a more detailed JSON report.