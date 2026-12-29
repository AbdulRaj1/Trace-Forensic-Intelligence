import pytest
import json
from project import calculate_sha256, extract_metadata, parse_logfile, build_timeline, generate_report

def test_calculate_sha256(tmp_path):
    file = tmp_path / "test.txt"
    file.write_text("Hello, World!")
    assert calculate_sha256(file) == "dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f"
    with pytest.raises(FileNotFoundError):
        calculate_sha256(tmp_path / "fake.txt")

def test_extract_metadata(tmp_path):
    file = tmp_path / "test.txt"
    file.write_text("Hello, World!")
    metadata = extract_metadata(file)
    assert "filesize" in metadata
    assert "modified_time" in metadata
    with pytest.raises(FileNotFoundError):
        extract_metadata(tmp_path / "fake.txt")

def test_parse_logfile(tmp_path):
    log_content = "timestamp,name,action,status\n2025-03-21T14:35:49+00:00,simon,login,success\n2025-06-04T22:42:18+00:00,raji,logout,failed\n"
    log_file = tmp_path / "log.csv"
    log_file.write_text(log_content)
    events = parse_logfile(log_file)
    assert len(events) == 2
    assert events[0]["name"] == "simon"
    assert events[0]["action"] == "login"
    assert events[0]["status"] == "success"
    with pytest.raises(FileNotFoundError):
        parse_logfile(tmp_path / "fake.csv")
    empty_file = tmp_path / "empty.csv"
    empty_file.write_text("")
    with pytest.raises(ValueError):
        parse_logfile(tmp_path / "empty.csv")

def test_build_timeline():
    events = [
         {"timestamp": "2025-06-04T22:42:18+00:00", "name": "raji", "action": "logout", "status": "failed"},
        {"timestamp": "2025-03-21T14:35:49+00:00", "name": "simon", "action": "login", "status": "success"}
    ]
    timeline = build_timeline(events)
    assert len(timeline) == 2
    assert timeline[0]["timestamp"] == "2025-03-21T14:35:49+00:00"
    assert timeline[1]["timestamp"] == "2025-06-04T22:42:18+00:00"
    assert timeline[0]["severity"] == "low"
    assert timeline[1]["severity"] == "high"

def test_generate_report(tmp_path):
    report_data = {
        "sha256": "dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f",
        "metadata": {
            "filename": "test.txt",
            "filesize": 13,
            "extension": ".txt",
            "modified_time": "2025-03-21T14:35:49+00:00"
        },
        "timeline": [
            {"timestamp": "2025-03-21T14:35:49+00:00", "name": "simon", "action": "login", "status": "success"},
            {"timestamp": "2025-06-04T22:42:18+00:00", "name": "raji", "action": "logout", "status": "failed"}
        ]
    }
    output_file = tmp_path / "report.json"
    result = generate_report(report_data, output_file)
    assert result == f"Report generated at {output_file}"
    with open(output_file, 'r') as file:
        report_content = json.load(file)
    assert report_content == report_data