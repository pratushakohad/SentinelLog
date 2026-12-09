# SentinelLog – Test Documentation

## Overview
This folder contains sample log files used to test the functionality and reliability of SentinelLog.

Each test file focuses on a specific feature or edge case.

## Test Cases

### 1. Brute-Force Detection
- `15min_test.log` – Tests failed login attempts within a 15-minute window.
- `exact_15min_test.log` – Tests the exact 15-minute time boundary.
- `two_attempts_test.log` – Checks that two attempts do not trigger the detection threshold.
- `duplicate_time_test.log` – Tests attempts with duplicate timestamps.

### 2. Log Parsing
- `blank_line_test.log` – Tests handling of blank log lines.
- `missing_level.log` – Tests log entries with missing severity levels.
- `syslog_test.log` – Tests parsing of Syslog-formatted entries.

### 3. Duplicate Detection
- `duplicate_test.log` – Tests detection of repeated log entries.

### 4. IP Address Extraction and Validation
- `ip_extraction_test.log` – Tests extraction of IPv4 addresses from log messages.
- `ipv4_validation_test.log` – Tests valid and invalid IPv4 addresses.
- `ipv4_boundary_test.log` – Tests IPv4 octet boundary values.
- `ipv4_malformed_test.log` – Tests malformed IPv4 addresses.
- `syslog_ip_extraction_test.log` – Tests IP extraction from Syslog messages.

### 5. Severity Analysis
- `severity_test.log` – Tests log severity classification and scoring.

### 6. Unauthorized Access Detection
- `unauthorized_access_test.log` – Tests identification of unauthorized-access events.

### 7. Correlated Suspicious Activity
- `suspicious_activity_test.log` – Tests correlation between brute-force attempts and unauthorized-access events.

## Running Tests

1. Open the SentinelLog project in VS Code.
2. Select the required test file in `main.cpp` by changing the input filename.
3. Compile the program:

   `g++ main.cpp -o main`

4. Run the program:

   `.\main`

5. Compare the output with the expected behavior of the selected test case.

## Note
These are manual test cases using sample log files. Automated test execution and assertions are not yet implemented.