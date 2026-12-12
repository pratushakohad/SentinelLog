# SentinelLog - Test Documentation

## Overview

This folder contains sample log files used to test the functionality and reliability of SentinelLog.

Each test file focuses on a specific feature or edge case. SentinelLog supports manual testing and automated testing through a PowerShell test runner.

## Test Cases

### 1. Brute-Force Detection
- `15min_test.log` - Tests failed login attempts within a 15-minute window.
- `exact_15min_test.log` - Tests the exact 15-minute time boundary.
- `two_attempts_test.log` - Checks that two attempts do not trigger the detection threshold.
- `duplicate_time_test.log` - Tests attempts with duplicate timestamps.

### 2. Log Parsing
- `blank_line_test.log` - Tests handling of blank log lines.
- `missing_level.log` - Tests entries with missing severity levels.
- `syslog_test.log` - Tests parsing of Syslog-formatted entries.

### 3. Duplicate Detection
- `duplicate_test.log` - Tests detection of repeated log entries.

### 4. IP Address Extraction and Validation
- `ip_extraction_test.log` - Tests IPv4 extraction from regular log messages.
- `ipv4_validation_test.log` - Tests valid and invalid IPv4 addresses.
- `ipv4_boundary_test.log` - Tests IPv4 octet boundary values.
- `ipv4_malformed_test.log` - Tests malformed IPv4 addresses.
- `syslog_ip_extraction_test.log` - Tests IP extraction from Syslog messages.

### 5. Severity Analysis
- `severity_test.log` - Tests log severity classification and scoring.

### 6. Unauthorized Access Detection
- `unauthorized_access_test.log` - Tests identification of unauthorized-access events.

### 7. Correlated Suspicious Activity
- `suspicious_activity_test.log` - Tests correlation between brute-force attempts and unauthorized-access events.

## Running Automated Tests

1. Open the SentinelLog project folder in VS Code.
2. Open the terminal in the project folder.
3. Compile the program:

   `g++ main.cpp -o main`

4. Run the automated test script:

   `.\run_tests.ps1`

5. Check the test results and final summary.

The automated test runner currently verifies eight cases:

- 15-minute brute-force detection.
- Exact 15-minute boundary detection.
- Two attempts not triggering an alert.
- Duplicate timestamp handling.
- IPv4 address validation.
- IPv4 boundary validation.
- Malformed IPv4 validation.
- Missing log file error handling.

The script displays PASS or FAIL for each test and provides a final count of passed and failed tests.

## Running Individual Tests

To run a specific test file manually, use:

`.\main tests/15min_test.log`

Replace the filename with the required test file.

To analyse the default sample log, run:

`.\main`

## Latest Automated Test Results

- Passed: 8
- Failed: 0