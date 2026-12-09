
$testFiles = @(
    "tests/15min_test.log",
    "tests/exact_15min_test.log",
    "tests/two_attempts_test.log",
    "tests/duplicate_time_test.log",
    "tests/nonexistent_test.log"
)

$passed = 0
$failed = 0

foreach ($testFile in $testFiles) {
    Write-Host "`nRunning test: $testFile" -ForegroundColor Cyan

    $output = & .\main $testFile 2>&1
    $exitCode = $LASTEXITCODE
    $outputText = $output -join "`n"

    if ($testFile -eq "tests/nonexistent_test.log") {
        if ($exitCode -eq 1 -and $outputText -match "Unable to open log file!") {
            Write-Host "PASS - Missing file error handling" -ForegroundColor Green
            $passed++
        }
        else {
            Write-Host "FAIL - Missing file was not handled correctly" -ForegroundColor Red
            $failed++
        }
        continue
    }

    if ($exitCode -ne 0) {
        Write-Host "FAIL - Program execution failed" -ForegroundColor Red
        $failed++
        continue
    }

    if ($testFile -eq "tests/15min_test.log") {
        if ($outputText -match "ALERT: IP 192\.168\.1\.200 made 3 or more failed login attempts within 15 minutes!") {
            Write-Host "PASS - 15-minute brute-force detection" -ForegroundColor Green
            $passed++
        }
        else {
            Write-Host "FAIL - Expected brute-force alert was missing" -ForegroundColor Red
            $failed++
        }
    }
    elseif ($testFile -eq "tests/exact_15min_test.log") {
        if ($outputText -match "ALERT: IP 192\.168\.1\.230 made 3 or more failed login attempts within 15 minutes!") {
            Write-Host "PASS - Exact 15-minute boundary detection" -ForegroundColor Green
            $passed++
        }
        else {
            Write-Host "FAIL - Exact 15-minute boundary alert was missing" -ForegroundColor Red
            $failed++
        }
    }
    elseif ($testFile -eq "tests/two_attempts_test.log") {
        if ($outputText -match "Total Failed Login Attempts\s*:\s*2" -and
            $outputText -match "Overall Security Status\s*:\s*NORMAL" -and
            $outputText -notmatch "ALERT: IP") {
            Write-Host "PASS - Two attempts do not trigger brute-force alert" -ForegroundColor Green
            $passed++
        }
        else {
            Write-Host "FAIL - Two attempts produced an incorrect result" -ForegroundColor Red
            $failed++
        }
    }
    elseif ($testFile -eq "tests/duplicate_time_test.log") {
        if ($outputText -match "ALERT: IP 192\.168\.1\.210 made 3 or more failed login attempts within 15 minutes!" -and
            $outputText -match "Duplicate Log Entries:\s*2" -and
            $outputText -match "Total Failed Login Attempts\s*:\s*3") {
            Write-Host "PASS - Duplicate timestamp handling" -ForegroundColor Green
            $passed++
        }
        else {
            Write-Host "FAIL - Duplicate timestamp test produced an incorrect result" -ForegroundColor Red
            $failed++
        }
    }
}

Write-Host "`n========== TEST SUMMARY =========="
Write-Host "Passed: $passed"
Write-Host "Failed: $failed"
