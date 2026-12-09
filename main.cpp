#include <map>
#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <cctype>
#include <algorithm>
#include <sstream>
#include <ctime>
#include <stdexcept>
#include <set>
using namespace std;

struct LogEntry
{
    string timestamp;
    string level;
    int severityScore = 0;
    string message;
    string rawLine;
    string hostname;
    string processName;
    int processID;
    bool validTimestamp;
    bool validSyslog;
};
struct AnalysisResult
{
    bool fileOpened = false;
    vector<LogEntry> entries;
    map<string, int> ipCount;
    map<string, vector<long long>> ipTimeSeconds;
    int infoCount = 0;
    int warningCount = 0;
    int errorCount = 0;
    int criticalCount = 0;
    int debugCount = 0;
    int failedLoginCount = 0;
    int totalLines = 0;
    int duplicateLogCount = 0;
    int unclassifiedCount = 0;
    int suspiciousIPCount = 0;
    int highestAttempts = 0;
    string highestRiskIP = "None";
};
string detectLogLevel(const string &line)
{
    if (line.find("[INFO]") != string::npos ||
        line.find(" INFO ") != string::npos)
    {
        return "INFO";
    }
    else if (line.find("[WARNING]") != string::npos ||
             line.find(" WARNING ") != string::npos)
    {
        return "WARNING";
    }
    else if (line.find("[CRITICAL]") != string::npos ||
             line.find(" CRITICAL ") != string::npos)
    {
        return "CRITICAL";
    }
    else if (line.find("[ERROR]") != string::npos ||
             line.find(" ERROR ") != string::npos)
    {
        return "ERROR";
    }
    else if (line.find("[DEBUG]") != string::npos ||
             line.find(" DEBUG ") != string::npos)
    {
        return "DEBUG";
    }

    return "Unknown";
}
int calculateSeverityScore(const string &level)
{
    if (level == "DEBUG")
    {
        return 0;
    }
    else if (level == "INFO")
    {
        return 1;
    }
    else if (level == "WARNING")
    {
        return 2;
    }
    else if (level == "ERROR")
    {
        return 3;
    }
    else if (level == "CRITICAL")
    {
        return 4;
    }

    return -1;
}
vector<LogEntry> detectHighSeverityEvents(const vector<LogEntry> &entries)
{
    vector<LogEntry> highSeverityEvents;

    for (const auto &entry : entries)
    {
        if (entry.severityScore >= 3)
        {
            highSeverityEvents.push_back(entry);
        }
    }

    return highSeverityEvents;
}
vector<LogEntry> detectUnauthorizedAccessEvents(
    const vector<LogEntry> &entries)
{
    vector<LogEntry> unauthorizedEvents;

    for (const auto &entry : entries)
    {
        string message = entry.message;

        transform(message.begin(), message.end(), message.begin(),
                  [](unsigned char ch)
                  {
                      return tolower(ch);
                  });
        if (message.rfind("no ", 0) == 0)
        {
            continue;
        }
        if (message.find("unauthorized access") != string::npos ||
            message.find("access denied") != string::npos ||
            message.find("permission denied") != string::npos ||
            message.find("insufficient privileges") != string::npos)
        {
            unauthorizedEvents.push_back(entry);
        }
    }

    return unauthorizedEvents;
}
bool isValidIPAddress(const string &ipAddress);
string extractIPFromMessage(const string &message)
{
    vector<string> markers = {
        "from ",
        "source IP: ",
        "source ip: ",
        "IP: ",
        "ip: "};

    for (const auto &marker : markers)
    {
        size_t ipPosition = message.find(marker);

        if (ipPosition == string::npos)
        {
            continue;
        }

        ipPosition += marker.length();

        size_t ipEnd = message.find_first_of(" \t,;)]}", ipPosition);

        string ipAddress = message.substr(
            ipPosition, ipEnd - ipPosition);
        while (!ipAddress.empty() &&
               (ipAddress.back() == '.' ||
                ipAddress.back() == ')' ||
                ipAddress.back() == ']' ||
                ipAddress.back() == '}'))
        {
            ipAddress.pop_back();
        }
        if (isValidIPAddress(ipAddress))
        {
            return ipAddress;
        }
    }

    return "";
}
vector<string> detectCorrelatedSuspiciousIPs(
    const vector<string> &bruteForceIPs,
    const vector<LogEntry> &unauthorizedEvents)
{
    vector<string> correlatedIPs;

    for (const auto &entry : unauthorizedEvents)
    {
        string ipAddress = extractIPFromMessage(entry.message);

        if (ipAddress.empty())
        {
            continue;
        }

        if (find(bruteForceIPs.begin(), bruteForceIPs.end(),
                 ipAddress) != bruteForceIPs.end() &&
            find(correlatedIPs.begin(), correlatedIPs.end(),
                 ipAddress) == correlatedIPs.end())
        {
            correlatedIPs.push_back(ipAddress);
        }
    }

    return correlatedIPs;
}
string detectTimestamp(const string &line)
{
    if (line.length() >= 21 && line[0] == '[' && line[20] == ']')
    {
        return line.substr(1, 19);
    }
    else if (line.length() >= 20 && line[10] == 'T' && line[19] == ' ')
    {
        string timestamp = line.substr(0, 19);
        timestamp[10] = ' ';
        return timestamp;
    }

    return "Unknown";
}
string extractMessage(const string &line)
{
    size_t messageStart;

    if (line.length() >= 21 && line[0] == '[' && line[20] == ']')
    {
        size_t position = line.find("] ", 20);

        if (position == string::npos)
        {
            return line;
        }

        messageStart = position + 2;
    }
    else if (line.length() >= 20 && line[10] == 'T' && line[19] == ' ')
    {
        messageStart = 20;
    }
    else
    {
        return line;
    }

    if (detectLogLevel(line) != "Unknown")
    {
        size_t levelEnd = line.find(" ", messageStart);

        if (levelEnd != string::npos)
        {
            return line.substr(levelEnd + 1);
        }
    }

    return line.substr(messageStart);
}

LogEntry parseLogLine(const string &line)
{
    LogEntry entry;
    entry.rawLine = line;
    entry.timestamp = "Unknown";
    entry.level = "Unknown";
    entry.message = "";
    entry.hostname = "";
    entry.processName = "";
    entry.processID = 0;
    entry.validTimestamp = false;
    entry.validSyslog = false;
    entry.timestamp = detectTimestamp(line);

    entry.validTimestamp = (entry.timestamp != "Unknown");
    return entry;
}

LogEntry parseSyslogLine(const string &line)
{
    LogEntry entry;
    entry.rawLine = line;
    entry.timestamp = "Unknown";
    entry.level = "Unknown";
    entry.hostname = "";
    entry.processName = "";
    entry.processID = 0;
    entry.message = "";
    entry.validTimestamp = false;
    entry.validSyslog = false;
    int priority = -1;
    int severity = -1;
    size_t priEnd = string::npos;
    if (line.length() > 3 && line[0] == '<')
    {
        priEnd = line.find('>');

        if (priEnd != string::npos)
        {
            string priorityText = line.substr(1, priEnd - 1);

            if (!priorityText.empty() &&
                priorityText.length() <= 3 &&
                all_of(priorityText.begin(), priorityText.end(),
                       [](unsigned char c)
                       {
                           return isdigit(c);
                       }))
            {
                priority = stoi(priorityText);

                if (priority < 0 || priority > 191)
                {
                    priority = -1;
                }
            }
        }
    }
    if (priority != -1)
    {
        severity = priority % 8;
    }
    entry.validSyslog = (priority != -1);
    if (priority != -1 && line.length() >= priEnd + 17)
    {
        entry.timestamp = line.substr(priEnd + 1, 15);
    }
    else
    {
        entry.timestamp = "Unknown";
    }
    if (severity == 0)
    {
        entry.level = "Emergency";
    }
    else if (severity == 1)
    {
        entry.level = "Alert";
    }
    else if (severity == 2)
    {
        entry.level = "Critical";
    }
    else if (severity == 3)
    {
        entry.level = "Error";
    }
    else if (severity == 4)
    {
        entry.level = "Warning";
    }
    else if (severity == 5)
    {
        entry.level = "Notice";
    }
    else if (severity == 6)
    {
        entry.level = "Informational";
    }
    else if (severity == 7)
    {
        entry.level = "Debug";
    }
    if (entry.level == "Emergency" ||
        entry.level == "Alert" ||
        entry.level == "Critical" ||
        entry.level == "Error")
    {
        entry.level = "ERROR";
    }
    else if (entry.level == "Warning")
    {
        entry.level = "WARNING";
    }
    else if (entry.level == "Notice" ||
             entry.level == "Informational")
    {
        entry.level = "INFO";
    }
    else if (entry.level == "Debug")
    {
        entry.level = "DEBUG";
    }
    size_t fieldsStart = priEnd + 17;

    if (entry.validSyslog && line.length() > fieldsStart)
    {
        istringstream syslogStream(line.substr(fieldsStart));

        string processInfo;

        syslogStream >> entry.hostname;
        syslogStream >> processInfo;

        size_t pidStart = processInfo.find('[');

        if (pidStart != string::npos)
        {
            entry.processName = processInfo.substr(0, pidStart);
            size_t pidEnd = processInfo.find(']');
            if (pidEnd != string::npos)
            {
                string pidText = processInfo.substr(pidStart + 1, pidEnd - pidStart - 1);

                try
                {
                    entry.processID = stoi(pidText);

                    if (pidText.empty() || to_string(entry.processID) != pidText)
                    {
                        entry.processID = -1;
                    }
                }
                catch (const invalid_argument &)
                {
                    entry.processID = -1;
                }
                catch (const out_of_range &)
                {
                    entry.processID = -1;
                }
            }
            else
            {
                entry.processID = -1;
            }
        }
        else
        {
            if (!processInfo.empty() && processInfo.back() == ':')
            {
                processInfo.pop_back();
            }

            entry.processName = processInfo;
        }
        string message;

        getline(syslogStream, message);

        if (!message.empty() && message[0] == ' ')
        {
            message.erase(0, 1);
        }

        entry.message = message;
    }
    return entry;
}
void displayLogEntry(const LogEntry &entry, int entryNumber)
{
    cout << "\n========== LOG ENTRY #" << entryNumber
         << " ==========" << endl;

    cout << "Timestamp: " << entry.timestamp << endl;

    cout << "Raw Log Entry: " << entry.rawLine << endl;

    if (entry.validSyslog)
    {
        cout << "Log Format: Syslog" << endl;
        cout << "Log Level: " << entry.level << endl;
        cout << "Hostname: " << entry.hostname << endl;
        cout << "Process Name: " << entry.processName << endl;
        cout << "Process ID: " << entry.processID << endl;
        cout << "Message: " << entry.message << endl;
    }
    else
    {
        cout << "Log Format: Regular" << endl;
        cout << "Log Level: " << entry.level << endl;
        cout << "Message: " << entry.message << endl;
    }
    cout << "Severity Score: " << entry.severityScore << endl;
    cout << "Valid Syslog: "
         << (entry.validSyslog ? "Yes" : "No") << endl;

    cout << "Valid Timestamp: "
         << (entry.validTimestamp ? "Yes" : "No") << endl;
}
long long daysFromDate(int year, int month, int day)
{
    year -= (month <= 2);

    int era = (year >= 0 ? year : year - 399) / 400;
    unsigned int yearOfEra = year - era * 400;

    unsigned int dayOfYear =
        (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;

    unsigned int dayOfEra =
        yearOfEra * 365 + yearOfEra / 4 -
        yearOfEra / 100 + dayOfYear;

    return era * 146097LL + dayOfEra;
}

void analyzeIPAddresses(AnalysisResult &result)
{
    result.suspiciousIPCount = 0;
    result.highestAttempts = 0;
    result.highestRiskIP = "None";

    for (const auto &entry : result.ipCount)
    {
        if (entry.second >= 3)
        {
            result.suspiciousIPCount++;
        }

        if (entry.second > result.highestAttempts)
        {
            result.highestAttempts = entry.second;
            result.highestRiskIP = entry.first;
        }
    }
}

string determineSecurityStatus(const AnalysisResult &result)
{
    if (result.suspiciousIPCount > 0)
    {
        return "ALERT";
    }

    return "NORMAL";
}
vector<string> detectBruteForceAttempts(const AnalysisResult &result)
{
    vector<string> detectedIPs;

    for (const auto &entry : result.ipTimeSeconds)
    {
        vector<long long> times = entry.second;
        sort(times.begin(), times.end());

        for (int i = 0; i < times.size(); i++)
        {
            int attemptsWithinWindow = 1;

            for (int j = i + 1; j < times.size(); j++)
            {
                if (times[j] - times[i] <= 900)
                {
                    attemptsWithinWindow++;
                }
                else
                {
                    break;
                }
            }

            if (attemptsWithinWindow >= 3)
            {
                detectedIPs.push_back(entry.first);
                break;
            }
        }
    }

    return detectedIPs;
}
bool isValidIPAddress(const string &ipAddress)
{
    if (ipAddress.empty() || ipAddress.front() == '.' || ipAddress.back() == '.')
    {
        return false;
    }

    stringstream ss(ipAddress);
    string part;
    int parts = 0;

    while (getline(ss, part, '.'))
    {
        if (part.empty() || part.length() > 3)
        {
            return false;
        }

        for (char ch : part)
        {
            if (!isdigit(static_cast<unsigned char>(ch)))
            {
                return false;
            }
        }

        int number = stoi(part);

        if (number > 255)
        {
            return false;
        }

        parts++;
    }

    return parts == 4;
}
AnalysisResult analyzeLogFile(const string &filename)
{
    AnalysisResult result;

    ifstream file(filename);

    if (!file.is_open())
    {
        cout << "Unable to open log file!" << endl;
        return result;
    }
    result.fileOpened = true;
    string line;
    set<string> seenLogLines;
    string timestamp;
    bool validTimestamp = false;
    bool validFormat = true;
    string ipAddress = " ";

    while (getline(file, line))
    {
        result.totalLines++;
        if (line.empty() || all_of(line.begin(), line.end(), [](unsigned char ch)
                                   { return isspace(ch); }))
        {
            continue;
        }

        if (!seenLogLines.insert(line).second)
        {
            result.duplicateLogCount++;
        }

        validFormat = true;

        LogEntry entry;

        if (!line.empty() && line[0] == '<')
        {
            entry = parseSyslogLine(line);
        }
        else
        {
            entry = parseLogLine(line);
        }
        if (!line.empty() && line[0] == '<')
        {
            string syslogTimestamp = entry.timestamp;

            string months[] = {
                "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

            int monthNumber = 0;

            for (int i = 0; i < 12; i++)
            {
                if (syslogTimestamp.substr(0, 3) == months[i])
                {
                    monthNumber = i + 1;
                    break;
                }
            }

            if (monthNumber != 0 && syslogTimestamp.length() == 15)
            {
                time_t now = time(nullptr);
                tm *currentTime = localtime(&now);
                int currentYear = currentTime->tm_year + 1900;

                string month = (monthNumber < 10 ? "0" : "") + to_string(monthNumber);
                string day = syslogTimestamp.substr(4, 2);

                if (day[0] == ' ')
                {
                    day = "0" + day.substr(1);
                }

                entry.timestamp = to_string(currentYear) + "-" +
                                  month + "-" + day + " " +
                                  syslogTimestamp.substr(7, 8);

                entry.validTimestamp = true;
            }
        }

        timestamp = entry.timestamp;
        validTimestamp = entry.validTimestamp;

        if (validTimestamp)
        {
            for (int i = 0; i < timestamp.length(); i++)
            {
                if (i == 4 || i == 7)
                {
                    if (timestamp[i] != '-')
                        validFormat = false;
                }
                else if (i == 10)
                {
                    if (timestamp[i] != ' ')
                        validFormat = false;
                }
                else if (i == 13 || i == 16)
                {
                    if (timestamp[i] != ':')
                        validFormat = false;
                }
                else
                {
                    if (!isdigit(static_cast<unsigned char>(timestamp[i])))
                        validFormat = false;
                }
            }
        }

        if (!validFormat)
        {
            validTimestamp = false;
            timestamp = "Unknown";
        }

        entry.timestamp = timestamp;
        entry.validTimestamp = validTimestamp;

        if (validTimestamp && validFormat)
        {
            int month = stoi(timestamp.substr(5, 2));
            int day = stoi(timestamp.substr(8, 2));
            int hour = stoi(timestamp.substr(11, 2));
            int minute = stoi(timestamp.substr(14, 2));
            int second = stoi(timestamp.substr(17, 2));

            if (month < 1 || month > 12 ||
                day < 1 || day > 31 ||
                hour < 0 || hour > 23 ||
                minute < 0 || minute > 59 ||
                second < 0 || second > 59)
            {
                validTimestamp = false;
                timestamp = "Unknown";
            }

            if (validTimestamp)
            {
                int year = stoi(timestamp.substr(0, 4));

                bool leapYear = (year % 400 == 0) ||
                                (year % 4 == 0 && year % 100 != 0);

                int daysInMonth[] = {
                    31, leapYear ? 29 : 28, 31, 30,
                    31, 30, 31, 31, 30, 31, 30, 31};

                if (year < 1 || day > daysInMonth[month - 1])
                {
                    validTimestamp = false;
                    timestamp = "Unknown";
                }
            }
        }

        entry.timestamp = timestamp;
        entry.validTimestamp = validTimestamp;

        long long totalSeconds = -1;

        if (validTimestamp)
        {
            int hour = stoi(timestamp.substr(11, 2));
            int minute = stoi(timestamp.substr(14, 2));
            int second = stoi(timestamp.substr(17, 2));
            int dateYear = stoi(timestamp.substr(0, 4));
            int dateMonth = stoi(timestamp.substr(5, 2));
            int dateDay = stoi(timestamp.substr(8, 2));

            totalSeconds = (daysFromDate(dateYear, dateMonth, dateDay) * 86400LL) + (hour * 3600LL) + (minute * 60LL) + second;
        }

        if (line[0] == '<')
        {
        }
        else
        {
            entry.message = extractMessage(line);
            entry.level = detectLogLevel(line);
        }
        entry.severityScore = calculateSeverityScore(entry.level);
        result.entries.push_back(entry);

        if (entry.level == "INFO")
        {
            result.infoCount++;
        }
        else if (entry.level == "WARNING")
        {
            result.warningCount++;
        }
        else if (entry.level == "CRITICAL")
        {
            result.criticalCount++;
        }
        else if (entry.level == "ERROR")
        {
            result.errorCount++;
        }
        else if (entry.level == "DEBUG")
        {
            result.debugCount++;
        }
        else
        {
            result.unclassifiedCount++;
        }

        bool failedLogin =
            (line.find("Failed login attempt") != string::npos ||
             line.find("Failed password") != string::npos);

        if (line[0] == '<' && !entry.validSyslog)
        {
            failedLogin = false;
        }

        if (failedLogin)
        {
            result.failedLoginCount++;

            size_t ipPosition = line.find("from ");

            if (ipPosition != string::npos)
            {
                size_t ipEnd = line.find_first_of(" \t", ipPosition + 5);

                ipAddress = line.substr(ipPosition + 5, ipEnd - (ipPosition + 5));

                if (isValidIPAddress(ipAddress))
                {
                    result.ipCount[ipAddress]++;

                    if (validTimestamp)
                    {
                        result.ipTimeSeconds[ipAddress].push_back(totalSeconds);
                    }
                }
            }
        }
    }
    file.close();

    analyzeIPAddresses(result);

    return result;
}

int main(int argc, char *argv[])
{
    string filename = "sample.log";

    if (argc > 1)
    {
        filename = argv[1];
    }

    AnalysisResult result = analyzeLogFile(filename);
    if (!result.fileOpened)
    {
        return 1;
    }

    vector<LogEntry> highSeverityEvents =
        detectHighSeverityEvents(result.entries);
    vector<LogEntry> unauthorizedEvents =
        detectUnauthorizedAccessEvents(result.entries);
    vector<string> bruteForceIPs =
        detectBruteForceAttempts(result);

    vector<string> correlatedIPs =
        detectCorrelatedSuspiciousIPs(bruteForceIPs, unauthorizedEvents);
    cout << "\n========== HIGH SEVERITY EVENTS ==========" << endl;

    if (highSeverityEvents.empty())
    {
        cout << "No high-severity events detected." << endl;
    }
    else
    {
        for (const auto &entry : highSeverityEvents)
        {
            cout << "Log Level: " << entry.level << endl;
            cout << "Severity Score: " << entry.severityScore << endl;
            cout << "Message: " << entry.message << endl;
            cout << "-----------------------------------" << endl;
        }
    }
    for (int i = 0; i < result.entries.size(); i++)
    {
        displayLogEntry(result.entries[i], i + 1);
    }

    for (const string &ip : bruteForceIPs)
    {
        cout << "ALERT: IP " << ip
             << " made 3 or more failed login attempts within 15 minutes!"
             << endl;
    }
    cout << "\n========== UNAUTHORIZED ACCESS EVENTS ==========" << endl;

    if (unauthorizedEvents.empty())
    {
        cout << "No unauthorized access events detected." << endl;
    }
    else
    {
        for (const auto &entry : unauthorizedEvents)
        {
            cout << "Log Level: " << entry.level << endl;
            cout << "Message: " << entry.message << endl;
            cout << "-----------------------------------" << endl;
        }
    }
    cout << "\n========== CORRELATED SUSPICIOUS ACTIVITY ==========" << endl;

    if (correlatedIPs.empty())
    {
        cout << "No correlated suspicious activity detected." << endl;
    }
    else
    {
        for (const auto &ip : correlatedIPs)
        {
            cout << "SUSPICIOUS ACTIVITY DETECTED!" << endl;
            cout << "Source IP: " << ip << endl;
            cout << "Reason: Brute-force attempts combined with unauthorized access."
                 << endl;
            cout << "-----------------------------------" << endl;
        }
    }
    cout << "\n========== IP Address Analysis ==========" << endl;

    for (auto entry : result.ipCount)
    {
        cout << "IP Address: " << entry.first
             << " | Failed Attempts: " << entry.second << endl;

        if (entry.second >= 5)
        {
            cout << "Risk Level: HIGH" << endl;
        }
        else if (entry.second >= 3)
        {
            cout << "Risk Level: MEDIUM" << endl;
        }
        else
        {
            cout << "Risk Level: LOW" << endl;
        }

        if (entry.second >= 3)
        {
            cout << "WARNING: Repeated failed login attempts detected!" << endl;
            cout << "Source IP: " << entry.first << endl;
            cout << "Attempts: " << entry.second << endl;
        }
    }

    cout << "\n============ SECURITY SUMMARY =============\n";
    cout << "Total Failed Login Attempts : " << result.failedLoginCount << endl;
    cout << "Duplicate Log Entries: " << result.duplicateLogCount << endl;
    cout << "Suspicious IP Addresses :" << result.suspiciousIPCount << endl;
    cout << "Highest Risk IP :" << result.highestRiskIP << endl;
    cout << "Highest Failed Attempts :" << result.highestAttempts << endl;
    cout << "Overall Security Status : "
         << determineSecurityStatus(result) << endl;

    cout << "\n========== SentinelLog Analysis ==========" << endl;
    cout << "INFO entries  :" << result.infoCount << endl;
    cout << "WARNING entries  :" << result.warningCount << endl;
    cout << "ERROR entries  :" << result.errorCount << endl;
    cout << "CRITICAL entries  :" << result.criticalCount << endl;
    cout << "DEBUG entries  :" << result.debugCount << endl;
    cout << "Failed login attempts  :" << result.failedLoginCount << endl;

    if (result.suspiciousIPCount > 0)
    {
        cout << "ALERT : Possible suspicious login activity detected!" << endl;
    }

    cout << "Unclassified entries  :" << result.unclassifiedCount << endl;
    cout << "Total log lines  :" << result.totalLines << endl;
    cout << "Classified entries :"
         << result.infoCount + result.warningCount +
                result.errorCount + result.criticalCount + result.debugCount
         << endl;

    return 0;
}
