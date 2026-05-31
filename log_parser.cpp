
#include <iostream>
#include <fstream>
#include <string>
#include <regex>
#include <vector>
#include <map>
#include <algorithm>
#include <iomanip>
#include <cstdlib>
#include <thread>
#include <cstdio>
#include <functional>
#include <clocale>
#include <filesystem>
#include <cctype>
using namespace std;
namespace fs = std::filesystem;
//Структура описывает 1 строку access.log
struct AccessLogEntry {
    string ip;
    string ident;
    string user;
    string datetime;
    string method;
    string uri;
    string protocol;
    string referer;
    string userAgent;
    int status;
    long long size;
};
// Структура описывает 1 строку error.log
struct ErrorLogEntry {
    string datetime;
    string level;
    string clientIp;
    string message;
};
// хранит в себе статаистику 
struct Statistics {
    int totalLines = 0;
    int invalidLines = 0;
    int accessCount = 0;
    int errorCount = 0;
    int accessErrors = 0;
    int apacheErrors = 0;
    long long traffic = 0;

    map<int, int> statusCount;
    map<string, int> accessIpCount;
    map<string, int> errorIpCount;
    map<string, int> levelCount;
};
//структура для многопоточности, каждый поток обрабатывает свою часть, после чего все результаты объединяются
struct WorkerResult {
    vector<AccessLogEntry> accessEntries;
    vector<ErrorLogEntry> errorEntries;
    Statistics stats;
};
// Функция проверяет заканчивается ли строка на определенное окончание .gz
bool endsWith(const string& text, const string& ending) {
    return ending.size() <= text.size() && equal(ending.rbegin(), ending.rend(), text.rbegin());
}
// Функция убирает символы переноса строки в конце
void trimEnd(string& text) {
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
}
// функция для безопасной записи текста в sql
string sqlEscape(const string& text) {
    string result;
    for (char c : text) result += (c == '\'') ? "''" : string(1, c);
    return result;
}
// построчно читает .log файл
bool readTextFile(const string& path, vector<string>& lines) {
    ifstream file(path.c_str());
    if (!file.is_open()) return false;
    string line;
    while (getline(file, line)) {
        trimEnd(line);
        lines.push_back(line);
    }
    return true;
}
// читает сжатый .gz файл через утилиту gzip.
bool readGzFile(const string& path, vector<string>& lines) {
    string command = "gzip -dc \"" + path + "\"";
#ifdef _WIN32
    FILE* pipe = _popen(command.c_str(), "r");
#else
    FILE* pipe = popen(command.c_str(), "r");
#endif
    if (!pipe) return false;
    char buffer[4096];
    string line;
    while (fgets(buffer, sizeof(buffer), pipe) != NULL) {
        line += buffer;
        if (!line.empty() && line.back() == '\n') {
            trimEnd(line);
            lines.push_back(line);
            line.clear();
        }
    }
    if (!line.empty()) {
        trimEnd(line);
        lines.push_back(line);
    }
#ifdef _WIN32
    int result = _pclose(pipe);
#else
    int result = pclose(pipe);
#endif
    return result == 0;
}
// Выбирает способ чтения по расширению файла. Если файл заканчивается на .gz, то выполняется readGzFile. Если же .log, то readTextFile

bool readLogFile(const string& path, vector<string>& lines) {
    if (endsWith(path, ".gz")) {
        return readGzFile(path, lines);
    }
    return readTextFile(path, lines);
}
// функция пытается разобрать строку как access.log
bool parseAccess(const string& line, AccessLogEntry& entry) {
    static const regex re(R"ACCESS(^(\S+) (\S+) (\S+) \[([^\]]+)\] "([A-Z]+) ([^"]*) (HTTP/[0-9.]+)" ([0-9]{3}) (\S+) "([^"]*)" "([^"]*)")ACCESS");
    smatch m;
    if (!regex_search(line, m, re)) return false;
    entry.ip = m[1];
    entry.ident = m[2];
    entry.user = m[3];
    entry.datetime = m[4];
    entry.method = m[5];
    entry.uri = m[6];
    entry.protocol = m[7];
    entry.status = stoi(m[8]);
    string sizeText = m[9];
    entry.size = (sizeText == "-") ? 0 : stoll(sizeText);
    entry.referer = m[10];
    entry.userAgent = m[11];
    return true;
}
// Парсинг error log
bool parseError(const string& line, ErrorLogEntry& entry) {
    static const regex withClient(R"ERROR1(^\[([^\]]+)\] \[([^\]]+)\] \[client ([^\]]+)\] (.*))ERROR1");
    static const regex withoutClient(R"ERROR2(^\[([^\]]+)\] \[([^\]]+)\] (.*))ERROR2");
    smatch m;
    if (regex_search(line, m, withClient)) {
        entry.datetime = m[1];
        entry.level = m[2];
        entry.clientIp = m[3];
        entry.message = m[4];
        return true;
    }
    if (regex_search(line, m, withoutClient)) {
        entry.datetime = m[1];
        entry.level = m[2];
        entry.clientIp = "-";
        entry.message = m[3];
        return true;
    }
    return false;
}
// функция вызывается после успешного парсинга строки access log
// Обновляет статистику после успешного разбора access-записи.
void updateAccessStats(const AccessLogEntry& entry, Statistics& stats) {
    stats.accessCount++;
    stats.statusCount[entry.status]++;
    stats.accessIpCount[entry.ip]++;
    stats.traffic += entry.size;
    if (entry.status >= 400) stats.accessErrors++;
}
// функция вызывается после успешного парсинга строки error log
// Обновляет статистику после успешного разбора error-записи.
void updateErrorStats(const ErrorLogEntry& entry, Statistics& stats) {
    stats.errorCount++;
    stats.errorIpCount[entry.clientIp]++;
    stats.levelCount[entry.level]++;
    if (entry.level.find("error") != string::npos) stats.apacheErrors++;
}
// обработка части строк в потоке
void processPart(const vector<string>& lines, size_t begin, size_t end, WorkerResult& result) {
    for (size_t i = begin; i < end; ++i) {
        result.stats.totalLines++;
        if (lines[i].empty()) {
            result.stats.invalidLines++;
            continue;
        }
        AccessLogEntry accessEntry;
        ErrorLogEntry errorEntry;
        if (parseAccess(lines[i], accessEntry)) {
            result.accessEntries.push_back(accessEntry);
            updateAccessStats(accessEntry, result.stats);
        } else if (parseError(lines[i], errorEntry)) {
            result.errorEntries.push_back(errorEntry);
            updateErrorStats(errorEntry, result.stats);
        } else {
            result.stats.invalidLines++;
        }
    }
}
//объединяет результаты потоков
template <typename K>
void mergeMap(map<K, int>& target, const map<K, int>& source) {
    for (const auto& item : source) {
        target[item.first] += item.second;
    }
}
//объединяет статистики потоков
void mergeStats(Statistics& total, const Statistics& part) {
    total.totalLines += part.totalLines;
    total.invalidLines += part.invalidLines;
    total.accessCount += part.accessCount;
    total.errorCount += part.errorCount;
    total.accessErrors += part.accessErrors;
    total.apacheErrors += part.apacheErrors;
    total.traffic += part.traffic;
    mergeMap(total.statusCount, part.statusCount);
    mergeMap(total.accessIpCount, part.accessIpCount);
    mergeMap(total.errorIpCount, part.errorIpCount);
    mergeMap(total.levelCount, part.levelCount);
}
// сохранение access log в sqlite базу
bool saveToDatabase(const vector<AccessLogEntry>& accessEntries, const vector<ErrorLogEntry>& errorEntries, const string& databasePath) {
    string sqlPath = "import_logs.sql";
    ofstream sql(sqlPath.c_str());
    if (!sql.is_open()) {
        cerr << "Ошибка: не удалось создать временный SQL-файл.\n";
        return false;
    }
    sql << "DROP TABLE IF EXISTS access_logs;\nDROP TABLE IF EXISTS error_logs;\n";
    sql << "CREATE TABLE access_logs (id INTEGER PRIMARY KEY AUTOINCREMENT,ip TEXT,ident TEXT,user_name TEXT,datetime TEXT,method TEXT,uri TEXT,protocol TEXT,status INTEGER,size INTEGER,referer TEXT,user_agent TEXT);\n";
    sql << "CREATE TABLE error_logs (id INTEGER PRIMARY KEY AUTOINCREMENT,datetime TEXT,level TEXT,client_ip TEXT,message TEXT);\n";
    for (const auto& e : accessEntries) {
        sql << "INSERT INTO access_logs (ip,ident,user_name,datetime,method,uri,protocol,status,size,referer,user_agent) VALUES (";
        sql << "'" << sqlEscape(e.ip) << "','" << sqlEscape(e.ident) << "','" << sqlEscape(e.user) << "','" << sqlEscape(e.datetime) << "',";
        sql << "'" << sqlEscape(e.method) << "','" << sqlEscape(e.uri) << "','" << sqlEscape(e.protocol) << "'," << e.status << "," << e.size << ",";
        sql << "'" << sqlEscape(e.referer) << "','" << sqlEscape(e.userAgent) << "');\n";
    }
    for (const auto& e : errorEntries) {
        sql << "INSERT INTO error_logs (datetime,level,client_ip,message) VALUES (";
        sql << "'" << sqlEscape(e.datetime) << "','" << sqlEscape(e.level) << "','" << sqlEscape(e.clientIp) << "','" << sqlEscape(e.message) << "');\n";
    }
    sql.close();
    string command = "sqlite3 \"" + databasePath + "\" < \"" + sqlPath + "\"";
    int result = system(command.c_str());
    remove(sqlPath.c_str());
    if (result != 0) cerr << "Error: cannot create SQLite database. Check sqlite3.\n";
    return result == 0;
}
// сортировка по значениям
template <typename K>
vector<pair<K, int>> sortByValue(const map<K, int>& data) {
    vector<pair<K, int>> result(data.begin(), data.end());
    sort(result.begin(), result.end(), [](const pair<K, int>& a, const pair<K, int>& b) { return a.second > b.second; });
    return result;
}
// Печатает собранную статистику в консоль
void printStats(const Statistics& s, int threadCount) {
    cout << "\nSTATISTICS\n";
    cout << left << setw(35) << "Threads:" << threadCount << "\n";
    cout << left << setw(35) << "Total lines:" << s.totalLines << "\n";
    cout << left << setw(35) << "Access log records:" << s.accessCount << "\n";
    cout << left << setw(35) << "Error log records:" << s.errorCount << "\n";
    cout << left << setw(35) << "Invalid lines:" << s.invalidLines << "\n";
    if (s.accessCount > 0) {
        cout << "\nACCESS LOG\n";
        cout << left << setw(35) << "Total traffic:" << s.traffic << " bytes\n";
        cout << left << setw(35) << "Responses with errors >= 400:" << s.accessErrors << "\n";
        cout << "\nHTTP status codes:\n";
        for (const auto& item : s.statusCount) cout << item.first << " : " << item.second << "\n";
        cout << "\nTop-5 IP by requests:\n";
        auto topIp = sortByValue(s.accessIpCount);
        for (size_t i = 0; i < topIp.size() && i < 5; ++i) cout << topIp[i].first << " : " << topIp[i].second << "\n";
    }
    if (s.errorCount > 0) {
        cout << "\nERROR LOG\n";
        cout << left << setw(35) << "Messages with error level:" << s.apacheErrors << "\n";
        cout << "\nMessage levels:\n";
        for (const auto& item : s.levelCount) cout << item.first << " : " << item.second << "\n";
        cout << "\nTop-5 IP by errors:\n";
        auto topIp = sortByValue(s.errorIpCount);
        for (size_t i = 0; i < topIp.size() && i < 5; ++i) cout << topIp[i].first << " : " << topIp[i].second << "\n";
    }
}
// Полностью обрабатывает один файл и добавляет результат в общие массивы.
bool processOneFile(const string& path, vector<AccessLogEntry>& allAccessEntries, vector<ErrorLogEntry>& allErrorEntries, Statistics& totalStats) {
    vector<string> lines;
    cout << "\nReading file: " << path << "\n";
    if (!readLogFile(path, lines)) {
        cerr << "Error: cannot read file: " << path << "\n";
        return false;
    }
    if (lines.empty()) {
        cerr << "Warning: file is empty: " << path << "\n";
        return false;
    }
    unsigned int hardwareThreads = thread::hardware_concurrency();
    if (hardwareThreads == 0) hardwareThreads = 2;
    size_t threadCount = min<size_t>(hardwareThreads, lines.size());
    vector<thread> threads;
    vector<WorkerResult> results(threadCount);
    size_t blockSize = lines.size() / threadCount;
    size_t remainder = lines.size() % threadCount;
    size_t begin = 0;
    for (size_t i = 0; i < threadCount; ++i) {
        size_t end = begin + blockSize + (i < remainder ? 1 : 0);
        threads.push_back(thread(processPart, cref(lines), begin, end, ref(results[i])));
        begin = end;
    }
    for (auto& t : threads) t.join();
    for (const auto& r : results) {
        allAccessEntries.insert(allAccessEntries.end(), r.accessEntries.begin(), r.accessEntries.end());
        allErrorEntries.insert(allErrorEntries.end(), r.errorEntries.begin(), r.errorEntries.end());
        mergeStats(totalStats, r.stats);
    }
    return true;
}
// Возвращает копию строки в нижнем регистре.
string toLowerCopy(string text) {
    for (char& c : text) c = static_cast<char>(tolower(static_cast<unsigned char>(c)));
    return text;
}
// Проверяет, относится ли файл к семейству access или error логов.
bool isLogFamilyFile(const string& filename) {
    string name = toLowerCopy(filename);

    bool hasLogName =
        name.find("access") != string::npos ||
        name.find("error") != string::npos;

    if (!hasLogName) return false;
    if (endsWith(name, ".log")) return true;
    if (endsWith(name, ".gz")) return true;
    if (name.find(".log.") != string::npos) return true;

    return false;
}
// собирает из каталога все подходящие файлы 
bool collectLogFilesFromDirectory(const string& directoryPath, vector<string>& inputFiles) {
    try {
        if (!fs::exists(directoryPath) || !fs::is_directory(directoryPath)) {
            cerr << "Error: directory not found: " << directoryPath << "\n";
            return false;
        }
        for (const auto& entry : fs::directory_iterator(directoryPath)) {
            if (entry.is_regular_file() && isLogFamilyFile(entry.path().filename().string())) inputFiles.push_back(entry.path().string());
        }
        return true;
    }
    catch (const exception& ex) {
        cerr << "Error while reading directory: " << ex.what() << "\n";
        return false;
    }
}
// Выводит справку по параметрам запуска.
void printHelp() {
    cout << "Apache2 log parser\n";
    cout << "Parameters:\n";
    cout << "  --file path       process one log file\n";
    cout << "  --access path     specify access.log\n";
    cout << "  --error path      specify error.log\n";
    cout << "  --dir path        process a directory with log family files\n";
    cout << "  --output path     SQLite database name\n";
    cout << "Examples:\n";
    cout << "  log_parser.exe --file access.log\n";
    cout << "  log_parser.exe --access access.log --error error.log\n";
    cout << "  log_parser.exe --dir logs --output apache_logs.db\n";
}
// разбор параметров, обработка файлов, сохранение и вывод статистики.
int main(int argc, char* argv[]) {
    vector<string> inputFiles, directories;
    string databasePath = "apache_logs.sqlite";
    if (argc < 2) directories.push_back(".");
    for (int i = 1; i < argc; ++i) {
        string arg = argv[i];
        if (arg == "--help") {
            printHelp();
            return 0;
        } else if (arg == "--output") {
            if (i + 1 >= argc) {
                cerr << "Error: specify database path after --output.\n";
                return 1;
            }
            databasePath = argv[++i];
        } else if (arg == "--dir") {
            if (i + 1 >= argc) {
                cerr << "Error: specify directory path after --dir.\n";
                return 1;
            }
            directories.push_back(argv[++i]);
        } else if (arg == "--file" || arg == "--access" || arg == "--error") {
            if (i + 1 >= argc) {
                cerr << "Error: specify file path after " << arg << ".\n";
                return 1;
            }
            inputFiles.push_back(argv[++i]);
        } else if (!arg.empty() && arg[0] != '-') {
            inputFiles.push_back(arg);
        } else {
            cerr << "Error: unknown parameter: " << arg << "\n";
            return 1;
        }
    }
    for (const string& dir : directories) collectLogFilesFromDirectory(dir, inputFiles);
    sort(inputFiles.begin(), inputFiles.end());
    inputFiles.erase(unique(inputFiles.begin(), inputFiles.end()), inputFiles.end());
    if (inputFiles.empty()) {
        cerr << "Error: log files not found.\n";
        return 1;
    }
    Statistics totalStats;
    vector<AccessLogEntry> accessEntries;
    vector<ErrorLogEntry> errorEntries;
    int processedFiles = 0;
    for (const string& path : inputFiles) {
        if (processOneFile(path, accessEntries, errorEntries, totalStats)) processedFiles++;
    }
    if (processedFiles == 0) {
        cerr << "Error: no files were processed.\n";
        return 1;
    }
    if (!saveToDatabase(accessEntries, errorEntries, databasePath)) return 1;
    unsigned int hardwareThreads = thread::hardware_concurrency();
    printStats(totalStats, static_cast<int>(hardwareThreads == 0 ? 2 : hardwareThreads));
    cout << "\nProcessed files: " << processedFiles << "\n";
    cout << "\nSaved database file:\n- " << databasePath << "\n";
    cout << "\nCreated database tables:\n- access_logs\n- error_logs\n";
    cout << "\nProcessing completed.\n";
    return 0;
}
