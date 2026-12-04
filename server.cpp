#include "httplib.h"
#include <sqlite3.h>

#include <iostream>
#include <string>
#include <sstream>
#include <map>
#include <iomanip>
#include <random>
#include <algorithm>
#include <fstream>
#include <filesystem>
#include <stdexcept>

#include <windows.h>
#include <wincrypt.h>

using namespace std;
namespace fs = std::filesystem;

sqlite3* db = nullptr;

string hashPassword(const string& password, const string& salt) {
    string data = password + salt;
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    BYTE hash[32];
    DWORD cbHash = 32;
    string result = "";

    if (CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        if (CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
            if (CryptHashData(hHash, reinterpret_cast<const BYTE*>(data.data()), data.size(), 0)) {
                if (CryptGetHashParam(hHash, HP_HASHVAL, hash, &cbHash, 0)) {
                    stringstream ss;
                    for (DWORD i = 0; i < cbHash; ++i) {
                        ss << hex << setw(2) << setfill('0') << static_cast<int>(hash[i]);
                    }
                    result = ss.str();
                }
            }
            CryptDestroyHash(hHash);
        }
        CryptReleaseContext(hProv, 0);
    }
    return result;
}

// ==========================================
// 1. ALLOWED SUBJECTS
// ==========================================

bool validSubject(const string& subject) {
    return subject == "opp-cpp" ||
           subject == "data-science" ||
           subject == "artificial-intelligence" ||
           subject == "discrete-mathematics" ||
           subject == "advanced-dbms";
}

// ==========================================
// 2. GENERATE UNIQUE CODES
// ==========================================

string generateCode(const string& prefix) {
    static random_device rd;
    static mt19937_64 generator(rd());

    uniform_int_distribution<unsigned long long> distribution;
    unsigned long long number = distribution(generator);

    stringstream ss;
    ss << prefix << uppercase << hex
       << setw(16) << setfill('0') << number;

    return ss.str();
}

string generateTrackingCode() {
    return generateCode("QC-");
}

string generateStudentCode() {
    return generateCode("STU-");
}

// ==========================================
// 3. URL DECODING
// ==========================================

string urlDecode(const string& value) {
    string result;

    for (size_t i = 0; i < value.length(); i++) {
        if (value[i] == '+') {
            result += ' ';
        }
        else if (value[i] == '%' && i + 2 < value.length()) {
            try {
                result += static_cast<char>(
                    stoi(value.substr(i + 1, 2), nullptr, 16)
                );
                i += 2;
            }
            catch (...) {
                result += value[i];
            }
        }
        else {
            result += value[i];
        }
    }

    return result;
}

// ==========================================
// 4. PARSE NORMAL FORM DATA
// ==========================================

map<string, string> parseForm(const string& body) {
    map<string, string> data;
    stringstream ss(body);
    string item;

    while (getline(ss, item, '&')) {
        size_t position = item.find('=');

        if (position != string::npos) {
            string key = urlDecode(item.substr(0, position));
            string value = urlDecode(item.substr(position + 1));
            data[key] = value;
        }
    }

    return data;
}

// ==========================================
// 5. GET FORM FIELD
// Supports multipart and URL parameters
// ==========================================

string getField(const httplib::Request& req,
                const string& key) {

    if (req.form.has_field(key)) {
        return req.form.get_field(key);
    }

    if (req.has_param(key)) {
        return req.get_param_value(key);
    }

    return "";
}

// ==========================================
// 6. JSON ESCAPING
// ==========================================

string jsonEscape(const string& value) {
    string result;

    for (char c : value) {
        switch (c) {
            case '"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;

            default:
                if (static_cast<unsigned char>(c) < 32) {
                    result += ' ';
                }
                else {
                    result += c;
                }
        }
    }

    return result;
}

void sendJSON(httplib::Response& res,
              const string& json,
              int status = 200) {

    res.status = status;
    res.set_content(json, "application/json");
}

// ==========================================
// 7. CHECK DATABASE COLUMN
// ==========================================

bool hasColumn(const string& table,
               const string& column) {

    string sql = "PRAGMA table_info(" + table + ");";

    sqlite3_stmt* statement = nullptr;

    if (sqlite3_prepare_v2(db, sql.c_str(), -1,
                           &statement, nullptr) != SQLITE_OK) {
        return false;
    }

    bool found = false;

    while (sqlite3_step(statement) == SQLITE_ROW) {
        const unsigned char* name =
            sqlite3_column_text(statement, 1);

        if (name &&
            column == reinterpret_cast<const char*>(name)) {
            found = true;
            break;
        }
    }

    sqlite3_finalize(statement);
    return found;
}

// ==========================================
// 8. ADD MISSING DATABASE COLUMNS
// ==========================================

void addColumnIfMissing(const string& column,
                        const string& definition) {

    if (!hasColumn("doubts", column)) {
        string sql =
            "ALTER TABLE doubts ADD COLUMN " +
            column + " " + definition + ";";

        char* error = nullptr;

        if (sqlite3_exec(db, sql.c_str(), nullptr,
                         nullptr, &error) != SQLITE_OK) {

            cerr << "Migration error: "
                 << (error ? error : "Unknown error")
                 << endl;

            sqlite3_free(error);
        }
    }
}

// ==========================================
// 9. INITIALIZE DATABASE
// ==========================================

bool initializeDatabase() {

    if (sqlite3_open("quietconnect.db", &db) != SQLITE_OK) {
        cerr << "Could not open database." << endl;
        return false;
    }

    const char* createTable = R"(
        CREATE TABLE IF NOT EXISTS doubts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tracking_code TEXT NOT NULL UNIQUE,
            student_code TEXT DEFAULT '',
            student_name TEXT DEFAULT '',
            subject TEXT NOT NULL,
            question TEXT NOT NULL,
            teacher_reply TEXT DEFAULT '',
            teacher_name TEXT DEFAULT '',
            status TEXT DEFAULT 'Pending',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            image_path TEXT DEFAULT ''
        );
    )";

    char* error = nullptr;

    if (sqlite3_exec(db, createTable, nullptr,
                     nullptr, &error) != SQLITE_OK) {

        cerr << "Table creation error: "
             << (error ? error : "Unknown error") << endl;

        sqlite3_free(error);
        return false;
    }

    // Migrate older database versions.
    addColumnIfMissing("tracking_code", "TEXT DEFAULT ''");
    addColumnIfMissing("student_code", "TEXT DEFAULT ''");
    addColumnIfMissing("student_name", "TEXT DEFAULT ''");
    addColumnIfMissing("teacher_reply", "TEXT DEFAULT ''");
    addColumnIfMissing("teacher_name", "TEXT DEFAULT ''");
    addColumnIfMissing("status", "TEXT DEFAULT 'Pending'");
    addColumnIfMissing("created_at", "DATETIME");
    addColumnIfMissing("image_path", "TEXT DEFAULT ''");

    const char* createStudents = R"(
        CREATE TABLE IF NOT EXISTS anonymous_students (
            student_code TEXT PRIMARY KEY,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    )";

    if (sqlite3_exec(db, createStudents, nullptr,
                     nullptr, &error) != SQLITE_OK) {

        cerr << "Student table error: "
             << (error ? error : "Unknown error") << endl;

        sqlite3_free(error);
        return false;
    }

    // Preserve older records.
    sqlite3_exec(
        db,
        "UPDATE doubts SET student_code = tracking_code "
        "WHERE student_code IS NULL OR student_code = '';",
        nullptr, nullptr, nullptr
    );

    sqlite3_exec(
        db,
        "INSERT OR IGNORE INTO anonymous_students(student_code) "
        "SELECT DISTINCT student_code FROM doubts "
        "WHERE student_code IS NOT NULL AND student_code != '';",
        nullptr, nullptr, nullptr
    );

    const char* createNotifications = R"(
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient_type TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            doubt_id INTEGER DEFAULT 0,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            is_read INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    )";

    if (sqlite3_exec(db, createNotifications, nullptr,
                     nullptr, &error) != SQLITE_OK) {

        cerr << "Notification table error: "
             << (error ? error : "Unknown error") << endl;

        sqlite3_free(error);
        return false;
    }

    const char* createRegistered = R"(
        CREATE TABLE IF NOT EXISTS registered_students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            usn TEXT NOT NULL UNIQUE COLLATE NOCASE,
            college_email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    )";

    if (sqlite3_exec(db, createRegistered, nullptr,
                     nullptr, &error) != SQLITE_OK) {

        cerr << "Registered students table error: "
             << (error ? error : "Unknown error") << endl;

        sqlite3_free(error);
        return false;
    }

    const char* createProfiles = R"(
        CREATE TABLE IF NOT EXISTS student_profiles (
            student_code TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            usn TEXT NOT NULL UNIQUE COLLATE NOCASE,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    )";

    if (sqlite3_exec(db, createProfiles, nullptr,
                     nullptr, &error) != SQLITE_OK) {

        cerr << "Student profiles table error: "
             << (error ? error : "Unknown error") << endl;

        sqlite3_free(error);
        return false;
    }

    fs::create_directories("public/uploads");

    cout << "Database initialized successfully." << endl;

    return true;
}

// ==========================================
// 10. CHECK STUDENT CODE
// ==========================================

bool studentCodeExists(const string& code) {

    sqlite3_stmt* statement = nullptr;

    const char* sql =
        "SELECT 1 FROM anonymous_students WHERE student_code = ? "
        "UNION SELECT 1 FROM student_profiles WHERE student_code = ?;";

    if (sqlite3_prepare_v2(db, sql, -1,
                           &statement, nullptr) != SQLITE_OK) {
        return false;
    }

    sqlite3_bind_text(statement, 1, code.c_str(),
                      -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, code.c_str(),
                      -1, SQLITE_TRANSIENT);

    bool exists = sqlite3_step(statement) == SQLITE_ROW;

    sqlite3_finalize(statement);
    return exists;
}

// ==========================================
// 11. CREATE STUDENT CODE
// ==========================================

string createStudentCode() {

    string code;

    do {
        code = generateStudentCode();
    } while (studentCodeExists(code));

    sqlite3_stmt* statement = nullptr;

    const char* sql =
        "INSERT INTO anonymous_students(student_code) VALUES(?);";

    if (sqlite3_prepare_v2(db, sql, -1,
                           &statement, nullptr) != SQLITE_OK) {
        return "";
    }

    sqlite3_bind_text(statement, 1, code.c_str(),
                      -1, SQLITE_TRANSIENT);

    bool success = sqlite3_step(statement) == SQLITE_DONE;

    sqlite3_finalize(statement);

    return success ? code : "";
}

// ==========================================
// 11B. CREATE NOTIFICATION
// ==========================================

void createNotification(const string& recipientType,
                        const string& recipientId,
                        int doubtId,
                        const string& title,
                        const string& message) {

    sqlite3_stmt* statement = nullptr;

    const char* sql = R"(
        INSERT INTO notifications (recipient_type, recipient_id, doubt_id, title, message, is_read)
        VALUES (?, ?, ?, ?, ?, 0);
    )";

    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) {
        return;
    }

    sqlite3_bind_text(statement, 1, recipientType.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 2, recipientId.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(statement, 3, doubtId);
    sqlite3_bind_text(statement, 4, title.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(statement, 5, message.c_str(), -1, SQLITE_TRANSIENT);

    sqlite3_step(statement);
    sqlite3_finalize(statement);
}

// ==========================================
// 12. VALIDATE IMAGE CONTENT
// ==========================================

bool validImageContent(const string& content,
                       const string& contentType) {

    if (contentType == "image/png") {
        return content.size() >= 8 &&
               static_cast<unsigned char>(content[0]) == 0x89 &&
               content.substr(1, 3) == "PNG";
    }

    if (contentType == "image/jpeg") {
        return content.size() >= 3 &&
               static_cast<unsigned char>(content[0]) == 0xFF &&
               static_cast<unsigned char>(content[1]) == 0xD8 &&
               static_cast<unsigned char>(content[2]) == 0xFF;
    }

    return false;
}

// ==========================================
// 13. SAVE UPLOADED IMAGE
// Uses req.form API from your httplib.h
// ==========================================

bool saveQuestionImage(const httplib::Request& req,
                       string& savedPath,
                       string& errorMessage) {

    savedPath = "";

    if (!req.form.has_file("question_image")) {
        return true;
    }

    auto file = req.form.get_file("question_image");

    if (file.content.empty()) {
        return true;
    }

    const size_t maxSize = 5 * 1024 * 1024;

    if (file.content.size() > maxSize) {
        errorMessage = "Image must be smaller than 5 MB.";
        return false;
    }

    if (!validImageContent(file.content, file.content_type)) {
        errorMessage = "Only valid JPG and PNG images are allowed.";
        return false;
    }

    string extension =
        file.content_type == "image/png" ? ".png" : ".jpg";

    string filename = generateCode("IMG") + extension;

    fs::path fullPath =
        fs::path("public") / "uploads" / filename;

    ofstream output(fullPath, ios::binary);

    if (!output) {
        errorMessage = "Could not save the uploaded image.";
        return false;
    }

    output.write(
        file.content.data(),
        static_cast<streamsize>(file.content.size())
    );

    output.close();

    if (!output) {
        errorMessage = "Image could not be saved completely.";
        return false;
    }

    savedPath = "uploads/" + filename;

    return true;
}

// ==========================================
// 14. STUDENT SUBMITS DOUBT
// ==========================================

void submitDoubt(const httplib::Request& req,
                 httplib::Response& res) {

    string subject = getField(req, "subject");
    string question = getField(req, "question");
    string studentName = getField(req, "student_name");
    string studentCode = getField(req, "student_code");

    if (studentCode.empty()) {
        studentCode = getField(req, "tracking_code");
    }

    if (!validSubject(subject)) {
        sendJSON(res,
            R"({"success":false,"message":"Invalid subject."})", 400);
        return;
    }

    if (question.empty()) {
        sendJSON(res,
            R"({"success":false,"message":"Please enter your question."})", 400);
        return;
    }

    if (question.length() > 10000) {
        sendJSON(res,
            R"({"success":false,"message":"Question is too long."})", 400);
        return;
    }

    if (studentCode.empty()) {
        studentCode = createStudentCode();

        if (studentCode.empty()) {
            sendJSON(res,
                R"({"success":false,"message":"Could not create student code."})",
                500);
            return;
        }
    }
    else if (!studentCodeExists(studentCode)) {
        sendJSON(res,
            R"({"success":false,"message":"Invalid student code."})", 400);
        return;
    }

    // Save optional image.
    string imagePath;
    string imageError;

    if (!saveQuestionImage(req, imagePath, imageError)) {
        sendJSON(
            res,
            "{\"success\":false,\"message\":\"" +
            jsonEscape(imageError) + "\"}",
            400
        );
        return;
    }

    string trackingCode = generateTrackingCode();

    sqlite3_stmt* statement = nullptr;

    const char* sql = R"(
        INSERT INTO doubts
        (tracking_code, student_code, student_name,
         subject, question, image_path, status)
        VALUES (?, ?, ?, ?, ?, ?, 'Pending');
    )";

    if (sqlite3_prepare_v2(db, sql, -1,
                           &statement, nullptr) != SQLITE_OK) {

        if (!imagePath.empty()) {
            fs::remove(fs::path("public") / imagePath);
        }

        sendJSON(res,
            R"({"success":false,"message":"Database error."})", 500);
        return;
    }

    sqlite3_bind_text(statement, 1, trackingCode.c_str(),
                      -1, SQLITE_TRANSIENT);

    sqlite3_bind_text(statement, 2, studentCode.c_str(),
                      -1, SQLITE_TRANSIENT);

    sqlite3_bind_text(statement, 3, studentName.c_str(),
                      -1, SQLITE_TRANSIENT);

    sqlite3_bind_text(statement, 4, subject.c_str(),
                      -1, SQLITE_TRANSIENT);

    sqlite3_bind_text(statement, 5, question.c_str(),
                      -1, SQLITE_TRANSIENT);

    sqlite3_bind_text(statement, 6, imagePath.c_str(),
                      -1, SQLITE_TRANSIENT);

    bool success = sqlite3_step(statement) == SQLITE_DONE;

    sqlite3_finalize(statement);

    if (!success) {
        if (!imagePath.empty()) {
            fs::remove(fs::path("public") / imagePath);
        }

        sendJSON(res,
            R"({"success":false,"message":"Could not submit doubt."})",
            500);
        return;
    }

    int doubtId = static_cast<int>(sqlite3_last_insert_rowid(db));

    // Send notification to the respective subject teacher
    string notifTitle = "New Doubt: " + subject;
    string preview = question.length() > 90 ? question.substr(0, 87) + "..." : question;
    string studentDisplay = studentName.empty() ? "Anonymous Student" : studentName;
    string notifMessage = studentDisplay + " asked: \"" + preview + "\"";
    createNotification("TEACHER", subject, doubtId, notifTitle, notifMessage);

    string response =
        "{\"success\":true,"
        "\"message\":\"Doubt submitted successfully.\","
        "\"tracking_code\":\"" + jsonEscape(trackingCode) + "\","
        "\"student_code\":\"" + jsonEscape(studentCode) + "\","
        "\"image_url\":\"";

    if (!imagePath.empty()) {
        response += "/" + jsonEscape(imagePath);
    }

    response += "\"}";

    sendJSON(res, response);
}

// ==========================================
// 15. TEACHER VIEWS SUBJECT DOUBTS
// ==========================================

void getTeacherDoubts(const httplib::Request& req,
                      httplib::Response& res) {

    string subject = getField(req, "subject");

    if (!validSubject(subject)) {
        sendJSON(res,
            R"({"success":false,"message":"Invalid subject."})", 400);
        return;
    }

    sqlite3_stmt* statement = nullptr;

    const char* sql = R"(
        SELECT id, student_code, student_name, subject,
               question, teacher_reply, teacher_name,
               status, created_at, image_path
        FROM doubts
        WHERE subject = ?
        ORDER BY id DESC;
    )";

    if (sqlite3_prepare_v2(db, sql, -1,
                           &statement, nullptr) != SQLITE_OK) {
        sendJSON(res,
            R"({"success":false,"message":"Database error."})", 500);
        return;
    }

    sqlite3_bind_text(statement, 1, subject.c_str(),
                      -1, SQLITE_TRANSIENT);

    string json = "{\"success\":true,\"doubts\":[";
    bool first = true;

    while (sqlite3_step(statement) == SQLITE_ROW) {

        if (!first) json += ",";
        first = false;

        auto getText = [&](int column) -> string {
            const unsigned char* value =
                sqlite3_column_text(statement, column);

            return value
                ? reinterpret_cast<const char*>(value)
                : "";
        };

        string imagePath = getText(9);
        string imageUrl = imagePath.empty()
            ? ""
            : "/" + imagePath;

        json += "{";
        json += "\"id\":" +
                to_string(sqlite3_column_int(statement, 0)) + ",";
        json += "\"student_code\":\"" + jsonEscape(getText(1)) + "\",";
        json += "\"student_name\":\"" + jsonEscape(getText(2)) + "\",";
        json += "\"subject\":\"" + jsonEscape(getText(3)) + "\",";
        json += "\"question\":\"" + jsonEscape(getText(4)) + "\",";
        json += "\"teacher_reply\":\"" + jsonEscape(getText(5)) + "\",";
        json += "\"teacher_name\":\"" + jsonEscape(getText(6)) + "\",";
        json += "\"status\":\"" + jsonEscape(getText(7)) + "\",";
        json += "\"created_at\":\"" + jsonEscape(getText(8)) + "\",";
        json += "\"image_url\":\"" + jsonEscape(imageUrl) + "\"";
        json += "}";
    }

    json += "]}";

    sqlite3_finalize(statement);

    sendJSON(res, json);
}

// ==========================================
// 16. TEACHER SENDS REPLY
// ==========================================

void sendTeacherReply(const httplib::Request& req,
                      httplib::Response& res) {

    auto data = parseForm(req.body);

    string doubtId = data["doubt_id"];
    string teacherName = data["teacher_name"];
    string reply = data["reply"];

    if (doubtId.empty() || reply.empty()) {
        sendJSON(res,
            R"({"success":false,"message":"Doubt ID and reply are required."})",
            400);
        return;
    }

    int id;

    try {
        id = stoi(doubtId);
    }
    catch (...) {
        sendJSON(res,
            R"({"success":false,"message":"Invalid doubt ID."})", 400);
        return;
    }

    if (id <= 0) {
        sendJSON(res,
            R"({"success":false,"message":"Invalid doubt ID."})", 400);
        return;
    }

    // Look up student_code and subject for the doubt
    string studentCode = "";
    string subject = "";
    sqlite3_stmt* checkStmt = nullptr;
    const char* selectSql = "SELECT student_code, subject FROM doubts WHERE id = ?;";
    if (sqlite3_prepare_v2(db, selectSql, -1, &checkStmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int(checkStmt, 1, id);
        if (sqlite3_step(checkStmt) == SQLITE_ROW) {
            const unsigned char* sc = sqlite3_column_text(checkStmt, 0);
            const unsigned char* sb = sqlite3_column_text(checkStmt, 1);
            if (sc) studentCode = reinterpret_cast<const char*>(sc);
            if (sb) subject = reinterpret_cast<const char*>(sb);
        }
        sqlite3_finalize(checkStmt);
    }

    sqlite3_stmt* statement = nullptr;

    const char* sql = R"(
        UPDATE doubts
        SET teacher_reply = ?,
            teacher_name = ?,
            status = 'Answered'
        WHERE id = ?;
    )";

    if (sqlite3_prepare_v2(db, sql, -1,
                           &statement, nullptr) != SQLITE_OK) {
        sendJSON(res,
            R"({"success":false,"message":"Database error."})", 500);
        return;
    }

    sqlite3_bind_text(statement, 1, reply.c_str(),
                      -1, SQLITE_TRANSIENT);

    sqlite3_bind_text(statement, 2, teacherName.c_str(),
                      -1, SQLITE_TRANSIENT);

    sqlite3_bind_int(statement, 3, id);

    bool success = sqlite3_step(statement) == SQLITE_DONE;
    int changed = sqlite3_changes(db);

    sqlite3_finalize(statement);

    if (!success || changed == 0) {
        sendJSON(res,
            R"({"success":false,"message":"Doubt not found."})", 404);
        return;
    }

    // Create student notification
    if (!studentCode.empty()) {
        string tName = teacherName.empty() ? "Teacher" : teacherName;
        string notifTitle = "New Reply: " + (subject.empty() ? "Your Doubt" : subject);
        string preview = reply.length() > 90 ? reply.substr(0, 87) + "..." : reply;
        string notifMsg = tName + " replied: \"" + preview + "\"";
        createNotification("STUDENT", studentCode, id, notifTitle, notifMsg);
    }

    sendJSON(res,
        R"({"success":true,"message":"Reply saved successfully."})");
}

// ==========================================
// 17. STUDENT VIEWS DOUBTS AND REPLIES
// ==========================================

void getStudentDoubts(const httplib::Request& req,
                      httplib::Response& res) {

    string studentCode = getField(req, "student_code");

    if (studentCode.empty()) {
        studentCode = getField(req, "tracking_code");
    }

    if (studentCode.empty()) {
        sendJSON(res,
            R"({"success":false,"message":"Student code is required."})",
            400);
        return;
    }

    if (!studentCodeExists(studentCode)) {
        sendJSON(res,
            R"({"success":false,"message":"Student code not found."})",
            404);
        return;
    }

    sqlite3_stmt* statement = nullptr;

    const char* sql = R"(
        SELECT id, student_code, student_name, subject,
               question, teacher_reply, teacher_name,
               status, created_at, image_path
        FROM doubts
        WHERE student_code = ?
        ORDER BY id DESC;
    )";

    if (sqlite3_prepare_v2(db, sql, -1,
                           &statement, nullptr) != SQLITE_OK) {
        sendJSON(res,
            R"({"success":false,"message":"Database error."})", 500);
        return;
    }

    sqlite3_bind_text(statement, 1, studentCode.c_str(),
                      -1, SQLITE_TRANSIENT);

    string json = "{\"success\":true,\"doubts\":[";
    bool first = true;

    while (sqlite3_step(statement) == SQLITE_ROW) {

        if (!first) json += ",";
        first = false;

        auto getText = [&](int column) -> string {
            const unsigned char* value =
                sqlite3_column_text(statement, column);

            return value
                ? reinterpret_cast<const char*>(value)
                : "";
        };

        string imagePath = getText(9);
        string imageUrl = imagePath.empty()
            ? ""
            : "/" + imagePath;

        json += "{";
        json += "\"id\":" +
                to_string(sqlite3_column_int(statement, 0)) + ",";
        json += "\"student_code\":\"" + jsonEscape(getText(1)) + "\",";
        json += "\"student_name\":\"" + jsonEscape(getText(2)) + "\",";
        json += "\"subject\":\"" + jsonEscape(getText(3)) + "\",";
        json += "\"question\":\"" + jsonEscape(getText(4)) + "\",";
        json += "\"teacher_reply\":\"" + jsonEscape(getText(5)) + "\",";
        json += "\"teacher_name\":\"" + jsonEscape(getText(6)) + "\",";
        json += "\"status\":\"" + jsonEscape(getText(7)) + "\",";
        json += "\"created_at\":\"" + jsonEscape(getText(8)) + "\",";
        json += "\"image_url\":\"" + jsonEscape(imageUrl) + "\"";
        json += "}";
    }

    json += "]}";

    sqlite3_finalize(statement);

    sendJSON(res, json);
}

// ==========================================
// 17B. GET NOTIFICATIONS
// ==========================================

void getNotifications(const httplib::Request& req,
                      httplib::Response& res) {

    string type = getField(req, "type");
    string target = getField(req, "target");

    if (type.empty() || target.empty()) {
        sendJSON(res,
            R"({"success":false,"message":"Type and target are required."})",
            400);
        return;
    }

    transform(type.begin(), type.end(), type.begin(), ::toupper);

    // Calculate unread count
    int unreadCount = 0;
    sqlite3_stmt* countStmt = nullptr;
    const char* countSql =
        "SELECT COUNT(*) FROM notifications "
        "WHERE UPPER(recipient_type) = ? AND recipient_id = ? AND is_read = 0;";

    if (sqlite3_prepare_v2(db, countSql, -1, &countStmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(countStmt, 1, type.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(countStmt, 2, target.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(countStmt) == SQLITE_ROW) {
            unreadCount = sqlite3_column_int(countStmt, 0);
        }
        sqlite3_finalize(countStmt);
    }

    // Fetch up to 30 notifications with doubt details
    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"(
        SELECT n.id, n.recipient_type, n.recipient_id, n.doubt_id,
               n.title, n.message, n.is_read, n.created_at,
               d.subject, d.question, d.student_name, d.teacher_reply,
               d.teacher_name, d.status, d.image_path
        FROM notifications n
        LEFT JOIN doubts d ON n.doubt_id = d.id
        WHERE UPPER(n.recipient_type) = ? AND n.recipient_id = ?
        ORDER BY n.id DESC LIMIT 30;
    )";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        sendJSON(res,
            R"({"success":false,"message":"Database error."})", 500);
        return;
    }

    sqlite3_bind_text(stmt, 1, type.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, target.c_str(), -1, SQLITE_TRANSIENT);

    string json = "{\"success\":true,\"unread_count\":" + to_string(unreadCount) + ",\"notifications\":[";
    bool first = true;

    auto getText = [&](int col) -> string {
        const unsigned char* val = sqlite3_column_text(stmt, col);
        return val ? reinterpret_cast<const char*>(val) : "";
    };

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        if (!first) json += ",";
        first = false;

        string imgPath = getText(14);
        string imgUrl = imgPath.empty() ? "" : "/" + imgPath;

        json += "{";
        json += "\"id\":" + to_string(sqlite3_column_int(stmt, 0)) + ",";
        json += "\"recipient_type\":\"" + jsonEscape(getText(1)) + "\",";
        json += "\"recipient_id\":\"" + jsonEscape(getText(2)) + "\",";
        json += "\"doubt_id\":" + to_string(sqlite3_column_int(stmt, 3)) + ",";
        json += "\"title\":\"" + jsonEscape(getText(4)) + "\",";
        json += "\"message\":\"" + jsonEscape(getText(5)) + "\",";
        json += "\"is_read\":" + to_string(sqlite3_column_int(stmt, 6)) + ",";
        json += "\"created_at\":\"" + jsonEscape(getText(7)) + "\",";
        json += "\"subject\":\"" + jsonEscape(getText(8)) + "\",";
        json += "\"question\":\"" + jsonEscape(getText(9)) + "\",";
        json += "\"student_name\":\"" + jsonEscape(getText(10)) + "\",";
        json += "\"teacher_reply\":\"" + jsonEscape(getText(11)) + "\",";
        json += "\"teacher_name\":\"" + jsonEscape(getText(12)) + "\",";
        json += "\"status\":\"" + jsonEscape(getText(13)) + "\",";
        json += "\"image_url\":\"" + jsonEscape(imgUrl) + "\"";
        json += "}";
    }

    json += "]}";
    sqlite3_finalize(stmt);

    sendJSON(res, json);
}

// ==========================================
// 17C. MARK NOTIFICATION READ
// ==========================================

void markNotificationRead(const httplib::Request& req,
                          httplib::Response& res) {

    auto data = parseForm(req.body);

    string idStr = data["id"];
    string markAll = data["all"];
    string type = data["type"];
    string target = data["target"];

    if (idStr.empty() && markAll.empty()) {
        idStr = getField(req, "id");
        markAll = getField(req, "all");
        type = getField(req, "type");
        target = getField(req, "target");
    }

    if (markAll == "1" || markAll == "true") {
        if (type.empty() || target.empty()) {
            sendJSON(res,
                R"({"success":false,"message":"Type and target required to mark all as read."})",
                400);
            return;
        }

        transform(type.begin(), type.end(), type.begin(), ::toupper);

        sqlite3_stmt* stmt = nullptr;
        const char* sql =
            "UPDATE notifications SET is_read = 1 "
            "WHERE UPPER(recipient_type) = ? AND recipient_id = ?;";

        if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
            sendJSON(res, R"({"success":false,"message":"Database error."})", 500);
            return;
        }

        sqlite3_bind_text(stmt, 1, type.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, target.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);

        sendJSON(res, R"({"success":true,"message":"All notifications marked as read."})");
        return;
    }

    int notifId = 0;
    try {
        notifId = stoi(idStr);
    } catch (...) {
        sendJSON(res, R"({"success":false,"message":"Invalid notification ID."})", 400);
        return;
    }

    if (notifId <= 0) {
        sendJSON(res, R"({"success":false,"message":"Invalid notification ID."})", 400);
        return;
    }

    sqlite3_stmt* stmt = nullptr;
    const char* sql = "UPDATE notifications SET is_read = 1 WHERE id = ?;";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        sendJSON(res, R"({"success":false,"message":"Database error."})", 500);
        return;
    }

    sqlite3_bind_int(stmt, 1, notifId);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    sendJSON(res, R"({"success":true,"message":"Notification marked as read."})");
}

// ==========================================
// 17D. EXTRACT PARAMETER HELPER
// ==========================================

string extractField(const httplib::Request& req, const string& key) {
    string val = getField(req, key);
    if (!val.empty()) return val;
    auto formData = parseForm(req.body);
    auto it = formData.find(key);
    if (it != formData.end() && !it->second.empty()) return it->second;
    if (!req.body.empty() && req.body.front() == '{') {
        string pattern = "\"" + key + "\"";
        size_t pos = req.body.find(pattern);
        if (pos != string::npos) {
            size_t colon = req.body.find(':', pos + pattern.length());
            if (colon != string::npos) {
                size_t start = req.body.find_first_not_of(" \t\r\n", colon + 1);
                if (start != string::npos) {
                    if (req.body[start] == '"') {
                        size_t end = req.body.find('"', start + 1);
                        if (end != string::npos) {
                            return req.body.substr(start + 1, end - start - 1);
                        }
                    } else {
                        size_t end = req.body.find_first_of(",}\r\n", start);
                        if (end != string::npos) {
                            return req.body.substr(start, end - start);
                        }
                    }
                }
            }
        }
    }
    return "";
}

// ==========================================
// 17E. STUDENT REGISTRATION
// ==========================================

void handleRegister(const httplib::Request& req, httplib::Response& res) {
    string fullName = extractField(req, "full_name");
    string usn = extractField(req, "usn");
    string collegeEmail = extractField(req, "college_email");
    string password = extractField(req, "password");
    string confirmPassword = extractField(req, "confirm_password");

    // Trim leading/trailing spaces on fullName and usn
    auto trim = [](string s) {
        size_t a = s.find_first_not_of(" \t\r\n");
        if (a == string::npos) return string("");
        size_t b = s.find_last_not_of(" \t\r\n");
        return s.substr(a, b - a + 1);
    };
    fullName = trim(fullName);
    usn = trim(usn);
    transform(usn.begin(), usn.end(), usn.begin(), ::toupper);

    // Mode A: Streamlined Student Code registration (Full Name + USN -> student_profiles)
    if (collegeEmail.empty() && password.empty() && confirmPassword.empty()) {
        if (fullName.empty() || usn.empty()) {
            sendJSON(res, R"({"success":false,"message":"Full Name and USN are required."})", 400);
            return;
        }
        if (fullName.length() > 100 || usn.length() > 30) {
            sendJSON(res, R"({"success":false,"message":"Please check the name and USN."})", 400);
            return;
        }

        sqlite3_stmt* checkStmt = nullptr;
        const char* checkSql = "SELECT student_code FROM student_profiles WHERE UPPER(usn) = UPPER(?);";
        if (sqlite3_prepare_v2(db, checkSql, -1, &checkStmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(checkStmt, 1, usn.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(checkStmt) == SQLITE_ROW) {
                const unsigned char* sc = sqlite3_column_text(checkStmt, 0);
                string existingCode = sc ? reinterpret_cast<const char*>(sc) : "";
                sqlite3_finalize(checkStmt);
                sendJSON(res,
                    "{\"success\":false,\"message\":\"This USN is already registered. Enter your existing Student Code.\",\"student_code\":\"" + jsonEscape(existingCode) + "\"}",
                    409);
                return;
            }
            sqlite3_finalize(checkStmt);
        }

        string studentCode;
        while (true) {
            studentCode = generateStudentCode();
            if (!studentCodeExists(studentCode)) break;
        }

        sqlite3_stmt* insertStmt = nullptr;
        const char* insertSql = "INSERT INTO student_profiles (student_code, full_name, usn) VALUES (?, ?, ?);";
        if (sqlite3_prepare_v2(db, insertSql, -1, &insertStmt, nullptr) != SQLITE_OK) {
            sendJSON(res, R"({"success":false,"message":"Database error while saving student profile."})", 500);
            return;
        }
        sqlite3_bind_text(insertStmt, 1, studentCode.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(insertStmt, 2, fullName.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(insertStmt, 3, usn.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(insertStmt) != SQLITE_DONE) {
            sqlite3_finalize(insertStmt);
            sendJSON(res, R"({"success":false,"message":"Failed to register student."})", 500);
            return;
        }
        sqlite3_finalize(insertStmt);

        const char* anonSql = "INSERT OR IGNORE INTO anonymous_students (student_code) VALUES (?);";
        if (sqlite3_prepare_v2(db, anonSql, -1, &insertStmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(insertStmt, 1, studentCode.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(insertStmt);
            sqlite3_finalize(insertStmt);
        }

        createNotification("STUDENT", studentCode, 0, "Welcome to QuietConnect!",
                           "Your registration is successful. Save your Student Code.");

        string jsonRes = "{\"success\":true,\"message\":\"Registration successful. Save your Student Code.\","
                         "\"student_code\":\"" + jsonEscape(studentCode) + "\","
                         "\"student\":{"
                         "\"full_name\":\"" + jsonEscape(fullName) + "\","
                         "\"usn\":\"" + jsonEscape(usn) + "\","
                         "\"student_code\":\"" + jsonEscape(studentCode) + "\""
                         "}}";
        sendJSON(res, jsonRes);
        return;
    }

    // Mode B: Full 5-field password registration -> registered_students
    if (fullName.empty() || usn.empty() || collegeEmail.empty() || password.empty() || confirmPassword.empty()) {
        sendJSON(res, R"({"success":false,"message":"All five registration fields are required."})", 400);
        return;
    }

    if (password != confirmPassword) {
        sendJSON(res, R"({"success":false,"message":"Passwords do not match."})", 400);
        return;
    }

    if (password.length() < 6) {
        sendJSON(res, R"({"success":false,"message":"Password must be at least 6 characters long."})", 400);
        return;
    }

    if (collegeEmail.find('@') == string::npos || collegeEmail.find('.') == string::npos) {
        sendJSON(res, R"({"success":false,"message":"Please enter a valid college email address."})", 400);
        return;
    }

    // Check duplicate USN (case-insensitive)
    sqlite3_stmt* checkStmt = nullptr;
    const char* checkUsnSql = "SELECT 1 FROM registered_students WHERE UPPER(usn) = UPPER(?);";
    if (sqlite3_prepare_v2(db, checkUsnSql, -1, &checkStmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(checkStmt, 1, usn.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(checkStmt) == SQLITE_ROW) {
            sqlite3_finalize(checkStmt);
            sendJSON(res, "{\"success\":false,\"message\":\"USN '" + jsonEscape(usn) + "' is already registered. Please log in.\"}", 400);
            return;
        }
        sqlite3_finalize(checkStmt);
    }

    // Check duplicate college email (case-insensitive)
    const char* checkEmailSql = "SELECT 1 FROM registered_students WHERE UPPER(college_email) = UPPER(?);";
    if (sqlite3_prepare_v2(db, checkEmailSql, -1, &checkStmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(checkStmt, 1, collegeEmail.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(checkStmt) == SQLITE_ROW) {
            sqlite3_finalize(checkStmt);
            sendJSON(res, "{\"success\":false,\"message\":\"College email '" + jsonEscape(collegeEmail) + "' is already registered. Please log in.\"}", 400);
            return;
        }
        sqlite3_finalize(checkStmt);
    }

    // Generate unique Student ID
    string studentId;
    while (true) {
        studentId = generateStudentCode();
        bool exists = false;
        const char* idCheckSql = "SELECT 1 FROM registered_students WHERE student_id = ? UNION SELECT 1 FROM anonymous_students WHERE student_code = ?;";
        if (sqlite3_prepare_v2(db, idCheckSql, -1, &checkStmt, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(checkStmt, 1, studentId.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(checkStmt, 2, studentId.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(checkStmt) == SQLITE_ROW) {
                exists = true;
            }
            sqlite3_finalize(checkStmt);
        }
        if (!exists) break;
    }

    string salt = generateCode("");
    string pwdHash = hashPassword(password, salt);

    sqlite3_stmt* insertStmt = nullptr;
    const char* insertSql = R"(
        INSERT INTO registered_students (student_id, full_name, usn, college_email, password_hash, salt)
        VALUES (?, ?, ?, ?, ?, ?);
    )";

    if (sqlite3_prepare_v2(db, insertSql, -1, &insertStmt, nullptr) != SQLITE_OK) {
        sendJSON(res, R"({"success":false,"message":"Database error while saving student."})", 500);
        return;
    }

    sqlite3_bind_text(insertStmt, 1, studentId.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insertStmt, 2, fullName.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insertStmt, 3, usn.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insertStmt, 4, collegeEmail.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insertStmt, 5, pwdHash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(insertStmt, 6, salt.c_str(), -1, SQLITE_TRANSIENT);

    if (sqlite3_step(insertStmt) != SQLITE_DONE) {
        sqlite3_finalize(insertStmt);
        sendJSON(res, R"({"success":false,"message":"Failed to register student."})", 500);
        return;
    }
    sqlite3_finalize(insertStmt);

    // Also register in anonymous_students table for backwards compatibility
    const char* anonSql = "INSERT OR IGNORE INTO anonymous_students (student_code) VALUES (?);";
    if (sqlite3_prepare_v2(db, anonSql, -1, &insertStmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(insertStmt, 1, studentId.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(insertStmt);
        sqlite3_finalize(insertStmt);
    }

    // Welcome notification
    createNotification("STUDENT", studentId, 0, "Welcome to QuietConnect!",
                       "Registration successful! Your Student ID is " + studentId + ". Use it with your password to log in.");

    string jsonRes = "{\"success\":true,\"message\":\"Registration successful! Please save your Student ID.\","
                     "\"student_id\":\"" + jsonEscape(studentId) + "\","
                     "\"student\":{"
                     "\"student_id\":\"" + jsonEscape(studentId) + "\","
                     "\"full_name\":\"" + jsonEscape(fullName) + "\","
                     "\"usn\":\"" + jsonEscape(usn) + "\","
                     "\"college_email\":\"" + jsonEscape(collegeEmail) + "\""
                     "}}";
    sendJSON(res, jsonRes);
}

// ==========================================
// 17F. STUDENT LOGIN
// ==========================================

void handleLogin(const httplib::Request& req, httplib::Response& res) {
    string studentId = extractField(req, "student_id");
    string password = extractField(req, "password");

    if (studentId.empty() || password.empty()) {
        sendJSON(res, R"({"success":false,"message":"Student ID and password are required."})", 400);
        return;
    }

    sqlite3_stmt* stmt = nullptr;
    const char* sql = R"(
        SELECT student_id, full_name, usn, college_email, password_hash, salt
        FROM registered_students
        WHERE UPPER(student_id) = UPPER(?);
    )";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        sendJSON(res, R"({"success":false,"message":"Database error."})", 500);
        return;
    }

    sqlite3_bind_text(stmt, 1, studentId.c_str(), -1, SQLITE_TRANSIENT);

    if (sqlite3_step(stmt) != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        sendJSON(res, R"({"success":false,"message":"Student ID not found. Please register first."})", 401);
        return;
    }

    auto getText = [&](int col) -> string {
        const unsigned char* val = sqlite3_column_text(stmt, col);
        return val ? reinterpret_cast<const char*>(val) : "";
    };

    string foundId = getText(0);
    string fullName = getText(1);
    string usn = getText(2);
    string email = getText(3);
    string expectedHash = getText(4);
    string salt = getText(5);

    sqlite3_finalize(stmt);

    string computedHash = hashPassword(password, salt);
    if (computedHash != expectedHash) {
        sendJSON(res, R"({"success":false,"message":"Incorrect password. Please try again."})", 401);
        return;
    }

    string jsonRes = "{\"success\":true,\"message\":\"Login successful.\","
                     "\"student\":{"
                     "\"student_id\":\"" + jsonEscape(foundId) + "\","
                     "\"full_name\":\"" + jsonEscape(fullName) + "\","
                     "\"usn\":\"" + jsonEscape(usn) + "\","
                     "\"college_email\":\"" + jsonEscape(email) + "\""
                     "}}";
    sendJSON(res, jsonRes);
}

// ==========================================
// 17G. GET STUDENT PROFILE
// ==========================================

void handleMe(const httplib::Request& req, httplib::Response& res) {
    string studentCode = extractField(req, "student_code");
    string studentId = extractField(req, "student_id");
    string lookupId = !studentCode.empty() ? studentCode : studentId;

    if (lookupId.empty()) {
        sendJSON(res, R"({"success":false,"message":"Student Code required."})", 400);
        return;
    }

    sqlite3_stmt* stmt = nullptr;
    auto getText = [&](sqlite3_stmt* s, int col) -> string {
        const unsigned char* val = sqlite3_column_text(s, col);
        return val ? reinterpret_cast<const char*>(val) : "";
    };

    // First check student_profiles (used by login.html / index.html / server.py)
    const char* profileSql = R"(
        SELECT student_code, full_name, usn, created_at
        FROM student_profiles
        WHERE UPPER(student_code) = UPPER(?);
    )";
    if (sqlite3_prepare_v2(db, profileSql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, lookupId.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            string foundCode = getText(stmt, 0);
            string fullName = getText(stmt, 1);
            string usn = getText(stmt, 2);
            string createdAt = getText(stmt, 3);
            sqlite3_finalize(stmt);

            string jsonRes = "{\"success\":true,"
                             "\"student\":{"
                             "\"student_code\":\"" + jsonEscape(foundCode) + "\","
                             "\"student_id\":\"" + jsonEscape(foundCode) + "\","
                             "\"full_name\":\"" + jsonEscape(fullName) + "\","
                             "\"usn\":\"" + jsonEscape(usn) + "\","
                             "\"created_at\":\"" + jsonEscape(createdAt) + "\""
                             "}}";
            sendJSON(res, jsonRes);
            return;
        }
        sqlite3_finalize(stmt);
    }

    // Fallback: check registered_students table
    const char* sql = R"(
        SELECT student_id, full_name, usn, college_email, created_at
        FROM registered_students
        WHERE UPPER(student_id) = UPPER(?);
    )";

    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        sendJSON(res, R"({"success":false,"message":"Database error."})", 500);
        return;
    }

    sqlite3_bind_text(stmt, 1, lookupId.c_str(), -1, SQLITE_TRANSIENT);

    if (sqlite3_step(stmt) != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        sendJSON(res, R"({"success":false,"message":"Student not found."})", 404);
        return;
    }

    string foundId = getText(stmt, 0);
    string fullName = getText(stmt, 1);
    string usn = getText(stmt, 2);
    string email = getText(stmt, 3);
    string createdAt = getText(stmt, 4);

    sqlite3_finalize(stmt);

    string jsonRes = "{\"success\":true,"
                     "\"student\":{"
                     "\"student_code\":\"" + jsonEscape(foundId) + "\","
                     "\"student_id\":\"" + jsonEscape(foundId) + "\","
                     "\"full_name\":\"" + jsonEscape(fullName) + "\","
                     "\"usn\":\"" + jsonEscape(usn) + "\","
                     "\"college_email\":\"" + jsonEscape(email) + "\","
                     "\"created_at\":\"" + jsonEscape(createdAt) + "\""
                     "}}";
    sendJSON(res, jsonRes);
}

// ==========================================
// 18. MAIN SERVER
// ==========================================

int main() {

    if (!initializeDatabase()) {
        cerr << "Database initialization failed." << endl;
        return 1;
    }

    httplib::Server server;

    // Maximum request size: 6 MB.
    server.set_payload_max_length(6 * 1024 * 1024);

    server.Get("/api/health",
        [](const httplib::Request& req,
           httplib::Response& res) {

            sendJSON(
                res,
                R"({"success":true,"message":"QuietConnect server is running."})"
            );
        });

    server.Post("/api/register", handleRegister);

    server.Post("/api/login", handleLogin);

    server.Get("/api/me", handleMe);

    server.Post("/api/submit", submitDoubt);

    server.Get("/api/doubts", getTeacherDoubts);

    server.Post("/api/reply", sendTeacherReply);

    server.Get("/api/my-doubts", getStudentDoubts);

    server.Get("/api/notifications", getNotifications);

    server.Post("/api/notifications/mark-read", markNotificationRead);

    // Serve frontend and uploaded images.
    server.set_mount_point("/", "./public");

    cout << "----------------------------------" << endl;
    cout << "QuietConnect server is ready." << endl;
    cout << "Address: http://127.0.0.1:8080" << endl;
    cout << "----------------------------------" << endl;

    server.listen("0.0.0.0", 8080);

    sqlite3_close(db);
    return 0;
}