import os
import sqlite3
import random
import mimetypes
import secrets
import json
import email
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

PORT = 8080
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PUBLIC_DIR = os.path.join(BASE_DIR, "public")
UPLOADS_DIR = os.path.join(PUBLIC_DIR, "uploads")
DB_PATH = os.path.join(BASE_DIR, "quietconnect.db")

ALLOWED_SUBJECTS = {
    "opp-cpp",
    "data-science",
    "artificial-intelligence",
    "discrete-mathematics",
    "advanced-dbms"
}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def generate_code(prefix):
    return f"{prefix}{secrets.token_hex(5).upper()}"


def init_db():
    os.makedirs(UPLOADS_DIR, exist_ok=True)

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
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
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS anonymous_students (
            student_code TEXT PRIMARY KEY,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS registered_students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            usn TEXT NOT NULL UNIQUE COLLATE NOCASE,
            college_email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS student_profiles (
            student_code TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            usn TEXT NOT NULL UNIQUE COLLATE NOCASE,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient_type TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            doubt_id INTEGER DEFAULT 0,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            is_read INTEGER DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()
    print("Database initialized successfully.")


def create_notification(recipient_type, recipient_id, doubt_id, title, message):
    conn = get_db()
    conn.execute("""
        INSERT INTO notifications
        (recipient_type, recipient_id, doubt_id, title, message, is_read)
        VALUES (?, ?, ?, ?, ?, 0)
    """, (recipient_type, recipient_id, doubt_id, title, message))
    conn.commit()
    conn.close()


class QuietConnectHandler(BaseHTTPRequestHandler):

    def send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def read_fields(self, content_type, content_length):
        body = self.rfile.read(content_length)
        if "application/json" in content_type:
            try:
                return json.loads(body.decode("utf-8"))
            except Exception:
                return {}

        parsed = parse_qs(body.decode("utf-8", errors="replace"))
        return {k: v[0] for k, v in parsed.items()}

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/api/health":
            self.send_json({"success": True, "message": "Server running."})
            return

        if path == "/api/register":
            self.send_json({
                "success": False,
                "message": "Use POST to register."
            }, 405)
            return

        if path == "/api/me":
            student_code = query.get("student_code", [""])[0].strip()
            if not student_code:
                self.send_json({"success": False, "message": "Student Code required."}, 400)
                return

            conn = get_db()
            student = conn.execute("""
                SELECT student_code, full_name, usn
                FROM student_profiles
                WHERE UPPER(student_code) = UPPER(?)
            """, (student_code,)).fetchone()
            conn.close()

            if not student:
                self.send_json({"success": False, "message": "Student not found."}, 404)
                return

            self.send_json({
                "success": True,
                "student": dict(student)
            })
            return

        if path == "/api/doubts":
            subject = query.get("subject", [""])[0]

            if subject not in ALLOWED_SUBJECTS:
                self.send_json({"success": False, "message": "Invalid subject."}, 400)
                return

            conn = get_db()
            rows = conn.execute("""
                SELECT id, student_code, student_name, subject, question,
                       teacher_reply, teacher_name, status, created_at, image_path
                FROM doubts
                WHERE subject = ?
                ORDER BY id DESC
            """, (subject,)).fetchall()
            conn.close()

            doubts = []
            for row in rows:
                item = dict(row)
                item["image_url"] = (
                    "/" + item["image_path"].lstrip("/")
                    if item["image_path"] else ""
                )
                del item["image_path"]
                doubts.append(item)

            self.send_json({"success": True, "doubts": doubts})
            return

        if path == "/api/my-doubts":
            student_code = (
                query.get("student_code", [""])[0]
                or query.get("tracking_code", [""])[0]
            ).strip()

            if not student_code:
                self.send_json({"success": False, "message": "Student Code required."}, 400)
                return

            conn = get_db()
            exists = conn.execute("""
                SELECT 1 FROM anonymous_students WHERE student_code = ?
            """, (student_code,)).fetchone()

            if not exists:
                exists = conn.execute("""
                    SELECT 1 FROM student_profiles WHERE student_code = ?
                """, (student_code,)).fetchone()

            if not exists:
                conn.close()
                self.send_json({"success": False, "message": "Student Code not found."}, 404)
                return

            rows = conn.execute("""
                SELECT id, student_code, student_name, subject, question,
                       teacher_reply, teacher_name, status, created_at, image_path
                FROM doubts
                WHERE student_code = ?
                ORDER BY id DESC
            """, (student_code,)).fetchall()
            conn.close()

            doubts = []
            for row in rows:
                item = dict(row)
                item["image_url"] = (
                    "/" + item["image_path"].lstrip("/")
                    if item["image_path"] else ""
                )
                del item["image_path"]
                doubts.append(item)

            self.send_json({"success": True, "doubts": doubts})
            return

        if path == "/api/notifications":
            recipient_type = query.get("type", [""])[0].upper()
            target = query.get("target", [""])[0]

            if not recipient_type or not target:
                self.send_json({"success": False, "message": "Type and target required."}, 400)
                return

            conn = get_db()

            unread = conn.execute("""
                SELECT COUNT(*) FROM notifications
                WHERE UPPER(recipient_type) = ?
                AND recipient_id = ? AND is_read = 0
            """, (recipient_type, target)).fetchone()[0]

            rows = conn.execute("""
                SELECT n.id, n.recipient_type, n.recipient_id, n.doubt_id,
                       n.title, n.message, n.is_read, n.created_at,
                       d.subject, d.question, d.student_name,
                       d.teacher_reply, d.teacher_name, d.status, d.image_path
                FROM notifications n
                LEFT JOIN doubts d ON n.doubt_id = d.id
                WHERE UPPER(n.recipient_type) = ? AND n.recipient_id = ?
                ORDER BY n.id DESC LIMIT 30
            """, (recipient_type, target)).fetchall()

            conn.close()

            notifications = []
            for row in rows:
                item = dict(row)
                item["image_url"] = (
                    "/" + item["image_path"].lstrip("/")
                    if item["image_path"] else ""
                )
                del item["image_path"]
                notifications.append(item)

            self.send_json({
                "success": True,
                "unread_count": unread,
                "notifications": notifications
            })
            return

        self.serve_static(path)

    def serve_static(self, req_path):
        clean_path = req_path.lstrip("/") or "index.html"
        safe_path = os.path.abspath(os.path.join(PUBLIC_DIR, clean_path))

        if os.path.commonpath([PUBLIC_DIR, safe_path]) != PUBLIC_DIR:
            self.send_error(403)
            return

        if os.path.isdir(safe_path):
            safe_path = os.path.join(safe_path, "index.html")

        if not os.path.isfile(safe_path):
            self.send_error(404, "File Not Found")
            return

        mime_type, _ = mimetypes.guess_type(safe_path)
        mime_type = mime_type or "application/octet-stream"

        with open(safe_path, "rb") as file:
            content = file.read()

        self.send_response(200)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        content_type = self.headers.get("Content-Type", "")
        content_length = int(self.headers.get("Content-Length", 0))

        if path == "/api/register":
            self.handle_register(content_type, content_length)
        elif path == "/api/login":
            self.send_json({
                "success": False,
                "message": "Password login is not used. Enter your Student Code."
            }, 410)
        elif path == "/api/submit":
            self.handle_submit(content_type, content_length)
        elif path == "/api/reply":
            self.handle_reply(content_type, content_length)
        elif path == "/api/notifications/mark-read":
            self.handle_mark_read(content_type, content_length)
        else:
            self.send_error(404, "API Endpoint Not Found")

    def handle_register(self, content_type, content_length):
        fields = self.read_fields(content_type, content_length)

        full_name = str(fields.get("full_name", "")).strip()
        usn = str(fields.get("usn", "")).strip().upper()

        if not full_name or not usn:
            self.send_json({
                "success": False,
                "message": "Full Name and USN are required."
            }, 400)
            return

        if len(full_name) > 100 or len(usn) > 30:
            self.send_json({
                "success": False,
                "message": "Please check the name and USN."
            }, 400)
            return

        conn = get_db()
        cursor = conn.cursor()

        existing = cursor.execute("""
            SELECT student_code FROM student_profiles
            WHERE UPPER(usn) = UPPER(?)
        """, (usn,)).fetchone()

        if existing:
            conn.close()
            self.send_json({
                "success": False,
                "message": "This USN is already registered. Enter your existing Student Code.",
                "student_code": existing["student_code"]
            }, 409)
            return

        while True:
            student_code = generate_code("STU-")
            exists = cursor.execute("""
                SELECT 1 FROM anonymous_students WHERE student_code = ?
            """, (student_code,)).fetchone()

            if not exists:
                exists = cursor.execute("""
                    SELECT 1 FROM student_profiles WHERE student_code = ?
                """, (student_code,)).fetchone()

            if not exists:
                break

        cursor.execute("""
            INSERT INTO student_profiles (student_code, full_name, usn)
            VALUES (?, ?, ?)
        """, (student_code, full_name, usn))

        cursor.execute("""
            INSERT OR IGNORE INTO anonymous_students (student_code)
            VALUES (?)
        """, (student_code,))

        conn.commit()
        conn.close()

        create_notification(
            "STUDENT",
            student_code,
            0,
            "Welcome to QuietConnect!",
            "Your registration is successful. Save your Student Code."
        )

        self.send_json({
            "success": True,
            "message": "Registration successful. Save your Student Code.",
            "student_code": student_code,
            "student": {
                "full_name": full_name,
                "usn": usn,
                "student_code": student_code
            }
        })

    def handle_submit(self, content_type, content_length):
        fields = {}
        saved_image_path = ""

        if "multipart/form-data" in content_type:
            body = self.rfile.read(content_length)
            msg_bytes = (
                b"Content-Type: " + content_type.encode()
                + b"\r\n\r\n" + body
            )
            msg = email.message_from_bytes(msg_bytes)

            for part in msg.walk():
                if part.get_content_maintype() == "multipart":
                    continue

                disposition = part.get("Content-Disposition", "")
                if not disposition:
                    continue

                name = part.get_param("name", header="content-disposition")
                filename = part.get_filename()
                payload = part.get_payload(decode=True) or b""

                if not name:
                    continue

                if filename and name == "question_image" and payload:
                    if len(payload) > 5 * 1024 * 1024:
                        self.send_json({"success": False, "message": "Image must be smaller than 5 MB."}, 400)
                        return

                    is_png = payload.startswith(b"\x89PNG\r\n\x1a\n")
                    is_jpg = payload.startswith(b"\xff\xd8\xff")

                    if not (is_png or is_jpg):
                        self.send_json({"success": False, "message": "Only valid JPG and PNG images are allowed."}, 400)
                        return

                    extension = ".png" if is_png else ".jpg"
                    image_name = generate_code("IMG") + extension

                    with open(os.path.join(UPLOADS_DIR, image_name), "wb") as file:
                        file.write(payload)

                    saved_image_path = "uploads/" + image_name
                else:
                    fields[name] = payload.decode("utf-8", errors="replace")
        else:
            fields = self.read_fields(content_type, content_length)

        subject = str(fields.get("subject", "")).strip()
        question = str(fields.get("question", "")).strip()
        student_name = str(fields.get("student_name", "")).strip()
        student_code = str(fields.get("student_code", "")).strip()

        if subject not in ALLOWED_SUBJECTS:
            self.send_json({"success": False, "message": "Invalid subject."}, 400)
            return

        if not question:
            self.send_json({"success": False, "message": "Please enter your question."}, 400)
            return

        conn = get_db()
        cursor = conn.cursor()

        if student_code:
            exists = cursor.execute("""
                SELECT full_name FROM student_profiles
                WHERE student_code = ?
            """, (student_code,)).fetchone()

            if not exists:
                exists = cursor.execute("""
                    SELECT 1 FROM anonymous_students WHERE student_code = ?
                """, (student_code,)).fetchone()

            if not exists:
                conn.close()
                self.send_json({"success": False, "message": "Invalid Student Code."}, 400)
                return

            if exists and isinstance(exists, sqlite3.Row) and "full_name" in exists.keys():
                student_name = exists["full_name"]
        else:
            conn.close()
            self.send_json({
                "success": False,
                "message": "Register or enter your Student Code before submitting a doubt."
            }, 400)
            return

        tracking_code = generate_code("QC-")

        cursor.execute("""
            INSERT INTO doubts
            (tracking_code, student_code, student_name, subject, question, image_path, status)
            VALUES (?, ?, ?, ?, ?, ?, 'Pending')
        """, (
            tracking_code,
            student_code,
            student_name,
            subject,
            question,
            saved_image_path
        ))

        doubt_id = cursor.lastrowid
        conn.commit()
        conn.close()

        preview = question[:87] + ("..." if len(question) > 90 else "")
        display_name = student_name or "Student"

        create_notification(
            "TEACHER",
            subject,
            doubt_id,
            "New Doubt: " + subject,
            f'{display_name} asked: "{preview}"'
        )

        self.send_json({
            "success": True,
            "message": "Doubt submitted successfully.",
            "tracking_code": tracking_code,
            "student_code": student_code,
            "image_url": "/" + saved_image_path if saved_image_path else ""
        })

    def handle_reply(self, content_type, content_length):
        fields = self.read_fields(content_type, content_length)

        try:
            doubt_id = int(fields.get("doubt_id", ""))
        except (ValueError, TypeError):
            self.send_json({"success": False, "message": "Invalid doubt ID."}, 400)
            return

        teacher_name = str(fields.get("teacher_name", "")).strip()
        reply = str(fields.get("reply", "")).strip()

        if not reply:
            self.send_json({"success": False, "message": "Reply is required."}, 400)
            return

        conn = get_db()
        cursor = conn.cursor()

        doubt = cursor.execute("""
            SELECT student_code, subject FROM doubts WHERE id = ?
        """, (doubt_id,)).fetchone()

        if not doubt:
            conn.close()
            self.send_json({"success": False, "message": "Doubt not found."}, 404)
            return

        cursor.execute("""
            UPDATE doubts
            SET teacher_reply = ?, teacher_name = ?, status = 'Answered'
            WHERE id = ?
        """, (reply, teacher_name, doubt_id))

        conn.commit()
        conn.close()

        student_code = doubt["student_code"]
        subject = doubt["subject"]

        if student_code:
            preview = reply[:87] + ("..." if len(reply) > 90 else "")
            create_notification(
                "STUDENT",
                student_code,
                doubt_id,
                "New Reply: " + subject,
                f'{teacher_name or "Teacher"} replied: "{preview}"'
            )

        self.send_json({"success": True, "message": "Reply saved successfully."})

    def handle_mark_read(self, content_type, content_length):
        fields = self.read_fields(content_type, content_length)

        conn = get_db()
        cursor = conn.cursor()

        if str(fields.get("all", "")) in ("1", "true"):
            recipient_type = str(fields.get("type", "")).upper()
            target = str(fields.get("target", ""))

            if not recipient_type or not target:
                conn.close()
                self.send_json({"success": False, "message": "Type and target required."}, 400)
                return

            cursor.execute("""
                UPDATE notifications SET is_read = 1
                WHERE UPPER(recipient_type) = ? AND recipient_id = ?
            """, (recipient_type, target))
        else:
            try:
                notification_id = int(fields.get("id", ""))
            except (ValueError, TypeError):
                conn.close()
                self.send_json({"success": False, "message": "Invalid notification ID."}, 400)
                return

            cursor.execute("""
                UPDATE notifications SET is_read = 1 WHERE id = ?
            """, (notification_id,))

        conn.commit()
        conn.close()

        self.send_json({"success": True, "message": "Notifications updated."})


def run_server():
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), QuietConnectHandler)

    print("----------------------------------")
    print("QuietConnect server is ready.")
    print(f"Address: http://127.0.0.1:{PORT}")
    print("----------------------------------")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down QuietConnect.")
        server.server_close()


if __name__ == "__main__":
    run_server()