import os
import json
import queue
import sqlite3
import threading
from datetime import datetime, timedelta

import psutil
import tkinter as tk
from tkinter import ttk, messagebox
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ============================================================
# DATATRACE
# Cross-Application Data Exposure & Leakage Risk Visualizer
# ============================================================

APP_NAME = "DataTrace"
DATABASE_NAME = "datatrace.db"
WATCH_FOLDER = os.path.abspath("test_environment")
CORRELATION_WINDOW = 30

PROCESS_CATEGORIES = {
    "BROWSER": {
        "chrome.exe", "msedge.exe", "firefox.exe",
        "brave.exe", "opera.exe"
    },
    "DEVELOPMENT": {
        "python.exe", "pythonw.exe", "code.exe",
        "pycharm64.exe", "java.exe"
    },
    "USER_APPLICATION": {
        "notepad.exe", "notepad++.exe", "winword.exe",
        "excel.exe", "powerpnt.exe"
    },
    "WINDOWS_SHELL": {"explorer.exe"},
    "SYSTEM": {
        "svchost.exe", "services.exe", "lsass.exe",
        "csrss.exe", "winlogon.exe"
    }
}

SENSITIVE_FILES = {
    "sensitive_test.txt": "HIGH"
}

ui_queue = queue.Queue()


# ============================================================
# DATABASE
# ============================================================

def db_connection():
    return sqlite3.connect(DATABASE_NAME)


def initialize_database():
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            file_path TEXT,
            sensitivity TEXT,
            risk_score INTEGER DEFAULT 0,
            risk_level TEXT DEFAULT 'LOW',
            risk_reason TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            evidence_type TEXT,
            description TEXT,
            confidence TEXT
        )
    """)

    # Upgrade older DataTrace databases safely.
    columns = {
        row[1]
        for row in cursor.execute("PRAGMA table_info(events)").fetchall()
    }

    required_columns = {
        "risk_score": "INTEGER DEFAULT 0",
        "risk_level": "TEXT DEFAULT 'LOW'",
        "risk_reason": "TEXT"
    }

    for column, definition in required_columns.items():
        if column not in columns:
            cursor.execute(
                f"ALTER TABLE events ADD COLUMN {column} {definition}"
            )

    connection.commit()
    connection.close()


# ============================================================
# HELPERS
# ============================================================

def now_string():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def classify_process(process_name):
    if not process_name:
        return "OTHER"

    name = process_name.lower()

    for category, names in PROCESS_CATEGORIES.items():
        if name in names:
            return category

    return "OTHER"


def get_process_context():
    processes = []

    for process in psutil.process_iter(["pid", "ppid", "name"]):
        try:
            info = process.info
            name = info.get("name") or "Unknown"

            processes.append({
                "pid": info.get("pid"),
                "ppid": info.get("ppid"),
                "name": name,
                "category": classify_process(name)
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return processes


def calculate_risk(sensitivity, process_categories=None,
                   clipboard_followed=False):
    process_categories = process_categories or set()

    risk_score = 0
    reasons = []

    if sensitivity == "HIGH":
        risk_score += 30
        reasons.append("Sensitive file involved (+30)")

    if "BROWSER" in process_categories:
        risk_score += 10
        reasons.append("Browser process present (+10)")

    if "USER_APPLICATION" in process_categories:
        risk_score += 5
        reasons.append("User application present (+5)")

    if clipboard_followed:
        risk_score += 25
        reasons.append("Sensitive activity followed by clipboard activity (+25)")

    risk_score = min(risk_score, 100)

    if risk_score >= 50:
        risk_level = "HIGH"
    elif risk_score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    if not reasons:
        reasons.append("No risk factors detected")

    return risk_score, risk_level, "; ".join(reasons)


def save_event(event_type, file_path, sensitivity,
               risk_score, risk_level, risk_reason):
    timestamp = now_string()

    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO events
        (
            timestamp,
            event_type,
            file_path,
            sensitivity,
            risk_score,
            risk_level,
            risk_reason
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        timestamp,
        event_type,
        file_path,
        sensitivity,
        risk_score,
        risk_level,
        risk_reason
    ))

    connection.commit()
    connection.close()

    return timestamp


def save_evidence(evidence_type, description, confidence):
    timestamp = now_string()

    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO evidence
        (
            timestamp,
            evidence_type,
            description,
            confidence
        )
        VALUES (?, ?, ?, ?)
    """, (
        timestamp,
        evidence_type,
        description,
        confidence
    ))

    connection.commit()
    connection.close()

    return timestamp


def get_recent_sensitive_event():
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT timestamp, event_type, file_path, sensitivity
        FROM events
        WHERE sensitivity = 'HIGH'
        ORDER BY id DESC
        LIMIT 1
    """)

    event = cursor.fetchone()
    connection.close()
    return event


def get_latest_events(limit=100):
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, timestamp, event_type, file_path,
               sensitivity, risk_score, risk_level, risk_reason
        FROM events
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    connection.close()
    return rows


def get_latest_evidence(limit=100):
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, timestamp, evidence_type,
               description, confidence
        FROM evidence
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    connection.close()
    return rows


def get_statistics():
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("SELECT COUNT(*) FROM events")
    total_events = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM events WHERE sensitivity = 'HIGH'"
    )
    sensitive_events = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM evidence WHERE evidence_type = 'CLIPBOARD_EVENT'"
    )
    clipboard_events = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM evidence WHERE evidence_type = 'POTENTIAL_DATA_FLOW'"
    )
    flow_events = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM events WHERE risk_level = 'HIGH'"
    )
    high_risk = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM events WHERE risk_level = 'MEDIUM'"
    )
    medium_risk = cursor.fetchone()[0]

    connection.close()

    return {
        "total_events": total_events,
        "sensitive_events": sensitive_events,
        "clipboard_events": clipboard_events,
        "flow_events": flow_events,
        "high_risk": high_risk,
        "medium_risk": medium_risk
    }


# ============================================================
# FILE SYSTEM MONITOR
# ============================================================

class DataTraceHandler(FileSystemEventHandler):

    def __init__(self, app):
        super().__init__()
        self.app = app

    def process_event(self, event_type, path):
        if os.path.isdir(path):
            return

        filename = os.path.basename(path)
        sensitivity = SENSITIVE_FILES.get(filename, "NONE")

        processes = get_process_context()

        categories = {
            process["category"]
            for process in processes
        }

        risk_score, risk_level, risk_reason = calculate_risk(
            sensitivity,
            categories
        )

        timestamp = save_event(
            event_type,
            path,
            sensitivity,
            risk_score,
            risk_level,
            risk_reason
        )

        if sensitivity == "HIGH":
            save_evidence(
                "FILESYSTEM_EVENT",
                (
                    f"{event_type} detected for sensitive file "
                    f"{filename}."
                ),
                "OBSERVED"
            )

            process_summary = [
                f'{p["name"]} (PID {p["pid"]}, {p["category"]})'
                for p in processes[:25]
            ]

            ui_queue.put({
                "type": "process_context",
                "timestamp": timestamp,
                "processes": process_summary
            })

        ui_queue.put({
            "type": "event",
            "event_type": event_type,
            "path": path,
            "sensitivity": sensitivity,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "risk_reason": risk_reason,
            "timestamp": timestamp
        })

    def on_modified(self, event):
        self.process_event("MODIFIED", event.src_path)

    def on_created(self, event):
        self.process_event("CREATED", event.src_path)

    def on_deleted(self, event):
        self.process_event("DELETED", event.src_path)


# ============================================================
# GUI APPLICATION
# ============================================================

class DataTraceApp:

    def __init__(self, root):
        self.root = root
        self.root.title("DataTrace | Data Exposure & Leakage Risk Visualizer")
        self.root.geometry("1180x760")
        self.root.minsize(1000, 650)

        self.observer = None
        self.monitoring = False
        self.last_clipboard = ""
        self.last_sensitive_time = None
        self.last_sensitive_file = None
        self.latest_processes = []

        self.setup_style()
        self.build_header()
        self.build_dashboard()
        self.build_notebook()
        self.build_statusbar()

        initialize_database()
        self.refresh_all()

        self.root.after(300, self.process_ui_queue)
        self.root.after(700, self.poll_clipboard)

        self.root.protocol("WM_DELETE_WINDOW", self.close_app)

    # --------------------------------------------------------
    # STYLE
    # --------------------------------------------------------

    def setup_style(self):
        style = ttk.Style()

        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "Title.TLabel",
            font=("Segoe UI", 20, "bold")
        )

        style.configure(
            "Subtitle.TLabel",
            font=("Segoe UI", 10)
        )

        style.configure(
            "Card.TFrame",
            relief="solid",
            borderwidth=1
        )

        style.configure(
            "CardTitle.TLabel",
            font=("Segoe UI", 10, "bold")
        )

        style.configure(
            "CardValue.TLabel",
            font=("Segoe UI", 20, "bold")
        )

        style.configure(
            "Treeview",
            rowheight=28,
            font=("Segoe UI", 9)
        )

        style.configure(
            "Treeview.Heading",
            font=("Segoe UI", 9, "bold")
        )

    # --------------------------------------------------------
    # HEADER
    # --------------------------------------------------------

    def build_header(self):
        header = ttk.Frame(self.root, padding=(18, 14))
        header.pack(fill="x")

        left = ttk.Frame(header)
        left.pack(side="left")

        ttk.Label(
            left,
            text="DataTrace",
            style="Title.TLabel"
        ).pack(anchor="w")

        ttk.Label(
            left,
            text="Cross-Application Data Exposure & Leakage Risk Visualizer",
            style="Subtitle.TLabel"
        ).pack(anchor="w", pady=(2, 0))

        controls = ttk.Frame(header)
        controls.pack(side="right")

        self.start_button = ttk.Button(
            controls,
            text="▶ Start Monitoring",
            command=self.start_monitoring
        )
        self.start_button.pack(side="left", padx=5)

        self.stop_button = ttk.Button(
            controls,
            text="■ Stop",
            command=self.stop_monitoring,
            state="disabled"
        )
        self.stop_button.pack(side="left", padx=5)

        ttk.Button(
            controls,
            text="↻ Refresh",
            command=self.refresh_all
        ).pack(side="left", padx=5)

    # --------------------------------------------------------
    # DASHBOARD CARDS
    # --------------------------------------------------------

    def build_dashboard(self):
        frame = ttk.Frame(self.root, padding=(18, 0, 18, 10))
        frame.pack(fill="x")

        self.card_values = {}

        cards = [
            ("Events", "total_events"),
            ("Sensitive", "sensitive_events"),
            ("Clipboard", "clipboard_events"),
            ("Potential Flows", "flow_events"),
            ("High Risk", "high_risk"),
            ("Medium Risk", "medium_risk")
        ]

        for title, key in cards:
            card = ttk.Frame(frame, style="Card.TFrame", padding=12)
            card.pack(side="left", fill="x", expand=True, padx=4)

            ttk.Label(
                card,
                text=title,
                style="CardTitle.TLabel"
            ).pack(anchor="w")

            value = ttk.Label(
                card,
                text="0",
                style="CardValue.TLabel"
            )
            value.pack(anchor="w", pady=(3, 0))

            self.card_values[key] = value

    # --------------------------------------------------------
    # NOTEBOOK
    # --------------------------------------------------------

    def build_notebook(self):
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=18, pady=5)

        self.dashboard_tab = ttk.Frame(self.notebook, padding=15)
        self.timeline_tab = ttk.Frame(self.notebook, padding=10)
        self.evidence_tab = ttk.Frame(self.notebook, padding=10)
        self.process_tab = ttk.Frame(self.notebook, padding=10)
        self.flow_tab = ttk.Frame(self.notebook, padding=15)

        self.notebook.add(
            self.dashboard_tab,
            text="  Dashboard  "
        )
        self.notebook.add(
            self.timeline_tab,
            text="  Timeline  "
        )
        self.notebook.add(
            self.evidence_tab,
            text="  Evidence  "
        )
        self.notebook.add(
            self.process_tab,
            text="  Processes  "
        )
        self.notebook.add(
            self.flow_tab,
            text="  Exposure Path  "
        )

        self.build_dashboard_details()
        self.build_timeline()
        self.build_evidence()
        self.build_processes()
        self.build_flow()

    # --------------------------------------------------------
    # DASHBOARD DETAILS
    # --------------------------------------------------------

    def build_dashboard_details(self):
        top = ttk.Frame(self.dashboard_tab)
        top.pack(fill="x")

        status_frame = ttk.LabelFrame(
            top,
            text="Monitoring Status",
            padding=15
        )
        status_frame.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 8)
        )

        self.monitor_status = ttk.Label(
            status_frame,
            text="● STOPPED",
            font=("Segoe UI", 16, "bold")
        )
        self.monitor_status.pack(anchor="w")

        ttk.Label(
            status_frame,
            text=f"Watched folder: {WATCH_FOLDER}",
            wraplength=450
        ).pack(anchor="w", pady=(10, 0))

        ttk.Label(
            status_frame,
            text="Clipboard content is detected but never stored.",
            wraplength=450
        ).pack(anchor="w", pady=(5, 0))

        info_frame = ttk.LabelFrame(
            top,
            text="Detection Model",
            padding=15
        )
        info_frame.pack(
            side="right",
            fill="both",
            expand=True,
            padx=(8, 0)
        )

        model_text = (
            "OBSERVED\n"
            "• Filesystem activity\n"
            "• Clipboard changes\n"
            "• Process snapshot\n\n"
            "INFERRED\n"
            "• Potential data-flow correlation\n"
            "• Risk score based on observed factors"
        )

        ttk.Label(
            info_frame,
            text=model_text,
            justify="left"
        ).pack(anchor="w")

        explanation = ttk.LabelFrame(
            self.dashboard_tab,
            text="Important Interpretation",
            padding=15
        )
        explanation.pack(fill="x", pady=(15, 0))

        ttk.Label(
            explanation,
            text=(
                "DataTrace highlights possible exposure paths. A correlation "
                "between a sensitive-file event and clipboard activity does "
                "not by itself prove that sensitive contents were copied or "
                "exfiltrated."
            ),
            wraplength=1050,
            justify="left"
        ).pack(anchor="w")

    # --------------------------------------------------------
    # TIMELINE
    # --------------------------------------------------------

    def build_timeline(self):
        top = ttk.Frame(self.timeline_tab)
        top.pack(fill="x", pady=(0, 8))

        ttk.Label(
            top,
            text="Filesystem event timeline",
            font=("Segoe UI", 12, "bold")
        ).pack(side="left")

        ttk.Button(
            top,
            text="Refresh",
            command=self.refresh_timeline
        ).pack(side="right")

        columns = (
            "time", "type", "file", "sensitivity",
            "score", "level", "reason"
        )

        self.timeline_tree = ttk.Treeview(
            self.timeline_tab,
            columns=columns,
            show="headings"
        )

        headings = {
            "time": "Time",
            "type": "Event",
            "file": "File",
            "sensitivity": "Sensitivity",
            "score": "Risk",
            "level": "Level",
            "reason": "Reason"
        }

        widths = {
            "time": 145,
            "type": 90,
            "file": 250,
            "sensitivity": 90,
            "score": 60,
            "level": 80,
            "reason": 430
        }

        for column in columns:
            self.timeline_tree.heading(
                column,
                text=headings[column]
            )
            self.timeline_tree.column(
                column,
                width=widths[column],
                anchor="w"
            )

        scrollbar = ttk.Scrollbar(
            self.timeline_tab,
            orient="vertical",
            command=self.timeline_tree.yview
        )
        self.timeline_tree.configure(
            yscrollcommand=scrollbar.set
        )

        self.timeline_tree.pack(
            side="left",
            fill="both",
            expand=True
        )
        scrollbar.pack(
            side="right",
            fill="y"
        )

    # --------------------------------------------------------
    # EVIDENCE
    # --------------------------------------------------------

    def build_evidence(self):
        top = ttk.Frame(self.evidence_tab)
        top.pack(fill="x", pady=(0, 8))

        ttk.Label(
            top,
            text="Evidence history",
            font=("Segoe UI", 12, "bold")
        ).pack(side="left")

        ttk.Button(
            top,
            text="Refresh",
            command=self.refresh_evidence
        ).pack(side="right")

        columns = (
            "id", "time", "type", "description", "confidence"
        )

        self.evidence_tree = ttk.Treeview(
            self.evidence_tab,
            columns=columns,
            show="headings"
        )

        headings = {
            "id": "ID",
            "time": "Time",
            "type": "Evidence Type",
            "description": "Description",
            "confidence": "Confidence"
        }

        widths = {
            "id": 55,
            "time": 145,
            "type": 170,
            "description": 610,
            "confidence": 100
        }

        for column in columns:
            self.evidence_tree.heading(
                column,
                text=headings[column]
            )
            self.evidence_tree.column(
                column,
                width=widths[column],
                anchor="w"
            )

        scrollbar = ttk.Scrollbar(
            self.evidence_tab,
            orient="vertical",
            command=self.evidence_tree.yview
        )
        self.evidence_tree.configure(
            yscrollcommand=scrollbar.set
        )

        self.evidence_tree.pack(
            side="left",
            fill="both",
            expand=True
        )
        scrollbar.pack(
            side="right",
            fill="y"
        )

    # --------------------------------------------------------
    # PROCESSES
    # --------------------------------------------------------

    def build_processes(self):
        top = ttk.Frame(self.process_tab)
        top.pack(fill="x", pady=(0, 8))

        ttk.Label(
            top,
            text="Latest process context",
            font=("Segoe UI", 12, "bold")
        ).pack(side="left")

        ttk.Button(
            top,
            text="Refresh Snapshot",
            command=self.refresh_process_snapshot
        ).pack(side="right")

        columns = ("pid", "ppid", "name", "category")

        self.process_tree = ttk.Treeview(
            self.process_tab,
            columns=columns,
            show="headings"
        )

        headings = {
            "pid": "PID",
            "ppid": "PPID",
            "name": "Process",
            "category": "Category"
        }

        widths = {
            "pid": 100,
            "ppid": 100,
            "name": 300,
            "category": 220
        }

        for column in columns:
            self.process_tree.heading(
                column,
                text=headings[column]
            )
            self.process_tree.column(
                column,
                width=widths[column],
                anchor="w"
            )

        self.process_tree.pack(
            fill="both",
            expand=True
        )

        self.process_note = ttk.Label(
            self.process_tab,
            text=(
                "Note: a process snapshot shows processes that were running "
                "when the event occurred. It is contextual evidence, not "
                "proof that a process accessed a particular file."
            ),
            wraplength=1000,
            justify="left"
        )
        self.process_note.pack(
            anchor="w",
            pady=(10, 0)
        )

    # --------------------------------------------------------
    # EXPOSURE PATH
    # --------------------------------------------------------

    def build_flow(self):
        ttk.Label(
            self.flow_tab,
            text="Potential Data Exposure Path",
            font=("Segoe UI", 15, "bold")
        ).pack(anchor="w")

        ttk.Label(
            self.flow_tab,
            text=(
                "This visual represents a possible relationship derived from "
                "observed events. It is not proof of content transfer."
            ),
            wraplength=1000
        ).pack(anchor="w", pady=(5, 15))

        self.flow_canvas = tk.Canvas(
            self.flow_tab,
            height=280,
            highlightthickness=0
        )
        self.flow_canvas.pack(
            fill="x",
            padx=10
        )

        self.flow_text = tk.Text(
            self.flow_tab,
            height=8,
            wrap="word",
            state="disabled"
        )
        self.flow_text.pack(
            fill="both",
            expand=True,
            pady=(15, 0)
        )

        self.draw_default_flow()

    def draw_default_flow(self):
        self.flow_canvas.delete("all")

        width = max(
            self.flow_canvas.winfo_width(),
            850
        )

        nodes = [
            ("Sensitive\nFile", 100),
            ("Application /\nProcess Context", 310),
            ("Clipboard", 540),
            ("Potential\nExposure", 760)
        ]

        y = 130

        for index, (label, x) in enumerate(nodes):
            self.flow_canvas.create_rectangle(
                x - 70, y - 45,
                x + 70, y + 45,
                width=2
            )
            self.flow_canvas.create_text(
                x, y,
                text=label,
                font=("Segoe UI", 10, "bold")
            )

            if index < len(nodes) - 1:
                next_x = nodes[index + 1][1]
                self.flow_canvas.create_line(
                    x + 70, y,
                    next_x - 70, y,
                    arrow=tk.LAST,
                    width=2
                )

    def update_flow(self, description):
        self.draw_default_flow()

        self.flow_text.configure(state="normal")
        self.flow_text.delete("1.0", tk.END)
        self.flow_text.insert(
            tk.END,
            "LATEST CORRELATED PATH\n\n"
            + description
            + "\n\n"
            "Confidence: INFERRED\n"
            "Interpretation: potential data-flow relationship only."
        )
        self.flow_text.configure(state="disabled")

    # --------------------------------------------------------
    # STATUS BAR
    # --------------------------------------------------------

    def build_statusbar(self):
        self.status_var = tk.StringVar(
            value="Ready. Monitoring is stopped."
        )

        status = ttk.Label(
            self.root,
            textvariable=self.status_var,
            relief="sunken",
            anchor="w",
            padding=(8, 4)
        )
        status.pack(fill="x", side="bottom")

    # --------------------------------------------------------
    # MONITORING
    # --------------------------------------------------------

    def start_monitoring(self):
        if self.monitoring:
            return

        os.makedirs(WATCH_FOLDER, exist_ok=True)

        self.observer = Observer()
        handler = DataTraceHandler(self)

        self.observer.schedule(
            handler,
            WATCH_FOLDER,
            recursive=True
        )

        self.observer.start()
        self.monitoring = True

        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")

        self.monitor_status.configure(
            text="● RUNNING"
        )

        self.status_var.set(
            f"Monitoring: {WATCH_FOLDER}"
        )

    def stop_monitoring(self):
        if not self.monitoring:
            return

        try:
            self.observer.stop()
            self.observer.join(timeout=2)
        except Exception:
            pass

        self.observer = None
        self.monitoring = False

        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")

        self.monitor_status.configure(
            text="● STOPPED"
        )

        self.status_var.set(
            "Monitoring stopped."
        )

    # --------------------------------------------------------
    # CLIPBOARD MONITOR
    # --------------------------------------------------------

    def poll_clipboard(self):
        try:
            current = self.root.clipboard_get()

            if current != self.last_clipboard:
                self.last_clipboard = current

                timestamp = save_evidence(
                    "CLIPBOARD_EVENT",
                    "Clipboard content changed. Content not stored.",
                    "OBSERVED"
                )

                self.status_var.set(
                    f"Clipboard event detected at {timestamp}"
                )

                self.check_clipboard_correlation()

                ui_queue.put({
                    "type": "clipboard"
                })

        except tk.TclError:
            pass
        except Exception:
            pass

        self.root.after(700, self.poll_clipboard)

    def check_clipboard_correlation(self):
        recent = get_recent_sensitive_event()

        if recent is None:
            return

        try:
            event_time = datetime.strptime(
                recent[0],
                "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            return

        age = (
            datetime.now() - event_time
        ).total_seconds()

        if 0 <= age <= CORRELATION_WINDOW:
            description = (
                "Sensitive file activity was followed by clipboard "
                f"activity within {CORRELATION_WINDOW} seconds. "
                "This represents a potential data-flow relationship."
            )

            save_evidence(
                "POTENTIAL_DATA_FLOW",
                description,
                "INFERRED"
            )

            self.last_sensitive_time = event_time
            self.last_sensitive_file = recent[2]

            # Add a second risk record for the correlated path.
            calculate_risk(
                "HIGH",
                set(),
                clipboard_followed=True
            )

            ui_queue.put({
                "type": "flow",
                "description": (
                    f"Sensitive file: {recent[2]}\n"
                    "        ↓\n"
                    "Clipboard activity detected\n"
                    "        ↓\n"
                    "Potential cross-application exposure path"
                )
            })

    # --------------------------------------------------------
    # QUEUE PROCESSING
    # --------------------------------------------------------

    def process_ui_queue(self):
        try:
            while True:
                item = ui_queue.get_nowait()

                if item["type"] == "event":
                    self.status_var.set(
                        f'{item["event_type"]}: '
                        f'{os.path.basename(item["path"])} | '
                        f'Risk {item["risk_score"]}/100 '
                        f'({item["risk_level"]})'
                    )

                elif item["type"] == "process_context":
                    self.latest_processes = item["processes"]

                elif item["type"] == "flow":
                    self.update_flow(item["description"])

                elif item["type"] == "clipboard":
                    pass

                self.refresh_all()

        except queue.Empty:
            pass

        self.root.after(300, self.process_ui_queue)

    # --------------------------------------------------------
    # REFRESH
    # --------------------------------------------------------

    def refresh_all(self):
        self.refresh_cards()
        self.refresh_timeline()
        self.refresh_evidence()
        self.refresh_process_snapshot()

    def refresh_cards(self):
        stats = get_statistics()

        for key, value in stats.items():
            if key in self.card_values:
                self.card_values[key].configure(
                    text=str(value)
                )

    def refresh_timeline(self):
        if not hasattr(self, "timeline_tree"):
            return

        for item in self.timeline_tree.get_children():
            self.timeline_tree.delete(item)

        for row in get_latest_events():
            (
                event_id,
                timestamp,
                event_type,
                file_path,
                sensitivity,
                risk_score,
                risk_level,
                risk_reason
            ) = row

            self.timeline_tree.insert(
                "",
                "end",
                values=(
                    timestamp,
                    event_type,
                    file_path,
                    sensitivity,
                    risk_score,
                    risk_level,
                    risk_reason or ""
                )
            )

    def refresh_evidence(self):
        if not hasattr(self, "evidence_tree"):
            return

        for item in self.evidence_tree.get_children():
            self.evidence_tree.delete(item)

        for row in get_latest_evidence():
            self.evidence_tree.insert(
                "",
                "end",
                values=row
            )

    def refresh_process_snapshot(self):
        if not hasattr(self, "process_tree"):
            return

        for item in self.process_tree.get_children():
            self.process_tree.delete(item)

        processes = get_process_context()

        for process in processes[:100]:
            self.process_tree.insert(
                "",
                "end",
                values=(
                    process["pid"],
                    process["ppid"],
                    process["name"],
                    process["category"]
                )
            )

    # --------------------------------------------------------
    # CLOSE
    # --------------------------------------------------------

    def close_app(self):
        self.stop_monitoring()
        self.root.destroy()


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    initialize_database()

    root = tk.Tk()
    app = DataTraceApp(root)
    root.mainloop()
