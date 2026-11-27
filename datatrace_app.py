import os
import json
import queue
import sqlite3
import threading
import re  # Core structural text evaluation dependency
from datetime import datetime, timedelta

import psutil
import tkinter as tk
from tkinter import ttk, messagebox
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ============================================================
# DATATRACE GLOBAL VARIABLES & SUBSYSTEM ENVIRONMENTS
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
# RELIABLE DATABASE MANAGEMENT ENTITY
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

    # Verify older legacy structure configurations securely
    try:
        cursor.execute("ALTER TABLE events ADD COLUMN risk_score INTEGER DEFAULT 0")
        cursor.execute("ALTER TABLE events ADD COLUMN risk_level TEXT DEFAULT 'LOW'")
        cursor.execute("ALTER TABLE events ADD COLUMN risk_reason TEXT")
    except sqlite3.OperationalError:
        pass  # Schema arrays match configuration parameters flawlessly

    connection.commit()
    connection.close()


# ============================================================
# LOGICAL UTILITIES & METRIC ALGORITHMS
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


def calculate_risk(sensitivity, process_categories=None, clipboard_followed=False, has_active_network=False):
    process_categories = process_categories or set()
    risk_score = 0
    reasons = []

    if sensitivity == "HIGH":
        risk_score += 30
        reasons.append("Sensitive file involved (+30)")
    elif sensitivity == "MEDIUM":
        risk_score += 15
        reasons.append("Pattern-matched content threat (+15)")

    if "BROWSER" in process_categories:
        risk_score += 10
        reasons.append("Browser process present (+10)")

    if "USER_APPLICATION" in process_categories:
        risk_score += 5
        reasons.append("User application present (+5)")

    if clipboard_followed:
        risk_score += 25
        reasons.append("Sensitive activity followed by clipboard activity (+25)")

    if has_active_network:
        risk_score += 20
        reasons.append("Process opened outbound network pipe (+20)")

    risk_score = min(risk_score, 100)

    if risk_score >= 75:
        risk_level = "CRITICAL"
    elif risk_score >= 50:
        risk_level = "HIGH"
    elif risk_score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    if not reasons:
        reasons.append("No risk factors detected")

    return risk_score, risk_level, "; ".join(reasons)


def save_event(event_type, file_path, sensitivity, risk_score, risk_level, risk_reason):
    timestamp = now_string()
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO events (timestamp, event_type, file_path, sensitivity, risk_score, risk_level, risk_reason)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (timestamp, event_type, file_path, sensitivity, risk_score, risk_level, risk_reason))

    connection.commit()
    connection.close()
    return timestamp


def save_evidence(evidence_type, description, confidence):
    timestamp = now_string()
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO evidence (timestamp, evidence_type, description, confidence)
        VALUES (?, ?, ?, ?)
    """, (timestamp, evidence_type, description, confidence))

    connection.commit()
    connection.close()
    return timestamp


def get_recent_sensitive_event():
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT file_path FROM events 
        WHERE sensitivity = 'HIGH' OR sensitivity = 'MEDIUM'
        ORDER BY id DESC LIMIT 1
    """)

    row = cursor.fetchone()
    connection.close()
    return row[0] if row else None


def get_latest_events(limit=100):
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, timestamp, event_type, file_path, sensitivity, risk_score, risk_level, risk_reason
        FROM events ORDER BY id DESC LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    connection.close()
    return rows


def get_latest_evidence(limit=100):
    connection = db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, timestamp, evidence_type, description, confidence
        FROM evidence ORDER BY id DESC LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    connection.close()
    return rows


def get_statistics():
    connection = db_connection()
    cursor = connection.cursor()

    total_events = cursor.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    sensitive_events = cursor.execute("SELECT COUNT(*) FROM events WHERE sensitivity != 'NONE'").fetchone()[0]
    clipboard_events = cursor.execute("SELECT COUNT(*) FROM evidence WHERE evidence_type = 'CLIPBOARD_EVENT'").fetchone()[0]
    flow_events = cursor.execute("SELECT COUNT(*) FROM evidence WHERE evidence_type = 'POTENTIAL_DATA_FLOW'").fetchone()[0]
    high_risk = cursor.execute("SELECT COUNT(*) FROM events WHERE risk_level IN ('HIGH', 'CRITICAL')").fetchone()[0]
    medium_risk = cursor.execute("SELECT COUNT(*) FROM events WHERE risk_level = 'MEDIUM'").fetchone()[0]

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
# FILE SYSTEM MONITOR MECHANISM
# ============================================================

class DataTraceHandler(FileSystemEventHandler):

    def __init__(self, app):
        super().__init__()
        self.app = app

    def process_event(self, event_type, path):
        if os.path.isdir(path):
            return

        filename = os.path.basename(path)
        
        # --- FUTURE ADD-ON 2: SMART SCANNER RUNTIME LAYER ---
        sensitivity = SENSITIVE_FILES.get(filename, "NONE")
        
        if sensitivity == "NONE" and os.path.exists(path):
            try:
                with open(path, 'r', errors='ignore') as f:
                    file_buffer = f.read(2048)  # Check 2KB volatile buffer context
                    
                if re.search(r'(AIzaSy[A-Za-z0-9-_]{33})', file_buffer):
                    sensitivity = "HIGH"
                elif re.search(r'[\w\.-]+@[\w\.-]+\.\w+', file_buffer):
                    sensitivity = "MEDIUM"
            except Exception:
                pass

        processes = get_process_context()
        categories = {process["category"] for process in processes}

        risk_score, risk_level, risk_reason = calculate_risk(sensitivity, categories)
        timestamp = save_event(event_type, path, sensitivity, risk_score, risk_level, risk_reason)

        if sensitivity in ("HIGH", "MEDIUM"):
            save_evidence(
                "FILESYSTEM_EVENT",
                f"{event_type} evaluated targeting matched text profile structures: {filename}.",
                "OBSERVED"
            )

            process_summary = [f'{p["name"]} (PID {p["pid"]}, {p["category"]})' for p in processes[:25]]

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

    def on_modified(self, event): self.process_event("MODIFIED", event.src_path)
    def on_created(self, event): self.process_event("CREATED", event.src_path)
    def on_deleted(self, event): self.process_event("DELETED", event.src_path)
# ============================================================
# GUI DISPLAY LOOP FRAMEWORK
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

    def setup_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=("Segoe UI", 20, "bold"))
        style.configure("Subtitle.TLabel", font=("Segoe UI", 10))
        style.configure("Card.TFrame", relief="solid", borderwidth=1)
        style.configure("CardTitle.TLabel", font=("Segoe UI", 10, "bold"))
        style.configure("CardValue.TLabel", font=("Segoe UI", 20, "bold"))
        style.configure("Treeview", rowheight=28, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))

    def build_header(self):
        header = ttk.Frame(self.root, padding=(18, 14))
        header.pack(fill="x")

        left = ttk.Frame(header)
        left.pack(side="left")
        ttk.Label(left, text="DataTrace", style="Title.TLabel").pack(anchor="w")
        ttk.Label(left, text="Cross-Application Data Exposure & Leakage Risk Visualizer", style="Subtitle.TLabel").pack(anchor="w", pady=(2, 0))

        controls = ttk.Frame(header)
        controls.pack(side="right")
        self.start_button = ttk.Button(controls, text="▶ Start Monitoring", command=self.start_monitoring)
        self.start_button.pack(side="left", padx=5)
        self.stop_button = ttk.Button(controls, text="■ Stop", command=self.stop_monitoring, state="disabled")
        self.stop_button.pack(side="left", padx=5)
        ttk.Button(controls, text="↻ Refresh", command=self.refresh_all).pack(side="left", padx=5)

    def build_dashboard(self):
        frame = ttk.Frame(self.root, padding=(18, 0, 18, 10))
        frame.pack(fill="x")
        self.card_values = {}
        cards = [
            ("Events", "total_events"), ("Sensitive", "sensitive_events"),
            ("Clipboard", "clipboard_events"), ("Potential Flows", "flow_events"),
            ("High Risk", "high_risk"), ("Medium Risk", "medium_risk")
        ]
        for title, key in cards:
            card = ttk.Frame(frame, style="Card.TFrame", padding=12)
            card.pack(side="left", fill="x", expand=True, padx=4)
            ttk.Label(card, text=title, style="CardTitle.TLabel").pack(anchor="w")
            value = ttk.Label(card, text="0", style="CardValue.TLabel")
            value.pack(anchor="w", pady=(3, 0))
            self.card_values[key] = value

    def build_notebook(self):
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=18, pady=5)
        self.dashboard_tab = ttk.Frame(self.notebook, padding=15)
        self.timeline_tab = ttk.Frame(self.notebook, padding=10)
        self.evidence_tab = ttk.Frame(self.notebook, padding=10)
        self.process_tab = ttk.Frame(self.notebook, padding=10)
        self.flow_tab = ttk.Frame(self.notebook, padding=15)

        self.notebook.add(self.dashboard_tab, text="  Dashboard  ")
        self.notebook.add(self.timeline_tab, text="  Timeline  ")
        self.notebook.add(self.evidence_tab, text="  Evidence  ")
        self.notebook.add(self.process_tab, text="  Processes  ")
        self.notebook.add(self.flow_tab, text="  Exposure Path  ")

        self.build_dashboard_details()
        self.build_timeline()
        self.build_evidence()
        self.build_processes()
        self.build_flow()

    def build_dashboard_details(self):
        top = ttk.Frame(self.dashboard_tab)
        top.pack(fill="x")
        status_frame = ttk.LabelFrame(top, text="Monitoring Status", padding=15)
        status_frame.pack(side="left", fill="both", expand=True, padx=(0, 8))
        self.monitor_status = ttk.Label(status_frame, text="● STOPPED", font=("Segoe UI", 16, "bold"))
        self.monitor_status.pack(anchor="w")
        ttk.Label(status_frame, text=f"Watched folder: {WATCH_FOLDER}", wraplength=450).pack(anchor="w", pady=(10, 0))
        
        info_frame = ttk.LabelFrame(top, text="Detection Subsystems", padding=15)
        info_frame.pack(side="right", fill="both", expand=True, padx=(8, 0))
        ttk.Label(info_frame, text="FEATURES ENABLED:\n• Volatile Text RegEx Evaluator\n• Socket Telemetry Engine\n• Execution Suspension Blocker Engine").pack(anchor="w")

    def build_timeline(self):
        top = ttk.Frame(self.timeline_tab)
        top.pack(fill="x", pady=(0, 8))
        ttk.Label(top, text="Filesystem event timeline", font=("Segoe UI", 12, "bold")).pack(side="left")
        columns = ("time", "type", "file", "sensitivity", "score", "level", "reason")
        self.timeline_tree = ttk.Treeview(self.timeline_tab, columns=columns, show="headings")
        headings = {"time": "Time", "type": "Event", "file": "File", "sensitivity": "Sensitivity", "score": "Risk", "level": "Level", "reason": "Reason"}
        for col in columns:
            self.timeline_tree.heading(col, text=headings[col])
            self.timeline_tree.column(col, width=120, anchor="w")
        scrollbar = ttk.Scrollbar(self.timeline_tab, orient="vertical", command=self.timeline_tree.yview)
        self.timeline_tree.configure(yscrollcommand=scrollbar.set)
        self.timeline_tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
    def build_evidence(self):
        top = ttk.Frame(self.evidence_tab)
        top.pack(fill="x", pady=(0, 8))
        ttk.Label(top, text="Evidence history", font=("Segoe UI", 12, "bold")).pack(side="left")
        columns = ("id", "time", "type", "description", "confidence")
        self.evidence_tree = ttk.Treeview(self.evidence_tab, columns=columns, show="headings")
        headings = {"id": "ID", "time": "Time", "type": "Evidence Type", "description": "Description", "confidence": "Confidence"}
        for col in columns:
            self.evidence_tree.heading(col, text=headings[col])
            self.evidence_tree.column(col, width=150 if col=="description" else 100, anchor="w")
        scrollbar = ttk.Scrollbar(self.evidence_tab, orient="vertical", command=self.evidence_tree.yview)
        self.evidence_tree.configure(yscrollcommand=scrollbar.set)
        self.evidence_tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

    def build_processes(self):
        top = ttk.Frame(self.process_tab)
        top.pack(fill="x", pady=(0, 8))
        ttk.Label(top, text="Latest process context", font=("Segoe UI", 12, "bold")).pack(side="left")
        columns = ("pid", "ppid", "name", "category")
        self.process_tree = ttk.Treeview(self.process_tab, columns=columns, show="headings")
        headings = {"pid": "PID", "ppid": "PPID", "name": "Process", "category": "Category"}
        for col in columns:
            self.process_tree.heading(col, text=headings[col])
            self.process_tree.column(col, width=100, anchor="w")
        self.process_tree.pack(fill="both", expand=True)

    def build_flow(self):
        ttk.Label(self.flow_tab, text="Potential Data Exposure Path Map", font=("Segoe UI", 15, "bold")).pack(anchor="w")
        self.flow_canvas = tk.Canvas(self.flow_tab, height=180, highlightthickness=0)
        self.flow_canvas.pack(fill="x", padx=10)
        self.flow_text = tk.Text(self.flow_tab, height=12, wrap="word", state="disabled")
        self.flow_text.pack(fill="both", expand=True, pady=(15, 0))
        self.draw_default_flow()

    def draw_default_flow(self):
        self.flow_canvas.delete("all")
        nodes = [("Source File", 120), ("App Context", 340), ("Clipboard", 560), ("Network Target", 780)]
        y = 90
        for index, (label, x) in enumerate(nodes):
            self.flow_canvas.create_rectangle(x - 65, y - 35, x + 65, y + 35, width=2)
            self.flow_canvas.create_text(x, y, text=label, font=("Segoe UI", 9, "bold"))
            if index < len(nodes) - 1:
                self.flow_canvas.create_line(x + 65, y, nodes[index + 1][1] - 65, y, arrow=tk.LAST, width=2)

    def update_flow(self, description):
        self.draw_default_flow()
        self.flow_text.configure(state="normal")
        self.flow_text.delete("1.0", tk.END)
        self.flow_text.insert(tk.END, "CRITICAL RISK CORRELATION PIPELINE ENGAGED\n\n" + description)
        self.flow_text.configure(state="disabled")

    def build_statusbar(self):
        self.status_var = tk.StringVar(value="Ready. Monitoring is stopped.")
        ttk.Label(self.root, textvariable=self.status_var, relief="sunken", anchor="w", padding=(8, 4)).pack(fill="x", side="bottom")

    def start_monitoring(self):
        if self.monitoring: return
        os.makedirs(WATCH_FOLDER, exist_ok=True)
        self.observer = Observer()
        self.observer.schedule(DataTraceHandler(self), WATCH_FOLDER, recursive=True)
        self.observer.start()
        self.monitoring = True
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.monitor_status.configure(text="● RUNNING")
        self.status_var.set(f"Active Monitoring Deployment: {WATCH_FOLDER}")

    def stop_monitoring(self):
        if not self.monitoring: return
        try:
            self.observer.stop()
            self.observer.join(timeout=2)
        except Exception:
            pass
        self.observer = None
        self.monitoring = False
        self.start_button.configure(state="normal")
        self.stop_button.configure(state="disabled")
        self.monitor_status.configure(text="● STOPPED")
        self.status_var.set("Monitoring deactivated.")

    def poll_clipboard(self):
        try:
            current = self.root.clipboard_get()
            if current != self.last_clipboard:
                self.last_clipboard = current
                timestamp = save_evidence("CLIPBOARD_EVENT", "System clipboard transaction noticed.", "OBSERVED")
                self.status_var.set(f"Clipboard transaction: {timestamp}")
                self.check_clipboard_correlation()
                ui_queue.put({"type": "clipboard"})
        except Exception:
            pass
        self.root.after(700, self.poll_clipboard)

    def check_clipboard_correlation(self):
        recent_file = get_recent_sensitive_event()
        if not recent_file:
            return

        # --- FUTURE ADD-ON 1: NETWORK CONNECTIVITY MONITORING TRACK ---
        network_destination = "No Connection Found"
        has_network_risk = False
        matched_pid, matched_pname = None, "Unknown Application"
        
        try:
            net_sockets = psutil.net_connections(kind='inet')
            current_processes = list(psutil.process_iter(["pid", "name"]))
            
            for socket in net_sockets:
                if socket.pid and socket.status == 'ESTABLISHED':
                    for proc in current_processes:
                        if proc.info['pid'] == socket.pid:
                            pname = proc.info['name']
                            if classify_process(pname) in ("BROWSER", "DEVELOPMENT", "USER_APPLICATION") and socket.raddr:
                                network_destination = f"{socket.raddr.ip}:{socket.raddr.port}"
                                matched_pid, matched_pname = socket.pid, pname
                                has_network_risk = True
                                break
                if has_network_risk:
                    break
        except Exception:
            pass

        description = f"Tracking asset followed by a clip edit event. Network pipe: {network_destination} ({matched_pname})"
        save_evidence("POTENTIAL_DATA_FLOW", description, "INFERRED")

        risk_score, risk_level, risk_reason = calculate_risk(
            "HIGH", {classify_process(matched_pname)}, clipboard_followed=True, has_active_network=has_network_risk
        )
        save_event("CORRELATED_FLOW", recent_file, recent_file, risk_score, risk_level, f"Pipeline evaluation: {risk_reason}")

        ui_queue.put({
            "type": "flow",
            "description": f"Source Path Target File: {os.path.basename(recent_file)}\n\n"
                           f"Interacting Task Process Context: {matched_pname} [PID: {matched_pid or 'Unknown'}]\n\n"
                           f"Outbound Channel Socket Endpoint: {network_destination}\n\n"
                           f"Assessment Matrix Metrics Score: {risk_score}/100 [{risk_level}]"
        })
        
        # --- FUTURE ADD-ON 3: ACTIVE SECURITY TOOL INTERDICTION OVERRIDE ---
        if risk_score >= 75:
            try:
                self.root.clipboard_clear()
                self.last_clipboard = ""
            except Exception:
                pass
            
            if matched_pid:
                try:
                    psutil.Process(matched_pid).suspend()
                    save_evidence("ACTIVE_MITIGATION", f"Suspended process PID {matched_pid} due to core risk violations.", "ENFORCED")
                    messagebox.showwarning(
                        "DataTrace Interdiction Enforced",
                        f"CRITICAL OVERLAY BOUNDARY THREAT PREVENTED!\n\n"
                        f"File Node Target: {os.path.basename(recent_file)}\n"
                        f"Target Process Node: {matched_pname}\n"
                        f"Outbound Channel Target: {network_destination}\n\n"
                        f"Remediation Operations Executed:\n"
                        f"1. Shared clipboard block memory flushed clean.\n"
                        f"2. Application execution thread state shifted to PAUSED safely."
                    )
                except Exception:
                    pass

    def process_ui_queue(self):
        try:
            while True:
                item = ui_queue.get_nowait()
                if item["type"] == "event":
                    self.status_var.set(f'{item["event_type"]}: {os.path.basename(item["path"])} | Risk Score {item["risk_score"]}/100 ({item["risk_level"]})')
                elif item["type"] == "process_context":
                    self.latest_processes = item["processes"]
                elif item["type"] == "flow":
                    self.update_flow(item["description"])
                self.refresh_all()
        except queue.Empty:
            pass
        self.root.after(300, self.process_ui_queue)

    def refresh_all(self):
        self.refresh_cards()
        self.refresh_timeline()
        self.refresh_evidence()
        self.refresh_process_snapshot()

    def refresh_cards(self):
        stats = get_statistics()
        for key, value in stats.items():
            if key in self.card_values:
                self.card_values[key].configure(text=str(value))

    def refresh_timeline(self):
        if not hasattr(self, "timeline_tree"): return
        for item in self.timeline_tree.get_children(): self.timeline_tree.delete(item)
        for row in get_latest_events():
            self.timeline_tree.insert("", "end", values=(row[1], row[2], os.path.basename(row[3]), row[4], row[5], row[6], row[7]))

    def refresh_evidence(self):
        if not hasattr(self, "evidence_tree"): return
        for item in self.evidence_tree.get_children(): self.evidence_tree.delete(item)
        for row in get_latest_evidence():
            self.evidence_tree.insert("", "end", values=row)

    def refresh_process_snapshot(self):
        if not hasattr(self, "process_tree"): return
        for item in self.process_tree.get_children(): self.process_tree.delete(item)
        for process in get_process_context()[:100]:
            self.process_tree.insert("", "end", values=(process["pid"], process["ppid"], process["name"], process["category"]))

    def close_app(self):
        self.stop_monitoring()
        self.root.destroy()


if __name__ == "__main__":
    initialize_database()

    root = tk.Tk()
    app = DataTraceApp(root)
    root.mainloop()

