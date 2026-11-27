import tkinter as tk
import time
import sqlite3
from datetime import datetime


DATABASE_NAME = "datatrace.db"

CORRELATION_WINDOW = 30


# ==================================================
# FIND RECENT SENSITIVE EVENT
# ==================================================

def get_recent_sensitive_event():

    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            timestamp,
            event_type,
            file_path,
            sensitivity
        FROM events
        WHERE sensitivity = 'HIGH'
        ORDER BY id DESC
        LIMIT 1
    """)

    event = cursor.fetchone()

    connection.close()

    return event


# ==================================================
# SAVE EVIDENCE
# ==================================================

def save_evidence(
    evidence_type,
    description,
    confidence
):

    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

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


# ==================================================
# CHECK CORRELATION
# ==================================================

def check_sensitive_file_correlation():

    recent_event = get_recent_sensitive_event()

    if recent_event is None:

        print("No sensitive-file event found.")

        return

    event_timestamp = datetime.strptime(
        recent_event[0],
        "%Y-%m-%d %H:%M:%S"
    )

    current_timestamp = datetime.now()

    time_difference = (
        current_timestamp - event_timestamp
    ).total_seconds()

    print("\nRecent sensitive-file event:")

    print(f"EVENT : {recent_event[1]}")
    print(f"FILE  : {recent_event[2]}")
    print(f"AGE   : {time_difference:.1f} seconds")


    # ----------------------------------------------
    # Correlation detected
    # ----------------------------------------------

    if 0 <= time_difference <= CORRELATION_WINDOW:

        print("\n⚠ POTENTIAL DATA-FLOW CORRELATION")

        print(
            "Sensitive-file activity occurred within "
            f"{CORRELATION_WINDOW} seconds of clipboard activity."
        )

        # Save correlation evidence
        save_evidence(
            "POTENTIAL_DATA_FLOW",
            (
                "Sensitive file activity was followed by "
                "clipboard activity within "
                f"{CORRELATION_WINDOW} seconds. "
                "This represents a potential data-flow relationship."
            ),
            "INFERRED"
        )

        print("Correlation evidence saved to SQLite.")


    else:

        print(
            "\nNo recent sensitive-file event "
            "within correlation window."
        )


# ==================================================
# CLIPBOARD MONITOR
# ==================================================

root = tk.Tk()
root.withdraw()

last_clipboard = ""


print("=" * 60)
print("           DATATRACE CLIPBOARD MONITOR")
print("=" * 60)

print("\nClipboard monitoring started.")
print("Clipboard content will NOT be stored.")

print(
    f"Correlation window: {CORRELATION_WINDOW} seconds."
)

print("Press CTRL+C to stop.\n")


try:

    while True:

        try:

            current_clipboard = root.clipboard_get()

            if current_clipboard != last_clipboard:

                print("\n[CLIPBOARD_CHANGED]")

                print("Clipboard content detected.")

                print("CONTENT: NOT STORED")

                # Save normal clipboard evidence
                save_evidence(
                    "CLIPBOARD_EVENT",
                    "Clipboard content changed. Content not stored.",
                    "OBSERVED"
                )

                print("Clipboard evidence saved to SQLite.")

                # Check for relationship
                check_sensitive_file_correlation()

                last_clipboard = current_clipboard


        except tk.TclError:

            pass


        root.update()

        time.sleep(0.5)


except KeyboardInterrupt:

    print("\nClipboard monitoring stopped.")


finally:

    root.destroy()