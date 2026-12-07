import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path


DB_PATH = Path(__file__).with_name("security_events.db")


@contextmanager
def db_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def initialize_database():
    with db_connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS EventSources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                location TEXT,
                type TEXT
            );

            CREATE TABLE IF NOT EXISTS EventTypes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type_name TEXT NOT NULL UNIQUE,
                severity TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS SecurityEvents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                source_id INTEGER NOT NULL,
                event_type_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                ip_address TEXT,
                username TEXT,
                FOREIGN KEY (source_id) REFERENCES EventSources(id),
                FOREIGN KEY (event_type_id) REFERENCES EventTypes(id)
            );
            """
        )


def seed_test_data():
    event_types = [
        ("Login Success", "Informational"),
        ("Login Failed", "Warning"),
        ("Port Scan Detected", "Warning"),
        ("Malware Alert", "Critical"),
    ]

    event_sources = [
        ("Firewall_A", "192.0.2.1", "Firewall"),
        ("Web_Server_Logs", "192.0.2.10", "Web Server"),
        ("IDS_Sensor_B", "192.0.2.20", "IDS"),
    ]

    with db_connection() as connection:
        connection.executemany(
            "INSERT OR IGNORE INTO EventTypes (type_name, severity) VALUES (?, ?)",
            event_types,
        )

        connection.executemany(
            "INSERT OR IGNORE INTO EventSources (name, location, type) VALUES (?, ?, ?)",
            event_sources,
        )

        event_count = connection.execute(
            "SELECT COUNT(*) FROM SecurityEvents"
        ).fetchone()[0]

        if event_count > 0:
            return

        source_ids = {
            row["name"]: row["id"]
            for row in connection.execute("SELECT id, name FROM EventSources")
        }

        type_ids = {
            row["type_name"]: row["id"]
            for row in connection.execute("SELECT id, type_name FROM EventTypes")
        }

        now = datetime.now(timezone.utc)
        test_events = []

        for minutes_ago in (5, 10, 15, 20, 25, 30):
            event_time = (
                now - timedelta(minutes=minutes_ago)
            ).strftime("%Y-%m-%d %H:%M:%S")

            test_events.append(
                (
                    event_time,
                    source_ids["Firewall_A"],
                    type_ids["Login Failed"],
                    "Login failed: incorrect password",
                    "203.0.113.50",
                    "admin",
                )
            )

        additional_events = [
            ("Web_Server_Logs", "Login Failed", "Login failed for user guest", "198.51.100.22", "guest", 90),
            ("IDS_Sensor_B", "Port Scan Detected", "Multiple ports scanned from remote host", "198.51.100.77", None, 130),
            ("Web_Server_Logs", "Login Success", "User alice logged in successfully", "192.0.2.55", "alice", 180),
            ("Firewall_A", "Login Failed", "Login failed: account not found", "198.51.100.22", "unknown", 360),
            ("Web_Server_Logs", "Login Failed", "Login failed after password check", "192.0.2.15", "bob", 800),
            ("IDS_Sensor_B", "Malware Alert", "Malware signature detected in downloaded file", "192.0.2.88", "alice", 2 * 24 * 60),
            ("Firewall_A", "Login Success", "Successful VPN authentication", "192.0.2.60", "operator", 3 * 24 * 60),
            ("Web_Server_Logs", "Malware Alert", "Critical malware alert on web server", "192.0.2.90", None, 5 * 24 * 60),
            ("IDS_Sensor_B", "Port Scan Detected", "Port scan detected from external network", "198.51.100.99", None, 8 * 24 * 60),
            ("IDS_Sensor_B", "Malware Alert", "Old malware alert outside the last week", "192.0.2.101", None, 8 * 24 * 60),
        ]

        for source_name, type_name, message, ip_address, username, minutes_ago in additional_events:
            event_time = (
                now - timedelta(minutes=minutes_ago)
            ).strftime("%Y-%m-%d %H:%M:%S")

            test_events.append(
                (
                    event_time,
                    source_ids[source_name],
                    type_ids[type_name],
                    message,
                    ip_address,
                    username,
                )
            )

        connection.executemany(
            """
            INSERT INTO SecurityEvents
                (timestamp, source_id, event_type_id, message, ip_address, username)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            test_events,
        )


def register_event_source(name, location=None, source_type=None):
    name = name.strip()

    if not name:
        raise ValueError("Source name cannot be empty.")

    with db_connection() as connection:
        cursor = connection.execute(
            "INSERT INTO EventSources (name, location, type) VALUES (?, ?, ?)",
            (name, location or None, source_type or None),
        )

        return cursor.lastrowid


def register_event_type(type_name, severity):
    type_name = type_name.strip()
    severity = severity.strip().capitalize()

    if not type_name or not severity:
        raise ValueError("Event type name and severity cannot be empty.")

    with db_connection() as connection:
        cursor = connection.execute(
            "INSERT INTO EventTypes (type_name, severity) VALUES (?, ?)",
            (type_name, severity),
        )

        return cursor.lastrowid


def log_security_event(source_id, event_type_id, message, ip_address=None, username=None):
    message = message.strip()

    if not message:
        raise ValueError("Event message cannot be empty.")

    with db_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO SecurityEvents
                (source_id, event_type_id, message, ip_address, username)
            VALUES (?, ?, ?, ?, ?)
            """,
            (source_id, event_type_id, message, ip_address or None, username or None),
        )

        return cursor.lastrowid


def get_failed_logins_last_24_hours():
    with db_connection() as connection:
        return connection.execute(
            """
            SELECT se.id, se.timestamp, es.name AS source_name,
                   se.ip_address, se.username, se.message
            FROM SecurityEvents AS se
            JOIN EventSources AS es ON es.id = se.source_id
            JOIN EventTypes AS et ON et.id = se.event_type_id
            WHERE et.type_name = 'Login Failed'
              AND se.timestamp >= datetime('now', '-24 hours')
            ORDER BY se.timestamp DESC
            """
        ).fetchall()


def find_ips_with_many_failed_logins():
    with db_connection() as connection:
        return connection.execute(
            """
            SELECT se.ip_address, COUNT(*) AS attempts,
                   MIN(se.timestamp) AS first_attempt,
                   MAX(se.timestamp) AS last_attempt
            FROM SecurityEvents AS se
            JOIN EventTypes AS et ON et.id = se.event_type_id
            WHERE et.type_name = 'Login Failed'
              AND se.timestamp >= datetime('now', '-1 hour')
              AND se.ip_address IS NOT NULL
            GROUP BY se.ip_address
            HAVING COUNT(*) > 5
            ORDER BY attempts DESC
            """
        ).fetchall()


def get_critical_events_last_week_grouped_by_source():
    with db_connection() as connection:
        rows = connection.execute(
            """
            SELECT es.name AS source_name, se.id, se.timestamp,
                   et.type_name, se.ip_address, se.username, se.message
            FROM SecurityEvents AS se
            JOIN EventSources AS es ON es.id = se.source_id
            JOIN EventTypes AS et ON et.id = se.event_type_id
            WHERE et.severity = 'Critical'
              AND se.timestamp >= datetime('now', '-7 days')
            ORDER BY es.name, se.timestamp DESC
            """
        ).fetchall()

    grouped_events = {}

    for row in rows:
        grouped_events.setdefault(row["source_name"], []).append(row)

    return grouped_events


def search_events_by_keyword(keyword):
    keyword = keyword.strip()

    if not keyword:
        raise ValueError("Keyword cannot be empty.")

    with db_connection() as connection:
        return connection.execute(
            """
            SELECT se.id, se.timestamp, es.name AS source_name,
                   et.type_name, et.severity, se.ip_address,
                   se.username, se.message
            FROM SecurityEvents AS se
            JOIN EventSources AS es ON es.id = se.source_id
            JOIN EventTypes AS et ON et.id = se.event_type_id
            WHERE se.message LIKE ? COLLATE NOCASE
            ORDER BY se.timestamp DESC
            """,
            (f"%{keyword}%",),
        ).fetchall()


def get_sources_and_types():
    with db_connection() as connection:
        sources = connection.execute(
            "SELECT id, name, location, type FROM EventSources ORDER BY id"
        ).fetchall()

        event_types = connection.execute(
            "SELECT id, type_name, severity FROM EventTypes ORDER BY id"
        ).fetchall()

    return sources, event_types


def print_events(events):
    if not events:
        print("No events found.")
        return

    for event in events:
        keys = event.keys()

        print("-" * 70)
        print(f"ID: {event['id']}")
        print(f"Timestamp: {event['timestamp']}")

        if "source_name" in keys:
            print(f"Source: {event['source_name']}")

        if "type_name" in keys:
            print(f"Event type: {event['type_name']}")

        if "severity" in keys:
            print(f"Severity: {event['severity']}")

        print(f"IP address: {event['ip_address'] or '-'}")
        print(f"Username: {event['username'] or '-'}")
        print(f"Message: {event['message']}")

    print("-" * 70)


def read_optional(prompt):
    value = input(prompt).strip()
    return value if value else None


def show_reference_data():
    sources, event_types = get_sources_and_types()

    print("\nEvent sources:")

    for source in sources:
        source_type = source["type"] or "Not specified"
        print(f"  ID {source['id']}: {source['name']} ({source_type})")

    print("\nEvent types:")

    for event_type in event_types:
        print(
            f"  ID {event_type['id']}: "
            f"{event_type['type_name']} ({event_type['severity']})"
        )


def main():
    initialize_database()
    seed_test_data()

    print("Security Event Logging System started.")
    print(f"Database file: {DB_PATH}")

    while True:
        print(
            """
--- Menu ---
1. Register a new event source
2. Register a new event type
3. Record a new security event
4. Show Login Failed events from the last 24 hours
5. Detect IP addresses with more than 5 failed logins in the last hour
6. Show Critical events from the last week, grouped by source
7. Search events by keyword in the message
8. Show event sources and event types
0. Exit
"""
        )

        choice = input("Choose an option: ").strip()

        try:
            if choice == "1":
                name = input("Source name: ")
                location = read_optional("Location/IP address (optional): ")
                source_type = read_optional("Source type (optional): ")

                new_id = register_event_source(name, location, source_type)

                print(f"Event source added successfully. ID: {new_id}")

            elif choice == "2":
                type_name = input("Event type name: ")
                severity = input("Severity level: ")

                new_id = register_event_type(type_name, severity)

                print(f"Event type added successfully. ID: {new_id}")

            elif choice == "3":
                show_reference_data()

                source_id = int(input("Source ID: "))
                event_type_id = int(input("Event type ID: "))
                message = input("Message: ")
                ip_address = read_optional("IP address (optional): ")
                username = read_optional("Username (optional): ")

                new_id = log_security_event(
                    source_id,
                    event_type_id,
                    message,
                    ip_address,
                    username,
                )

                print(
                    f"Event recorded successfully. ID: {new_id}. "
                    "Timestamp was added automatically."
                )

            elif choice == "4":
                events = get_failed_logins_last_24_hours()
                print_events(events)

            elif choice == "5":
                suspicious_ips = find_ips_with_many_failed_logins()

                if not suspicious_ips:
                    print(
                        "No IP addresses with more than 5 failed logins "
                        "in the last hour were found."
                    )
                else:
                    for item in suspicious_ips:
                        print(
                            f"IP: {item['ip_address']} | "
                            f"Attempts: {item['attempts']} | "
                            f"First attempt: {item['first_attempt']} | "
                            f"Last attempt: {item['last_attempt']}"
                        )

            elif choice == "6":
                grouped = get_critical_events_last_week_grouped_by_source()

                if not grouped:
                    print("No Critical events were found in the last week.")
                else:
                    for source_name, events in grouped.items():
                        print(f"\n=== Source: {source_name} ===")
                        print_events(events)

            elif choice == "7":
                keyword = input("Enter a keyword: ")
                events = search_events_by_keyword(keyword)
                print_events(events)

            elif choice == "8":
                show_reference_data()

            elif choice == "0":
                print("Program has been closed.")
                break

            else:
                print("Invalid option. Please try again.")

        except ValueError as error:
            print(f"Input error: {error}")

        except sqlite3.IntegrityError as error:
            print(
                "Database integrity error: the record may already exist "
                "or an invalid ID was entered. "
                f"Details: {error}"
            )

        except sqlite3.Error as error:
            print(f"SQLite error: {error}")


if __name__ == "__main__":
    main()