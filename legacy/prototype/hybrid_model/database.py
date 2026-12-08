# Module for database operations related to real-time monitoring
import sqlite3
import pickle
from feature_extraction_collection import FeatureExtractor

def connect_db(db_path):
    # Establish connection to SQLite database at specified path
    return sqlite3.connect(db_path)

def create_tables(conn):
    # Create table for completed windows with ID and serialized features
    conn.execute('''CREATE TABLE IF NOT EXISTS completed_windows 
                    (id INTEGER PRIMARY KEY, features BLOB)''')
    # Create table for current aggregates with various flow statistics
    conn.execute('''CREATE TABLE IF NOT EXISTS current_aggregates 
                    (id INTEGER PRIMARY KEY, bytes INTEGER, src_ip_count INTEGER, 
                     dst_ip_count INTEGER, tcp_count INTEGER, total_flows INTEGER)''')
    # Commit table creation to database
    conn.commit()

def update_aggregates(conn, flow):
    # Initialize feature extractor to process flow
    extractor = FeatureExtractor()
    # Process flow to extract features
    processed_flow = extractor.process_flow(flow)
    # Get database cursor for executing queries
    cur = conn.cursor()
    # Check if aggregates already exist for this window ID
    cur.execute("SELECT * FROM current_aggregates WHERE id=?", (processed_flow['window_id'],))
    row = cur.fetchone()
    # Define updates to aggregates based on flow
    updates = {
        'bytes': processed_flow['bytes'],      # Total bytes from flow
        'src_ip_count': 1,                     # Increment source IP count (simplified)
        'dst_ip_count': 1,                     # Increment destination IP count (simplified)
        'tcp_count': int(processed_flow['protocol'] == 'TCP'),  # Increment if TCP
        'total_flows': 1                       # Increment total flow count
    }
    if row:
        # Update existing aggregates by adding new values
        cur.execute("UPDATE current_aggregates SET bytes=bytes+?, src_ip_count=src_ip_count+?, dst_ip_count=dst_ip_count+?, tcp_count=tcp_count+?, total_flows=total_flows+? WHERE id=?",
                    (updates['bytes'], updates['src_ip_count'], updates['dst_ip_count'], updates['tcp_count'], updates['total_flows'], processed_flow['window_id']))
    else:
        # Insert new aggregates if window ID doesn't exist
        cur.execute("INSERT INTO current_aggregates (id, bytes, src_ip_count, dst_ip_count, tcp_count, total_flows) VALUES (?, ?, ?, ?, ?, ?)",
                    (processed_flow['window_id'], updates['bytes'], updates['src_ip_count'], updates['dst_ip_count'], updates['tcp_count'], updates['total_flows']))
    # Commit changes to database
    conn.commit()

def finalize_windows(conn, current_time, delta=5):
    # Get database cursor for queries
    cur = conn.cursor()
    # Fetch all current aggregates
    cur.execute("SELECT id, bytes, src_ip_count, dst_ip_count, tcp_count, total_flows FROM current_aggregates")
    # Iterate over aggregates to check for finalization
    for row in cur.fetchall():
        window_id = row[0]
        # Calculate end time of the window (window_id + 1 minute in seconds)
        end_time = (window_id + 1) * 60
        # Finalize window if current time exceeds end time plus delta
        if current_time > end_time + delta:
            # Define features from aggregates
            features = [row[1], row[2], row[3], row[4], row[5]]
            # Add finalized window to completed_windows table
            add_completed_window(conn, window_id, features)
            # Remove finalized window from current aggregates
            cur.execute("DELETE FROM current_aggregates WHERE id=?", (window_id,))
    # Commit changes to database
    conn.commit()

def add_completed_window(conn, id, features):
    # Get database cursor for insertion
    cur = conn.cursor()
    # Insert window ID and serialized features into completed_windows table
    cur.execute("INSERT INTO completed_windows (id, features) VALUES (?, ?)", 
                (id, sqlite3.Binary(pickle.dumps(features))))
    # Commit insertion to database
    conn.commit()

def get_last_m_windows(conn, m):
    # Get database cursor for querying
    cur = conn.cursor()
    # Fetch the last m completed windows, ordered by ID descending
    cur.execute("SELECT id, features FROM completed_windows ORDER BY id DESC LIMIT ?", (m,))
    rows = cur.fetchall()
    # Deserialize features and return as list of (id, features) tuples
    return [(row[0], pickle.loads(row[1])) for row in rows]