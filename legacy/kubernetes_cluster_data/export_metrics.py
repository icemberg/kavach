import csv
import requests
import sqlite3

# Replace with your actual Prometheus server URL
PROMETHEUS_URL = "http://localhost:9090/api/v1/query"
QUERY = "_source_network_bytes"

def fetch_prometheus_data():
    response = requests.get(PROMETHEUS_URL, params={'query': QUERY})
    response.raise_for_status()
    return response.json()['data']['result']

def export_to_csv(data, filename="netflow_data.csv"):
    fieldnames = ['_source_flow_id', '_source_flow_final', '_source_source_ip', '_source_destination_ip',
                  '_source_network_bytes', '_source_network_transport', '_source_timestamp',
                  '_source_event_duration', '_source_destination_port', '_source_source_port',
                  '_source_network_packets', 'label']
    with open(filename, 'w', newline='') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        for item in data:
            metric = item['metric']
            value = item['value'][1]
            writer.writerow({
                '_source_flow_id': metric.get('_source_flow_id', 'NA'),
                '_source_flow_final': metric.get('_source_flow_final', 'NA'),
                '_source_source_ip': metric.get('_source_source_ip', 'NA'),
                '_source_destination_ip': metric.get('_source_destination_ip', 'NA'),
                '_source_network_bytes': value,
                '_source_network_transport': metric.get('_source_network_transport', 'NA'),
                '_source_timestamp': metric.get('_source_@timestamp', 'NA'),
                '_source_event_duration': metric.get('_source_event_duration', 'NA'),
                '_source_destination_port': metric.get('_source_destination_port', 'NA'),
                '_source_source_port': metric.get('_source_source_port', 'NA'),
                '_source_network_packets': metric.get('_source_network_packets', 'NA'),
                'label': metric.get('label', 'NA')
            })
    print(f"Data exported to {filename}")

def export_to_sqlite(data, db_filename="netflow_data.db"):
    conn = sqlite3.connect(db_filename)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS metrics (
                _source_flow_id TEXT,
                _source_flow_final TEXT,
                _source_source_ip TEXT,
                _source_destination_ip TEXT,
                _source_network_bytes REAL,
                _source_network_transport TEXT,
                _source_timestamp TEXT,
                _source_event_duration TEXT,
                _source_destination_port TEXT,
                _source_source_port TEXT,
                _source_network_packets TEXT,
                label TEXT)''')
    for item in data:
        metric = item['metric']
        value = float(item['value'][1])
        c.execute("""INSERT INTO metrics 
            (_source_flow_id, _source_flow_final, _source_source_ip, _source_destination_ip, 
             _source_network_bytes, _source_network_transport, _source_timestamp, 
             _source_event_duration, _source_destination_port, _source_source_port, 
             _source_network_packets, label)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
             (
                metric.get('_source_flow_id', 'NA'),
                metric.get('_source_flow_final', 'NA'),
                metric.get('_source_source_ip', 'NA'),
                metric.get('_source_destination_ip', 'NA'),
                value,
                metric.get('_source_network_transport', 'NA'),
                metric.get('_source_@timestamp', 'NA'),
                metric.get('_source_event_duration', 'NA'),
                metric.get('_source_destination_port', 'NA'),
                metric.get('_source_source_port', 'NA'),
                metric.get('_source_network_packets', 'NA'),
                metric.get('label', 'NA')
             ))
    conn.commit()
    conn.close()
    print(f"Data saved in {db_filename}")

def main():
    data = fetch_prometheus_data()
    export_to_csv(data)
    export_to_sqlite(data)

if __name__ == "__main__":
    main()
