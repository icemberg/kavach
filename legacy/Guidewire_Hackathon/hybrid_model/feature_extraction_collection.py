import json
from datetime import datetime

class FeatureExtractor:
    def __init__(self):
        # Initialize feature extractor (no state needed yet)
        pass
    
    def process_flow(self, flow):
        # Parse JSON flow data into a Python dictionary
        flow_data = json.loads(flow)
        # Convert timestamp string to datetime, handling UTC format
        timestamp = datetime.fromisoformat(flow_data['_source_@timestamp'].replace('Z', '+00:00'))
        # Calculate window ID by converting to minute-level Unix time
        window_id = int(timestamp.timestamp() // 60)
        # Extract and return relevant features as a dictionary
        features = {
            'window_id': window_id,
            'bytes': flow_data['_source_network_bytes'],
            'src_ip': flow_data['source_source_ip'],
            'dst_ip': flow_data['_source_destination_ip'],
            'protocol': flow_data['_source_network_transport']
        }
        return features