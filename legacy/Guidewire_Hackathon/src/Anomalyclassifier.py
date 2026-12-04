import pandas as pd

class AnomalyClassifier:
    def __init__(self, df, packet_bytes_threshold=10000, port_scan_threshold=5, icmp_flood_threshold=5000):
        """
        Initialize the AnomalyClassifier with a DataFrame and thresholds for classification rules.
        
        Args:
            df (pd.DataFrame): DataFrame with network flow data (columns: 'label', 'src_ip', 'dst_ip', 
                               'dst_port', 'protocol', 'packet_bytes', etc.).
            packet_bytes_threshold (int): Minimum packet bytes to classify as DDoS (default: 10000).
            port_scan_threshold (int): Minimum number of unique destination ports for Port Scan (default: 5).
            icmp_flood_threshold (int): Minimum packet bytes for ICMP Flood (default: 5000).
        """
        self.df = df.copy()  # Work with a copy to avoid modifying the original DataFrame
        self.packet_bytes_threshold = packet_bytes_threshold
        self.port_scan_threshold = port_scan_threshold
        self.icmp_flood_threshold = icmp_flood_threshold

    def classify_ddos(self):
        """
        Classify DDoS attacks by identifying flows with multiple source IPs targeting the same 
        destination IP and port, with high packet bytes.
        """
        # Group by destination IP and port, aggregating source IPs and packet bytes
        ddos_candidates = self.df.groupby(['dst_ip', 'dst_port']).agg({
            'src_ip': 'nunique',  # Count unique source IPs
            'packet_bytes': 'sum'  # Sum packet bytes
        }).reset_index()
        
        # Filter for DDoS: multiple source IPs and packet bytes above threshold
        ddos_candidates = ddos_candidates[
            (ddos_candidates['src_ip'] > 1) & 
            (ddos_candidates['packet_bytes'] > self.packet_bytes_threshold)
        ]
        
        # Mark matching flows as DDoS
        ddos_flows = self.df.merge(ddos_candidates[['dst_ip', 'dst_port']], 
                                  on=['dst_ip', 'dst_port'], how='inner')
        self.df.loc[ddos_flows.index, 'anomaly_type'] = 'DDoS'

    def classify_port_scan(self):
        """
        Classify Port Scan attacks by identifying a single source IP probing multiple 
        destination ports on a single destination IP.
        """
        # Group by source IP and destination IP, counting unique destination ports
        port_scan_candidates = self.df.groupby(['src_ip', 'dst_ip']).agg({
            'dst_port': 'nunique'  # Count unique destination ports
        }).reset_index()
        
        # Filter for Port Scan: unique destination ports above threshold
        port_scan_candidates = port_scan_candidates[
            port_scan_candidates['dst_port'] >= self.port_scan_threshold
        ]
        
        # Mark matching flows as PortScan
        port_scan_flows = self.df.merge(port_scan_candidates[['src_ip', 'dst_ip']], 
                                       on=['src_ip', 'dst_ip'], how='inner')
        self.df.loc[port_scan_flows.index, 'anomaly_type'] = 'PortScan'

    def classify_icmp_flood(self):
        """
        Classify ICMP Flood attacks by identifying ICMP protocol flows with high packet bytes.
        """
        # Filter for ICMP protocol (protocol number 1) and packet bytes above threshold
        icmp_flood_flows = self.df[
            (self.df['protocol'] == 1) & 
            (self.df['packet_bytes'] > self.icmp_flood_threshold)
        ]
        
        # Mark matching flows as ICMPFlood
        self.df.loc[icmp_flood_flows.index, 'anomaly_type'] = 'ICMPFlood'

    def classify_anomalies(self):
        """
        Apply all classification rules to assign anomaly_type to malicious flows, adding the 
        new column to the DataFrame.
        
        Returns:
            pd.DataFrame: Updated DataFrame with 'anomaly_type' column.
        """
        # Initialize the anomaly_type column as None
        self.df['anomaly_type'] = None
        
        # Filter only malicious flows
        malicious_df = self.df[self.df['label'].str.lower() == 'malicious']
        
        # Apply classification rules in sequence
        self.classify_ddos()
        self.classify_port_scan()
        self.classify_icmp_flood()
        
        # Assign 'OtherMalicious' to unclassified malicious flows
        unclassified = malicious_df.index.difference(
            self.df[self.df['anomaly_type'].notna()].index
        )
        self.df.loc[unclassified, 'anomaly_type'] = 'OtherMalicious'
        
        return self.df

if __name__ == "__main__":
    df = pd.read_csv('C:\\Users\\ASUS\\Guidewire_Hackathon\\datasets\\elastic_may2021_malicious_data.csv')
    df = df[df['label'] == 'malicious']  
    df = df.reset_index()

    df = df.drop(columns=['index'])
    df['src_ip'] = df['_source_source_ip']
    df['dst_ip'] = df['_source_destination_ip']
    df['dst_port'] = df['_source_source_port']
    df['protocol'] = df['_source_network_transport']
    df['packet_bytes'] = df['_source_network_bytes']
    df['label'] = df['label'].str.lower()  # Ensure labels are lowercase
    df = df.drop(columns=['_source_source_ip', '_source_destination_ip', '_source_source_port',
                       '_source_network_transport', '_source_network_bytes'])
    # Instantiate and classify
    classifier = AnomalyClassifier(df)
    classified_df = classifier.classify_anomalies()
    
    # Display results
    print("Classified DataFrame:")
    print(classified_df[['label', 'src_ip', 'dst_ip', 'dst_port', 'protocol', 'packet_bytes', 'anomaly_type']])
    print("\nAnomaly Type Counts:")
    print(classified_df['anomaly_type'].value_counts())