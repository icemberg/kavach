import torch
import pandas as pd
import numpy as np
from torch_geometric.data import Data
from GNN import GNN
from LSTM import LSTMModel

class ModelTester:
    def __init__(self, model=None, model_path=None, m=3):
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.m = m
        
        if model_path:
            self.gnn = GNN().to(self.device)
            self.lstm = LSTMModel(input_size=32, hidden_size=128).to(self.device)
            try:
                self.gnn.load_state_dict(torch.load(f"{model_path}_gnn.pth", map_location=self.device))
                self.lstm.load_state_dict(torch.load(f"{model_path}_lstm.pth", map_location=self.device))
                print(f"Loaded models from {model_path}_gnn.pth and {model_path}_lstm.pth")
            except Exception as e:
                raise ValueError(f"Error loading models from {model_path}: {e}")
        elif model:
            self.gnn, self.lstm = model
            self.gnn.to(self.device)
            self.lstm.to(self.device)
        else:
            raise ValueError("Must provide either 'model' or 'model_path'!")
    
    def preprocess_test_data(self, testing_path):
        # Read only the needed columns from the CSV file
        df = pd.read_csv(testing_path, usecols=[
            '_source_source_ip', '_source_destination_ip', 
            '_source_network_bytes', '_source_@timestamp', 'label'
        ], delimiter=';')

        # Convert the timestamp column to datetime
        df['timestamp'] = pd.to_datetime(df['_source_@timestamp'])

        # Create a 'window_id' column by flooring the timestamp to the nearest minute
        df['window_id'] = df['timestamp'].dt.floor('T').astype('int64') // 10**9 // 60

        # Group the DataFrame by window_id so that each group corresponds to one time window
        grouped = df.groupby('window_id')

        # Get a sorted array of all window IDs
        window_ids = np.array(sorted(grouped.groups.keys()))
        print(f"Test Window IDs: {window_ids[:5]} ... (total {len(window_ids)})")

        # For each window, compute graph features and label, then build test samples
        features_dict, labels_dict = {}, {}
        for wid in window_ids:
            window_df = grouped.get_group(wid)
            graph, label = self.precompute_window_features(window_df)  
            features_dict[wid] = graph
            labels_dict[wid] = label

        X_test, y_test = [], []
        for k in range(self.m, len(window_ids)):
            current_wid = window_ids[k]
            # For each sample, collect 'm' consecutive windows; if missing, use a default empty graph.
            window_data = [features_dict.get(current_wid - i, self.build_empty_graph()) 
                           for i in range(self.m, 0, -1)]
            X_test.append(window_data)
            y_test.append(labels_dict[current_wid])

        y_test = torch.tensor(y_test, dtype=torch.float32)
        return X_test, y_test

    def precompute_window_features(self, df_window):
        unique_ips = pd.unique(df_window[['_source_source_ip', '_source_destination_ip']].values.ravel('K'))
        ip_to_idx = {ip: idx for idx, ip in enumerate(unique_ips)}
        
        bytes_sent = df_window.groupby('_source_source_ip')['_source_network_bytes'].sum()
        bytes_received = df_window.groupby('_source_destination_ip')['_source_network_bytes'].sum()
        flows_sent = df_window.groupby('_source_source_ip').size()
        flows_received = df_window.groupby('_source_destination_ip').size()
        
        x = np.zeros((len(unique_ips), 4), dtype=np.float32)
        for idx, ip in enumerate(unique_ips):
            x[idx] = [
                flows_sent.get(ip, 0),
                bytes_sent.get(ip, 0),
                flows_received.get(ip, 0),
                bytes_received.get(ip, 0)
            ]
        x = torch.from_numpy(np.log1p(x))
        edges = np.array([[ip_to_idx[row['_source_source_ip']], ip_to_idx[row['_source_destination_ip']]]
                          for _, row in df_window.iterrows()
                          if row['_source_source_ip'] in ip_to_idx and row['_source_destination_ip'] in ip_to_idx],
                         dtype=np.int64)
        if edges.size:
            edge_index = torch.from_numpy(edges.T)
        else:
            edge_index = torch.empty((2, 0), dtype=torch.long)
        label = int((df_window['label'] == 'malicious').any())
        data = Data(x=x, edge_index=edge_index)
        if not hasattr(data, "batch") or data.batch is None:
            data.batch = torch.zeros(data.x.size(0), dtype=torch.long, device=data.x.device)
        return data, label

    def build_empty_graph(self):
        x = torch.zeros((1, 4), dtype=torch.float)
        edge_index = torch.empty((2, 0), dtype=torch.long)
        data = Data(x=x, edge_index=edge_index)
        data.batch = torch.zeros(data.x.size(0), dtype=torch.long)
        return data

    def test(self, X_test=None, y_test=None, testing_path=None):
        if testing_path:
            X_test, y_test = self.preprocess_test_data(testing_path)
            if X_test is None or y_test is None:
                print("Failed to preprocess test data. Aborting test.")
                return None
        
        if X_test is None or y_test is None:
            print("No test data provided and no testing_path specified!")
            return None
        
        self.gnn.eval()
        self.lstm.eval()
        
        correct = 0
        total = 0
        
        with torch.no_grad():
            y_test_tensor = y_test.to(self.device)
            for idx, (sequence_X, y) in enumerate(zip(X_test, y_test_tensor)):
                embeddings = []
                for data in sequence_X:
                    data = data.to(self.device)
                    if not hasattr(data, "batch") or data.batch is None:
                        data.batch = torch.zeros(data.x.size(0), dtype=torch.long, device=self.device)
                    embeddings.append(self.gnn(data).squeeze())
                try:
                    sequence_X_emb = torch.stack(embeddings, dim=0).unsqueeze(0)
                except Exception as e:
                    print(f"Error stacking embeddings for sequence {idx}: {e}")
                    return None
                output = self.lstm(sequence_X_emb).squeeze()
                pred = (output > 0.5).float()
                correct += (pred == y).float().item()
                total += 1
        
        if total == 0:
            print("No valid test samples processed!")
            return None
        
        accuracy = correct / total
        print(f"Test Accuracy: {accuracy:.4f}")
        return accuracy

if __name__ == "__main__":
    from data_preprocessing import DataPreprocessor
    from training import ModelTrainer
    

    
    tester = ModelTester(model_path=r"C:\Users\ASUS\Guidewire_Hackathon\src\models\trained_hybrid_model_fixed", m=3)
    test_accuracy = tester.test(testing_path=r"C:\Users\ASUS\Guidewire_Hackathon\datasets\elastic_may2022_data.csv")
