import tensorflow as tf
import pandas as pd
import numpy as np
from GNN import GNN
from LSTM import LSTMModel
import torch

class ModelTester:
    def __init__(self, model_path, m=3):
        self.m = m
        # Instantiate your models
        self.gnn = GNN()  # GNN should be a tf.keras.Model defined in a separate file
        self.lstm = LSTMModel(input_size=32, hidden_size=128)  # LSTM also defined separately
        
        # Build models with dummy inputs so that weights can be loaded
        dummy_x = tf.random.uniform((1, 10, 4))
        dummy_a = tf.eye(10, batch_shape=[1])
        _ = self.gnn((dummy_x, dummy_a), training=False)
        dummy_seq = tf.random.uniform((1, m, 32))
        _ = self.lstm(dummy_seq, training=False)
        
        # Load weights from files (assumed saved in .h5 format)
        try:
            # Load the model files using torch package instead
            self.gnn.load_weights(torch.load(model_path + 'gnn.pth'))
            self.lstm.load_weights(torch.load(model_path + "_lstm.pth"))
            print(f"Loaded models from {model_path}_gnn.h5 and {model_path}_lstm.h5")
        except Exception as e:
            raise ValueError(f"Error loading models from {model_path}: {e}")
    
    def preprocess_test_data(self, testing_path):
        # Read needed columns from CSV using your provided snippet
        df = pd.read_csv(testing_path, usecols=[
            '_source_source_ip', '_source_destination_ip', 
            '_source_network_bytes', '_source_@timestamp', 'label'
        ])
        df['timestamp'] = pd.to_datetime(df['_source_@timestamp'])
        df['window_id'] = df['timestamp'].dt.floor('T').astype('int64') // 10**9 // 60
        grouped = df.groupby('window_id')
        window_ids = np.array(sorted(grouped.groups.keys()))
        print(f"Test Window IDs: {window_ids[:5]} ... (total {len(window_ids)})")
        
        features_dict, labels_dict = {}, {}
        for wid in window_ids:
            window_df = grouped.get_group(wid)
            graph, label = self.precompute_window_features(window_df)
            features_dict[wid] = graph
            labels_dict[wid] = label
        
        X_test, y_test = [], []
        for k in range(self.m, len(window_ids)):
            current_wid = window_ids[k]
            # Collect m consecutive windows; if missing, use a default empty graph.
            window_data = [features_dict.get(current_wid - i, self.build_empty_graph())
                           for i in range(self.m, 0, -1)]
            X_test.append(window_data)
            y_test.append(labels_dict[current_wid])
        
        return X_test, np.array(y_test, dtype=np.float32)
    
    def precompute_window_features(self, df_window):
        # Get unique IPs and map to indices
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
        # Use log1p scaling
        x = np.log1p(x)
        # Build edge list: each row is [source, destination]
        edges = np.array([[ip_to_idx[row['_source_source_ip']], ip_to_idx[row['_source_destination_ip']]]
                          for _, row in df_window.iterrows()
                          if row['_source_source_ip'] in ip_to_idx and row['_source_destination_ip'] in ip_to_idx],
                         dtype=np.int64)
        if edges.size:
            edge_index = edges.T  # shape (2, num_edges)
        else:
            edge_index = np.empty((2, 0), dtype=np.int64)
        label = int((df_window['label'] == 'malicious').any())
        # Represent the graph as a dictionary
        graph = {'x': x, 'edge_index': edge_index}
        return graph, label

    def build_empty_graph(self):
        # Return a graph with a single node and no edges.
        x = np.zeros((1, 4), dtype=np.float32)
        edge_index = np.empty((2, 0), dtype=np.int64)
        return {'x': x, 'edge_index': edge_index}

    def prepare_test_sequence(self, sequence):
        """
        For each graph in the sequence, process it with the GNN.
        Create a dummy adjacency matrix (identity) for each graph.
        Return a tensor of shape (1, sequence_length, embedding_dim).
        """
        embeddings = []
        for graph in sequence:
            x = graph['x']  # shape: (num_nodes, 4)
            num_nodes = x.shape[0]
            a = np.eye(num_nodes, dtype=np.float32)  # dummy adjacency
            x_tensor = tf.convert_to_tensor(x, dtype=tf.float32)
            a_tensor = tf.convert_to_tensor(a, dtype=tf.float32)
            # Add batch dimension: (1, num_nodes, 4) and (1, num_nodes, num_nodes)
            emb = self.gnn((tf.expand_dims(x_tensor, axis=0), tf.expand_dims(a_tensor, axis=0)), training=False)
            embeddings.append(tf.squeeze(emb, axis=0))
        # Stack embeddings: (sequence_length, embedding_dim)
        seq_emb = tf.stack(embeddings, axis=0)
        # Add batch dimension: (1, sequence_length, embedding_dim)
        return tf.expand_dims(seq_emb, axis=0)

    def test(self, X_test=None, y_test=None, testing_path=None):
        if testing_path:
            X_test, y_test = self.preprocess_test_data(testing_path)
        if X_test is None or y_test is None:
            print("No test data provided!")
            return None
        
        all_preds = []
        for sequence in X_test:
            seq_tensor = self.prepare_test_sequence(sequence)  # shape: (1, m, embedding_dim)
            # Use the LSTM's built-in predict method
            pred = self.lstm(seq_tensor, training=False)
            all_preds.append(pred.numpy()[0][0])
        all_preds = np.array(all_preds)
        accuracy = np.mean((all_preds > 0.5).astype(int) == y_test)
        print(f"Test Accuracy: {accuracy:.4f}")
        return accuracy

if __name__ == "__main__":
    # Adjust self.file_path in preprocess_test_data if necessary
    tester = ModelTester(model_path=r"C:\Users\ASUS\Guidewire_Hackathon\src\models\trained_hybrid_model_fixed", m=3)
    test_accuracy = tester.test(testing_path=r"C:\Users\ASUS\Guidewire_Hackathon\datasets\elastic_february2022_data.csv")
    print(f"Test Accuracy: {test_accuracy:.4f}")
