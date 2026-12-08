# Module for real-time monitoring and prediction
import time
import torch
from GNN import GNN
from LSTM import LSTMModel
from RL import DQNAgent
from database import connect_db, create_tables, update_aggregates, finalize_windows, get_last_m_windows

class RealTimeMonitor:
    def __init__(self, db_path, flow_file, model_path, m=3):
        # Initialize database connection
        self.conn = connect_db(db_path)
        # Create necessary database tables
        create_tables(self.conn)
        # Store flow file path
        self.flow_file = flow_file
        # Initialize file position tracker to track last read position
        self.last_position = 0
        # Load trained GNN and LSTM models
        self.model = self.load_model(model_path, m)
        # Initialize DQN agent with state size 32 (GNN output) and 2 actions
        self.dqn_agent = DQNAgent(state_size=32, action_size=2)
        # Store sequence length
        self.m = m
    
    def load_model(self, model_path, m):
        # Initialize GNN model
        gnn = GNN()
        # Initialize LSTM model with input size 32 (GNN output) and hidden size 64
        lstm = LSTMModel(input_size=32, hidden_size=64)
        # Load trained weights if model path is provided
        if model_path:
            gnn.load_state_dict(torch.load(model_path + "_gnn.pth"))
            lstm.load_state_dict(torch.load(model_path + "_lstm.pth"))
        # Set models to evaluation mode
        gnn.eval()
        lstm.eval()
        # Return tuple of GNN and LSTM models
        return gnn, lstm
    
    def make_prediction(self, sequence_X):
        # Extract GNN and LSTM models
        gnn, lstm = self.model
        # Process sequence with GNN to get embeddings
        embeddings = [gnn(data) for data in sequence_X]
        # Stack embeddings into a sequence tensor with batch dimension
        sequence_X_emb = torch.stack(embeddings, dim=0).unsqueeze(0)
        # Forward pass through LSTM with no gradient computation
        with torch.no_grad():
            output = lstm(sequence_X_emb)
        # Convert output to binary prediction (threshold at 0.5)
        return int(output > 0.5)
    
    def monitor(self):
        # Infinite loop for continuous monitoring
        while True:
            # Get current time in seconds
            current_time = time.time()
            # Process new flow data from file
            try:
                with open(self.flow_file, 'r') as f:
                    # Move to the last read position
                    f.seek(self.last_position)
                    # Read new lines since last check
                    new_lines = f.readlines()
                    # Update aggregates in database for each new flow
                    for line in new_lines:
                        update_aggregates(self.conn, line)
                    # Update last position in file
                    self.last_position = f.tell()
            except FileNotFoundError:
                # Handle missing flow file by retrying after a delay
                print(f"Flow file {self.flow_file} not found, retrying in 1 second...")
                time.sleep(1)
                continue
            
            # Finalize any completed windows based on current time
            finalize_windows(self.conn, current_time)
            
            # Check if it's time to predict (every 3 seconds)
            if current_time % 3 < 1:
                # Get the last m windows from the database
                last_m = get_last_m_windows(self.conn, m=self.m)
                # Proceed if enough windows are available
                if len(last_m) >= self.m:
                    # Sort windows by ID and extract features (last m windows)
                    sequence_X = [feat for _, feat in sorted(last_m, key=lambda x: x[0])[-self.m:]]
                    # Make prediction on the sequence
                    prediction = self.make_prediction(sequence_X)
                    # Print result based on prediction
                    if prediction == 1:
                        print(f"Anomaly detected at {time.ctime(current_time)}")
                    else:
                        print(f"Normal at {time.ctime(current_time)}")
            
            # Sleep for 1 second before next iteration
            time.sleep(1)