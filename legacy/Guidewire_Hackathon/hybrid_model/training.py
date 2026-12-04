import torch
torch.set_num_threads(12)
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, Dataset
from GNN import GNN
from LSTM import LSTMModel
from RL import DQNAgent
from evaluation import ModelEvaluator

# Custom Dataset to pair sequences with labels
class SequenceDataset(Dataset):
    def __init__(self, X, y):
        self.X = X  # List of sequences; each sequence is a list of graph Data objects
        self.y = y  # Corresponding labels

    def __len__(self):
        return len(self.y)

    def __getitem__(self, idx):
        return self.X[idx], self.y[idx]

class ModelTrainer:
    def __init__(self, X_train, y_train, X_val, y_val, model_path, m=3, num_episodes=50, batch_size=32):
        self.X_train, self.y_train = X_train, y_train
        self.X_val, self.y_val = X_val, y_val
        self.model_path = model_path
        self.m = m
        self.num_episodes = num_episodes                        
        self.batch_size = batch_size
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        
        self.gnn = GNN().to(self.device)
        # Adjust hidden_size if desired
        self.lstm = LSTMModel(input_size=32, hidden_size=128).to(self.device)
        self.dqn_agent = DQNAgent(state_size=32, action_size=2)
        self.optimizer = optim.Adam(list(self.gnn.parameters()) + list(self.lstm.parameters()), lr=0.00005)
        self.criterion = nn.BCELoss()
    
    def train(self):
        dataset = SequenceDataset(self.X_train, self.y_train)
        train_loader = DataLoader(dataset, batch_size=self.batch_size, shuffle=True, collate_fn=self.collate_fn)
        
        for episode in range(self.num_episodes):
            self.gnn.train()
            self.lstm.train()
            total_loss = 0
            total_correct = 0
            total_samples = 0
            
            for batch in train_loader:
                batch_X, batch_y = batch  # batch_X is a list of sequences; batch_y is a tensor
                batch_size = len(batch_y)
                batch_embeddings = []
                for sequence_X in batch_X:
                    embeddings = []
                    for data in sequence_X:
                        data = data.to(self.device)
                        if not hasattr(data, "batch") or data.batch is None:
                            data.batch = torch.zeros(data.x.size(0), dtype=torch.long, device=self.device)
                        embeddings.append(self.gnn(data).squeeze(0))
                    seq_emb = torch.stack(embeddings, dim=0)
                    batch_embeddings.append(seq_emb)
                batch_X_emb = torch.stack(batch_embeddings, dim=0).to(self.device)
                output = self.lstm(batch_X_emb)
                
                batch_y_tensor = batch_y.to(self.device).float()
                loss = self.criterion(output, batch_y_tensor)
                predictions = (output > 0.5).float()
                correct = (predictions == batch_y_tensor).sum().item()
                total_correct += correct
                total_samples += batch_size
                
                self.optimizer.zero_grad()
                loss.backward()
                self.optimizer.step()
                
                total_loss += loss.item() * batch_size
                
                # RL update (optional integration)
                # Use mean embedding per sample for state representation
                state = batch_X_emb.mean(dim=1).detach().cpu().numpy()
                for i in range(batch_size):
                    action = self.dqn_agent.select_action(state[i])
                    reward = -loss.item() if action == int(batch_y_tensor[i].item()) else -1.0
                    next_state = state[i]
                    done = False
                    self.dqn_agent.store_transition(state[i], action, reward, next_state, done)
                    self.dqn_agent.update_q_network()
            
            if episode % 10 == 0:
                self.dqn_agent.update_target_network()
            
            evaluator = ModelEvaluator((self.gnn, self.lstm))
            val_loss, val_accuracy, _, _, _, _, _ = evaluator.evaluate(self.X_val, self.y_val)
            avg_loss = total_loss / total_samples
            accuracy = total_correct / total_samples if total_samples > 0 else 0
            print(f"Episode {episode+1}/{self.num_episodes}, Loss: {avg_loss:.4f}, Accuracy: {accuracy:.4f}, "
                  f"Validation Loss: {val_loss:.4f}, Validation Accuracy: {val_accuracy:.4f}")
        
        torch.save(self.gnn.state_dict(), self.model_path + "_gnn.pth")
        torch.save(self.lstm.state_dict(), self.model_path + "_lstm.pth")
    
    def collate_fn(self, batch):
        # Batch is a list of tuples (sequence_X, label)
        sequences, labels = zip(*batch)
        labels = torch.tensor(labels, dtype=torch.float)
        return list(sequences), labels
