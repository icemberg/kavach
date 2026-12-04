"""GNN + LSTM network definitions, copied unchanged from legacy
hybrid_model/GNN.py and LSTM.py so the saved state_dicts load as-is."""
import torch
import torch.nn as nn
from torch_geometric.nn import GCNConv, global_mean_pool


class GNN(nn.Module):
    def __init__(self, dropout_rate=0.5):
        super().__init__()
        self.conv1 = GCNConv(4, 64)
        self.bn1 = nn.LayerNorm(64)
        self.conv2 = GCNConv(64, 32)
        self.dropout = nn.Dropout(dropout_rate)

    def forward(self, data):
        x, edge_index = data.x, data.edge_index
        batch = getattr(data, "batch", None)
        if batch is None:
            batch = torch.zeros(x.size(0), dtype=torch.long, device=x.device)
        x = torch.relu(self.bn1(self.conv1(x, edge_index)))
        x = self.dropout(x)
        x = self.conv2(x, edge_index)
        return global_mean_pool(x, batch=batch)


class LSTMModel(nn.Module):
    def __init__(self, input_size=32, hidden_size=64, dropout_rate=0.5):
        super().__init__()
        self.lstm = nn.LSTM(input_size, hidden_size, num_layers=2, batch_first=True, dropout=dropout_rate)
        self.fc = nn.Linear(hidden_size, 1)
        self.dropout = nn.Dropout(dropout_rate)

    def forward(self, x):
        out, _ = self.lstm(x)
        out = self.dropout(out[:, -1, :])
        return torch.sigmoid(self.fc(out)).squeeze(-1)
