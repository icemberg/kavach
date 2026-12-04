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
        # Ensure batch attribute exists
        if not hasattr(data, "batch") or data.batch is None:
            data.batch = torch.zeros(x.size(0), dtype=torch.long, device=x.device)
        x = torch.relu(self.bn1(self.conv1(x, edge_index)))
        x = self.dropout(x)
        x = self.conv2(x, edge_index)
        return global_mean_pool(x, batch=data.batch)
