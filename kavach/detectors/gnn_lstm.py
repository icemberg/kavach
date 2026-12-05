"""GNN + LSTM network definitions, copied unchanged from legacy
hybrid_model/GNN.py and LSTM.py so the saved state_dicts load as-is.

`PlainGNN` is the same GNN written with plain torch ops (no torch_geometric), for the ONNX export:
tools/convert_onnx.py exports it with the saved weights, tests/test_onnx_equivalence.py proves it equal."""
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


class _PlainGCNConv(nn.Module):
    """torch_geometric 2.6.1 GCNConv (normalize, add_self_loops, bias; flow source_to_target) in plain ops.

    gcn_norm uses add_remaining_self_loops: existing self loops are dropped and every node gets one loop of
    weight 1. Here a self loop in edge_index gets weight 0 (it adds nothing) and one loop per node is added:
    the same sums. deg[i] = sum of weights of edges into i; message j->i = deg[j]^-1/2 * deg[i]^-1/2 * (xW)[j]."""

    def __init__(self, in_channels: int, out_channels: int):
        super().__init__()
        self.lin = nn.Linear(in_channels, out_channels, bias=False)  # state_dict keys as GCNConv: lin.weight, bias
        self.bias = nn.Parameter(torch.zeros(out_channels))

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        h = self.lin(x)
        loops = torch.arange(x.shape[0], dtype=torch.long)
        row = torch.cat([edge_index[0], loops])  # source
        col = torch.cat([edge_index[1], loops])  # target
        w = torch.cat([(edge_index[0] != edge_index[1]).to(x.dtype), torch.ones_like(loops, dtype=x.dtype)])
        deg = torch.zeros_like(x[:, 0]).scatter_add(0, col, w)  # >= 1: every node has its own loop
        dis = deg.pow(-0.5)
        norm = dis[row] * w * dis[col]
        msg = h[row] * norm.unsqueeze(1)
        out = torch.zeros_like(h).scatter_add(0, col.unsqueeze(1).expand(-1, h.shape[1]), msg)
        return out + self.bias


class PlainGNN(nn.Module):
    """GNN for one graph, without torch_geometric: x [nodes, 4], edge_index [2, edges] -> [1, 32]."""

    def __init__(self):
        super().__init__()
        self.conv1 = _PlainGCNConv(4, 64)
        self.bn1 = nn.LayerNorm(64)
        self.conv2 = _PlainGCNConv(64, 32)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        h = torch.relu(self.bn1(self.conv1(x, edge_index)))  # dropout: identity in eval
        h = self.conv2(h, edge_index)
        return h.mean(dim=0, keepdim=True)  # global_mean_pool over one graph
