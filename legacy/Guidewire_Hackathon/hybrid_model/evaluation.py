import torch
import torch.nn as nn
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score, roc_auc_score

class ModelEvaluator:
    def __init__(self, model):
        """
        Initialize the evaluator with the GNN and LSTM models.

        Args:
            model: Tuple of (gnn, lstm) models.
        """
        self.gnn, self.lstm = model
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.gnn.to(self.device)
        self.lstm.to(self.device)
        self.criterion = nn.BCELoss()

    def evaluate(self, X_val, y_val):
        """
        Evaluate the model on validation data with multiple metrics.

        Args:
            X_val: List of sequences of graph data.
            y_val: List or array of labels (0 or 1).

        Returns:
            tuple: (loss, accuracy, confusion_matrix, precision, recall, f1, auc).
        """
        self.gnn.eval()
        self.lstm.eval()
        total_loss = 0
        total_correct = 0
        total_samples = 0
        all_preds = []
        all_labels = []
        all_probs = []  # For AUC

        with torch.no_grad():
            for sequence_X, y in zip(X_val, y_val):
                embeddings = [self.gnn(data.to(self.device)).squeeze(0) for data in sequence_X]
                sequence_X_emb = torch.stack(embeddings, dim=0).unsqueeze(0)
                output = self.lstm(sequence_X_emb)
                y_tensor = torch.tensor([y], dtype=torch.float, device=self.device)
                loss = self.criterion(output, y_tensor)
                total_loss += loss.item()

                prob = output.item()  # Probability for AUC
                pred = 1 if prob > 0.5 else 0  # Binary prediction
                all_preds.append(pred)
                all_labels.append(y)
                all_probs.append(prob)
                total_correct += (pred == y)
                total_samples += 1

        # Compute metrics
        avg_loss = total_loss / total_samples if total_samples > 0 else 0
        accuracy = total_correct / total_samples if total_samples > 0 else 0
        cm = confusion_matrix(all_labels, all_preds)
        precision = precision_score(all_labels, all_preds, zero_division=0)
        recall = recall_score(all_labels, all_preds, zero_division=0)
        f1 = f1_score(all_labels, all_preds, zero_division=0)
        auc = roc_auc_score(all_labels, all_probs) if len(set(all_labels)) > 1 else 0

        # Print metrics for clarity
        print(f"Loss: {avg_loss:.4f}, Accuracy: {accuracy:.4f}")
        print(f"Confusion Matrix:\n{cm}")
        print(f"Precision: {precision:.4f}, Recall: {recall:.4f}, F1-Score: {f1:.4f}, AUC: {auc:.4f}")

        return avg_loss, accuracy, cm, precision, recall, f1, auc