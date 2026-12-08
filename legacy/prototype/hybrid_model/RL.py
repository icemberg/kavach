import torch
import torch.nn as nn
import torch.optim as optim
import numpy as np
import random
from collections import deque

class DQNAgent:
    def __init__(self, state_size, action_size):
        # Store state and action dimensions
        self.state_size = state_size
        self.action_size = action_size
        # Initialize replay memory with maximum length 2000
        self.memory = deque(maxlen=2000)
        # Set discount factor for future rewards
        self.gamma = 0.95
        # Set initial exploration rate
        self.epsilon = 1.0
        # Set minimum exploration rate
        self.epsilon_min = 0.01
        # Set decay rate for exploration
        self.epsilon_decay = 0.995
        # Set device to GPU if available, else CPU
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        # Initialize Q-network with state and action sizes
        self.q_network = QNetwork(state_size, action_size).to(self.device)
        # Initialize target network, copy of Q-network
        self.target_network = QNetwork(state_size, action_size).to(self.device)
        # Copy weights from Q-network to target network
        self.target_network.load_state_dict(self.q_network.state_dict())
        # Set up Adam optimizer for Q-network
        self.optimizer = optim.Adam(self.q_network.parameters(), lr=0.001)
    
    def store_transition(self, state, action, reward, next_state, done):
        # Store experience tuple in replay memory
        self.memory.append((state, action, reward, next_state, done))
    
    def select_action(self, state):
        # Explore with probability epsilon, else exploit
        if random.random() < self.epsilon:
            return random.randrange(self.action_size)
        # Convert state to tensor, add batch dimension, move to device
        state = torch.FloatTensor(state).unsqueeze(0).to(self.device)
        # Get Q-values from Q-network
        q_values = self.q_network(state)
        # Select action with highest Q-value
        return q_values.argmax().item()
    
    def update_q_network(self):
        # Skip if not enough experiences in memory
        if len(self.memory) < 128:
            return
        # Sample a batch of experiences
        batch = random.sample(self.memory, 128)
        # Unzip batch into separate lists
        states, actions, rewards, next_states, dones = zip(*batch)
        
        # Convert states list to NumPy array for efficiency, then to tensor
        states = torch.FloatTensor(np.array(states)).to(self.device)
        # Convert actions to long tensor for indexing
        actions = torch.LongTensor(actions).to(self.device)
        # Convert rewards to float tensor
        rewards = torch.FloatTensor(rewards).to(self.device)
        # Convert next states list to NumPy array, then to tensor
        next_states = torch.FloatTensor(np.array(next_states)).to(self.device)
        # Convert done flags to float tensor
        dones = torch.FloatTensor(dones).to(self.device)
        
        # Compute current Q-values for selected actions
        q_values = self.q_network(states).gather(1, actions.unsqueeze(1)).squeeze(1)
        # Compute target Q-values using target network
        next_q_values = self.target_network(next_states).max(1)[0]
        # Compute targets using Bellman equation
        targets = rewards + (1 - dones) * self.gamma * next_q_values
        # Compute mean squared error loss
        loss = nn.MSELoss()(q_values, targets.detach())
        
        # Clear previous gradients
        self.optimizer.zero_grad()
        # Backpropagate loss
        loss.backward()
        # Update Q-network parameters
        self.optimizer.step()
        
        # Decay epsilon for exploration-exploitation trade-off
        if self.epsilon > self.epsilon_min:
            self.epsilon *= self.epsilon_decay
    
    def update_target_network(self):
        # Sync target network with Q-network for stability
        self.target_network.load_state_dict(self.q_network.state_dict())

class QNetwork(nn.Module):
    def __init__(self, state_size, action_size):
        # Initialize parent class for neural network functionality
        super().__init__()
        # First fully connected layer: state_size to 64 hidden units
        self.fc1 = nn.Linear(state_size, 64)
        # Second fully connected layer: 64 to 64 hidden units
        self.fc2 = nn.Linear(64, 64)
        # Output layer: 64 to action_size for Q-values
        self.fc3 = nn.Linear(64, action_size)
    
    def forward(self, x):
        # Apply ReLU activation after first layer
        x = torch.relu(self.fc1(x))
        # Apply ReLU activation after second layer
        x = torch.relu(self.fc2(x))
        # Return Q-values for each action
        return self.fc3(x)