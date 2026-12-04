# Implementation Details: Kubernetes Remediation Phase II

This document explores the implementation of the Kubernetes Remediation Phase II project, an AI-driven system for detecting and remediating anomalies in Kubernetes clusters. The focus is on the remediation agent's logic (written in Python), its deployment configuration (via YAML), and the environment setup steps. Below are the key code snippets with detailed explanations.

---

## 1. Remediation Agent Logic (`remediation_agent.py`)

The `remediation_agent.py` file is the heart of the remediation system, handling anomaly detection responses and remediation actions.

### Kafka Consumer Initialization

```python
self.consumer = KafkaConsumer(
    'predictions',
    bootstrap_servers=[self.kafka_server],
    value_deserializer=lambda x: json.loads(x.decode('utf-8')),
    auto_offset_reset='earliest',
    group_id='remediation-agent'
)
```

- **Purpose**: Sets up a Kafka consumer to listen for anomaly predictions published to the `predictions` topic.
- **Explanation**:
  - `predictions`: The Kafka topic where anomaly detection messages are sent.
  - `bootstrap_servers`: Connects to the Kafka server (e.g., `kafka-0.kafka-headless.default.svc.cluster.local:9092`).
  - `value_deserializer`: Converts incoming JSON messages into Python dictionaries.
  - `auto_offset_reset='earliest'`: Reads all messages from the topic’s beginning.
  - `group_id`: Assigns the consumer to the `remediation-agent` group for coordination.

### Kafka Producer Initialization

```python
self.producer = KafkaProducer(
    bootstrap_servers=[self.kafka_server],
    value_serializer=lambda v: json.dumps(v).encode('utf-8')
)
```

- **Purpose**: Configures a Kafka producer to send remediation logs to the `remediation_logs` topic.
- **Explanation**:
  - `value_serializer`: Serializes Python dictionaries into JSON-encoded messages.
  - This producer is used to log the success or failure of remediation actions.

### DDoS Remediation Logic

```python
def handle_ddos(self):
    try:
        self.apps_v1.patch_namespaced_deployment_scale(
            name="test-app",
            namespace="default",
            body={"spec": {"replicas": 3}}
        )
        self.log_remediation("DDoS", "success")
    except Exception as e:
        logger.error(f"DDoS remediation failed: {str(e)}")
        self.log_remediation("DDoS", "failed")
```

- **Purpose**: Scales the `test-app` deployment to 3 replicas when a DDoS anomaly is detected.
- **Explanation**:
  - `patch_namespaced_deployment_scale`: Uses the Kubernetes Python client to update the deployment’s replica count.
  - `name="test-app"`: Targets the test application deployment.
  - `namespace="default"`: Operates in the default namespace.
  - `body={"spec": {"replicas": 3}}`: Specifies the desired replica count.
  - `log_remediation`: Logs the outcome (success or failure) to Kafka.

### Main Loop

```python
def run_kafka(self):
    while True:
        try:
            if not self.consumer:
                self.initialize_kafka()
            for message in self.consumer:
                anomaly = message.value
                if anomaly.get("anomaly_type") == "DDoS":
                    self.handle_ddos()
        except KafkaError as e:
            logger.error(f"Kafka consumer error: {str(e)}")
            self.consumer = None
            time.sleep(5)
```

- **Purpose**: Continuously listens for Kafka messages and triggers remediation based on anomaly type.
- **Explanation**:
  - Infinite loop ensures the agent stays active.
  - Reinitializes Kafka if the consumer fails.
  - Checks each message for `anomaly_type == "DDoS"` and calls `handle_ddos()` accordingly.
  - Includes error handling with a 5-second delay before retrying.

---

## 2. Deployment Configuration (`agent-deployment.yaml`)

The YAML configuration deploys the remediation agent and sets up its permissions.

### Agent Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: remediation-agent
  namespace: default
spec:
  replicas: 1
  selector:
    matchLabels:
      app: remediation-agent
  template:
    metadata:
      labels:
        app: remediation-agent
    spec:
      serviceAccountName: remediation-agent
      containers:
      - name: remediation-agent
        image: remediation-agent:v1
        imagePullPolicy: Never
```

- **Purpose**: Deploys the remediation agent as a single pod in the Kubernetes cluster.
- **Explanation**:
  - `replicas: 1`: Runs one instance of the agent.
  - `serviceAccountName: remediation-agent`: Links to a custom service account for RBAC.
  - `image: remediation-agent:v1`: Uses the locally built Docker image.
  - `imagePullPolicy: Never`: Prevents Kubernetes from pulling the image remotely, assuming it’s built locally.

### RBAC ClusterRole

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: remediation-agent-role
rules:
- apiGroups: ["apps"]
  resources: ["deployments", "deployments/scale"]
  verbs: ["get", "list", "watch", "update", "patch"]
```

- **Purpose**: Grants the agent permissions to manage deployments.
- **Explanation**:
  - `apiGroups: ["apps"]`: Targets deployment-related resources.
  - `resources`: Allows interaction with `deployments` and their `scale` subresource.
  - `verbs`: Permits reading (`get`, `list`, `watch`) and modifying (`update`, `patch`) actions.

### ClusterRoleBinding

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: remediation-agent-binding
subjects:
- kind: ServiceAccount
  name: remediation-agent
  namespace: default
roleRef:
  kind: ClusterRole
  name: remediation-agent-role
  apiGroup: rbac.authorization.k8s.io
```

- **Purpose**: Binds the `remediation-agent-role` to the `remediation-agent` service account.
- **Explanation**:
  - Links the permissions defined in the ClusterRole to the agent’s service account, enabling it to perform remediation actions.

---

## 3. Environment Setup Commands

The setup guide provides critical steps to prepare the environment, including Minikube, Kafka, and Docker configurations.

### Disabling Swap Memory

```bash
sudo swapoff -a
sudo sed -i.bak '/ swap / s/^/#/' /etc/fstab
free -h
```

- **Purpose**: Disables swap memory, a Kubernetes requirement.
- **Explanation**:
  - `swapoff -a`: Turns off swap immediately.
  - `sed`: Comments out swap entries in `/etc/fstab` to prevent reactivation on reboot.
  - `free -h`: Verifies swap usage is 0B.

### Configuring WSL2 (`.wslconfig`)

```text
[wsl2]
memory=7GB
processors=6
systemd=true
localhostForwarding=true
```

- **Purpose**: Allocates resources to WSL2 for running Minikube.
- **Explanation**:
  - `memory=7GB` and `processors=6`: Provides sufficient CPU and memory for the cluster.
  - `systemd=true`: Enables systemd, required by Kubernetes.
  - `localhostForwarding=true`: Facilitates communication between WSL2 and the host.

### Configuring Docker (`daemon.json`)

```bash
echo '{"exec-opts": ["native.cgroupdriver=systemd"], "log-driver": "json-file", "log-opts": {"max-size": "100m"}, "storage-driver": "overlay2"}' | sudo tee /etc/docker/daemon.json
sudo systemctl daemon-reload
sudo systemctl restart docker
```

- **Purpose**: Configures Docker to work seamlessly with Kubernetes.
- **Explanation**:
  - `native.cgroupdriver=systemd`: Sets the cgroup driver to `systemd`, a Kubernetes compatibility requirement.
  - `log-driver` and `log-opts`: Manages Docker logs efficiently.
  - `storage-driver=overlay2`: Uses a modern storage driver for containers.

### Starting Minikube

```bash
minikube start --driver=docker --memory=7000 --cpus=6
```

- **Purpose**: Launches a Minikube cluster with sufficient resources.
- **Explanation**:
  - `--driver=docker`: Uses Docker as the virtualization driver.
  - `--memory=7000` and `--cpus=6`: Allocates ~7GB RAM and 6 CPUs.

### Installing Kafka

```bash
helm install kafka bitnami/kafka \
  --set auth.clientProtocol=plaintext \
  --set auth.interBrokerProtocol=plaintext \
  --set auth.controllerProtocol=plaintext \
  --set listeners.client.protocol=PLAINTEXT \
  --set listeners.interbroker.protocol=PLAINTEXT \
  --set listeners.controller.protocol=PLAINTEXT \
  --set extraConfig="connections.max.idle.ms=18000000" \
  --set replicaCount=1 \
  --namespace default
```

- **Purpose**: Deploys Kafka for event streaming.
- **Explanation**:
  - `--set auth.*=plaintext`: Disables authentication for simplicity.
  - `extraConfig`: Extends connection timeout to 5 hours.
  - `replicaCount=1`: Runs a single Kafka instance to save resources.

### Creating Kafka Topics

```bash
kubectl exec -it kafka-0 -- /opt/bitnami/kafka/bin/kafka-topics.sh --create --topic predictions --bootstrap-server localhost:9092 --partitions 1 --replication-factor 1
kubectl exec -it kafka-0 -- /opt/bitnami/kafka/bin/kafka-topics.sh --create --topic remediation_logs --bootstrap-server localhost:9092 --partitions 1 --replication-factor 1
```

- **Purpose**: Sets up Kafka topics for predictions and logs.
- **Explanation**:
  - `predictions`: Receives anomaly alerts.
  - `remediation_logs`: Stores remediation outcomes.
  - Single partition and replication factor for simplicity.

---

## 4. Test Application (`test-app` Deployment)

### Deployment and Service

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: test-app
  namespace: default
spec:
  replicas: 1
  selector:
    matchLabels:
      app: test-app
  template:
    metadata:
      labels:
        app: test-app
    spec:
      containers:
      - name: nginx
        image: nginx
        ports:
        - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: test-service
  namespace: default
spec:
  ports:
  - port: 80
    targetPort: 8080
  selector:
    app: test-app
```

- **Purpose**: Deploys a simple Nginx application for testing remediation.
- **Explanation**:
  - `replicas: 1`: Starts with one pod, which the agent scales during remediation.
  - `image: nginx`: Uses the official Nginx image.
  - Service exposes the app on port 80, mapping to container port 8080.

---

## 5. Simulating an Anomaly

### Sending a DDoS Prediction

```bash
kubectl exec -it kafka-0 -- /opt/bitnami/kafka/bin/kafka-console-producer.sh --topic predictions --bootstrap-server localhost:9092
```

- **Purpose**: Simulates a DDoS anomaly by sending a message to Kafka.
- **Explanation**:
  - Example input: `{"anomaly_type": "DDoS", "dst_ip": "10.0.0.1"}`.
  - Triggers the remediation agent to scale the `test-app` deployment.

---

## Conclusion

The Kubernetes Remediation Phase II project integrates a Python-based remediation agent with Kubernetes and Kafka to detect and respond to anomalies like DDoS attacks. The agent listens to the `predictions` topic, scales the `test-app` deployment, and logs actions to `remediation_logs`. YAML configurations ensure proper deployment and permissions, while the setup guide prepares a robust environment using Minikube and Docker. This implementation showcases an innovative, automated approach to cluster management, ideal for a hackathon setting.