from kafka import KafkaConsumer
import json

# Initialize Kafka consumer to read from the 'netflow-raw' topic.
consumer = KafkaConsumer(
    'netflow-raw',
    bootstrap_servers=['localhost:9092'],
    auto_offset_reset='earliest',
    group_id='netflow-consumer-group',
    value_deserializer=lambda m: json.loads(m.decode('utf-8'))
)


print("Starting to consume NetFlow data...")
print(consumer.topics())
print("Available topics:")
for topic in consumer.topics():
    print(f"  - {topic}")
print("Consuming messages from 'netflow-raw' topic...")

for message in consumer:
    netflow_data = message.value
    print(f"Received message: {netflow_data}")
    # Map NetFlow fields to the desired feature names.
    src_ip = netflow_data.get('srcip')
    dst_ip = netflow_data.get('dstip')
    bytes_val = netflow_data.get('bytes')
    protocol = netflow_data.get('proto')
    src_port = netflow_data.get('srcport')
    dst_port = netflow_data.get('dstport')
    packets = netflow_data.get('packets')
    first_timestamp = netflow_data.get('first')
    last_timestamp = netflow_data.get('last')
    # srcip,dstip,bytes,proto,srcport,dstport,packets,first,last
    # Optionally, compute the event duration from 'First' and 'Last'
    # Here, you might convert timestamps to datetime objects and calculate the difference.
    
    print("NetFlow Record:")
    print(f"  Source IP: {src_ip}")
    print(f"  Destination IP: {dst_ip}")
    print(f"  Bytes: {bytes_val}")
    print(f"  Protocol: {protocol}")
    print(f"  Source Port: {src_port}")
    print(f"  Destination Port: {dst_port}")
    print(f"  Packets: {packets}")
    print(f"  First Timestamp: {first_timestamp}")
    print(f"  Last Timestamp: {last_timestamp}")
    print("-" * 40)
