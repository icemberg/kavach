from flask import Flask, request, jsonify
import joblib, keras
import pandas as pd
from Anomalyclassifier import AnomalyClassifier  # Add this import

app = Flask(__name__)
model = keras.models.load_model('C:\\Users\\ASUS\\Guidewire_Hackathon\\src\\models\\trained_ann_model.keras')

@app.route('/predict', methods=['POST'])
def predict():
    data = request.json
    # Convert comma-separated input to DataFrame matching AnomalyClassifier format
    input_values = data['input'].split(',')
    
    # Create temporary DataFrame with expected structure
    flow_df = pd.DataFrame([{
        'src_ip': input_values[0],
        'dst_ip': input_values[1],
        'dst_port': int(input_values[2]),
        'protocol': int(input_values[3]),
        'packet_bytes': int(input_values[4]),
        'label': 'malicious'  # Temporary value for classification
    }])
    
    # Get ANN prediction
    ann_input = [float(x) for x in input_values[5:]]  # Use remaining values for ANN
    ann_prediction = int(model.predict([ann_input])[0])
    
    # Get rule-based classification
    classifier = AnomalyClassifier(flow_df)
    classified_df = classifier.classify_anomalies()
    anomaly_type = classified_df['anomaly_type'].iloc[0] or "Unknown"
    
    return jsonify({
        'ann_anomaly': ann_prediction,
        'rule_based_anomaly': anomaly_type
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
