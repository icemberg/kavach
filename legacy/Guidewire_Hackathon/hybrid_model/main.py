import data_preprocessing
import real_time
from training import ModelTrainer
import database
import real_time
import evaluation 
import testing

if __name__ == "__main__":
     # Define file paths for dataset, database, flows, and model
     dataset_path = "C:\\Users\\ASUS\\Guidewire_Hackathon\\datasets\\elastic_may2021_malicious_data.csv"# Path to AssureMOSS dataset
     model_path = "C:\\Users\\ASUS\\Guidewire_Hackathon\\src\\models\\trained_hybrid_model.pth" # Path to save/load trained model
     # Create instance of DataPreprocessor with dataset path and sequence length m=3
     preprocessor = data_preprocessing.DataPreprocessor(dataset_path, m=3)
     # Load and preprocess data, splitting into train, validation, and test sets
     X_train, y_train, X_val, y_val, X_test, y_test = preprocessor.load_and_preprocess_data()
     # Create ModelTrainer instance with training data, model path, and hyperparameters
     trainer = ModelTrainer(X_train, y_train, X_val, y_val, model_path, m=3, num_episodes=10, batch_size=2)
     # Start training process
     trainer.train()
     # Evaluate model on test data
     eval = testing.ModelTester((trainer.gnn, trainer.lstm))
     eval.test(X_test, y_test)