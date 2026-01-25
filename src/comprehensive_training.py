#!/usr/bin/env python3
"""
Comprehensive Training Script - Uses ALL available data
Trains model with phishing URLs, benign URLs, and QR code data
"""

import pandas as pd
import numpy as np
import os
import sys
import logging
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import xgboost as xgb
from sklearn.model_selection import GridSearchCV
import joblib
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime

# Add src to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from feature_engineering import URLFeatureExtractor

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class ComprehensiveTrainer:
    def __init__(self):
        self.feature_extractor = URLFeatureExtractor()
        self.model = None
        self.feature_names = None
        
    def load_all_data(self):
        """Load all available datasets"""
        logger.info("Loading all available datasets...")
        
        datasets = []
        
        # 1. Load phishing URLs (70,601 URLs)
        try:
            phishing_df = pd.read_csv('data/phishing_urls.csv')
            phishing_df['label'] = 1  # Phishing = 1
            phishing_df = phishing_df[['url', 'label']]
            datasets.append(phishing_df)
            logger.info(f"Loaded {len(phishing_df)} phishing URLs")
        except Exception as e:
            logger.error(f"Error loading phishing URLs: {e}")
        
        # 2. Load benign URLs (427 URLs)
        try:
            benign_df = pd.read_csv('data/benign_urls.csv')
            benign_df['label'] = 0  # Benign = 0
            benign_df = benign_df[['url', 'label']]
            datasets.append(benign_df)
            logger.info(f"Loaded {len(benign_df)} benign URLs")
        except Exception as e:
            logger.error(f"Error loading benign URLs: {e}")
        
        # 3. Load QR code dataset (100 URLs)
        try:
            qr_df = pd.read_csv('data/qr_codes/qr_dataset.csv')
            # Convert string labels to numeric
            qr_df['label'] = qr_df['label'].map({'phishing': 1, 'benign': 0})
            qr_df = qr_df[['url', 'label']]
            datasets.append(qr_df)
            logger.info(f"Loaded {len(qr_df)} QR code URLs")
        except Exception as e:
            logger.error(f"Error loading QR dataset: {e}")
        
        # 4. Load processed dataset if available
        try:
            processed_df = pd.read_csv('data/processed/merged_dataset.csv')
            # Convert string labels to numeric if needed
            if processed_df['label'].dtype == 'object':
                processed_df['label'] = processed_df['label'].map({'phishing': 1, 'benign': 0})
            processed_df = processed_df[['url', 'label']]
            datasets.append(processed_df)
            logger.info(f"Loaded {len(processed_df)} processed URLs")
        except Exception as e:
            logger.warning(f"Could not load processed dataset: {e}")
        
        # Combine all datasets
        if datasets:
            combined_df = pd.concat(datasets, ignore_index=True)
            logger.info(f"Combined dataset size: {len(combined_df)} URLs")
            
            # Remove duplicates
            initial_size = len(combined_df)
            combined_df = combined_df.drop_duplicates(subset=['url'])
            final_size = len(combined_df)
            logger.info(f"Removed {initial_size - final_size} duplicate URLs")
            
            return combined_df
        else:
            raise Exception("No datasets could be loaded!")
    
    def balance_dataset(self, df):
        """Balance the dataset"""
        logger.info("Balancing dataset...")
        
        # Count labels
        label_counts = df['label'].value_counts()
        logger.info(f"Label distribution: {label_counts.to_dict()}")
        
        # Get minority class size
        minority_size = label_counts.min()
        logger.info(f"Minority class size: {minority_size}")
        
        # Sample from each class
        balanced_dfs = []
        for label in df['label'].unique():
            class_df = df[df['label'] == label]
            if len(class_df) > minority_size:
                # Sample minority_size from this class
                sampled_df = class_df.sample(n=minority_size, random_state=42)
            else:
                # Use all samples from this class
                sampled_df = class_df
            balanced_dfs.append(sampled_df)
        
        balanced_df = pd.concat(balanced_dfs, ignore_index=True)
        balanced_df = balanced_df.sample(frac=1, random_state=42).reset_index(drop=True)
        
        logger.info(f"Balanced dataset size: {len(balanced_df)}")
        logger.info(f"Final label distribution: {balanced_df['label'].value_counts().to_dict()}")
        
        return balanced_df
    
    def extract_features(self, df, sample_size=None):
        """Extract features from URLs"""
        logger.info("Extracting features from URLs...")
        
        if sample_size and len(df) > sample_size:
            logger.info(f"Sampling {sample_size} URLs for feature extraction...")
            df = df.sample(n=sample_size, random_state=42)
        
        features_list = []
        failed_count = 0
        
        for idx, row in df.iterrows():
            if idx % 1000 == 0:
                logger.info(f"Processing URL {idx}/{len(df)}")
            
            try:
                url = str(row['url']).strip()
                if not url or url == 'nan':
                    failed_count += 1
                    continue
                    
                features = self.feature_extractor.extract_all_features(url)
                if features:  # Check if features were extracted
                    features['label'] = row['label']
                    features_list.append(features)
                else:
                    failed_count += 1
            except Exception as e:
                failed_count += 1
                if failed_count % 100 == 0:
                    logger.warning(f"Failed to extract features for {failed_count} URLs. Last error: {str(e)[:100]}")
        
        logger.info(f"Successfully extracted features for {len(features_list)} URLs")
        logger.info(f"Failed to extract features for {failed_count} URLs")
        
        if not features_list:
            raise Exception("No features could be extracted!")
        
        features_df = pd.DataFrame(features_list)
        return features_df
    
    def train_model(self, X_train, y_train, X_val, y_val):
        """Train XGBoost model with comprehensive hyperparameter tuning"""
        logger.info("Training XGBoost model with comprehensive tuning...")
        
        # Create XGBoost classifier
        xgb_classifier = xgb.XGBClassifier(
            objective='binary:logistic',
            eval_metric='logloss',
            use_label_encoder=False,
            random_state=42,
            enable_categorical=False,
            n_jobs=-1
        )
        
        # Comprehensive parameter grid
        param_grid = {
            'max_depth': [3, 4, 5, 6, 7],
            'learning_rate': [0.01, 0.05, 0.1, 0.2],
            'n_estimators': [100, 200, 300, 500],
            'subsample': [0.8, 0.9, 1.0],
            'colsample_bytree': [0.8, 0.9, 1.0],
            'reg_alpha': [0, 0.1, 0.5],
            'reg_lambda': [1, 1.5, 2]
        }
        
        # Perform grid search with cross-validation
        grid_search = GridSearchCV(
            xgb_classifier,
            param_grid,
            cv=5,
            scoring='f1',
            n_jobs=-1,
            verbose=2
        )
        
        # Fit the grid search
        logger.info("Starting grid search (this may take a while)...")
        grid_search.fit(X_train, y_train)
        
        logger.info(f"Best parameters: {grid_search.best_params_}")
        logger.info(f"Best cross-validation score: {grid_search.best_score_:.4f}")
        
        return grid_search.best_estimator_
    
    def evaluate_model(self, model, X_test, y_test):
        """Evaluate model performance"""
        logger.info("Evaluating model...")
        
        # Make predictions
        y_pred = model.predict(X_test)
        y_pred_proba = model.predict_proba(X_test)[:, 1]
        
        # Calculate metrics
        accuracy = accuracy_score(y_test, y_pred)
        
        # Classification report
        report = classification_report(y_test, y_pred, target_names=['Benign', 'Phishing'])
        logger.info(f"Accuracy: {accuracy:.4f}")
        logger.info(f"Classification Report:\n{report}")
        
        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred)
        logger.info(f"Confusion Matrix:\n{cm}")
        
        return {
            'accuracy': accuracy,
            'predictions': y_pred,
            'probabilities': y_pred_proba,
            'confusion_matrix': cm,
            'classification_report': report
        }
    
    def save_model_and_results(self, model, results, feature_names):
        """Save model and results"""
        logger.info("Saving model and results...")
        
        # Create results directory
        os.makedirs('results', exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Save model
        model_path = f'models/xgboost_comprehensive_model_{timestamp}.pkl'
        os.makedirs('models', exist_ok=True)
        joblib.dump(model, model_path)
        logger.info(f"Model saved to: {model_path}")
        
        # Save feature names
        feature_path = f'models/feature_names_{timestamp}.pkl'
        joblib.dump(feature_names, feature_path)
        logger.info(f"Feature names saved to: {feature_path}")
        
        # Save results
        results_path = f'results/training_results_{timestamp}.json'
        import json
        with open(results_path, 'w') as f:
            json.dump({
                'accuracy': results['accuracy'],
                'confusion_matrix': results['confusion_matrix'].tolist(),
                'classification_report': results['classification_report'],
                'timestamp': timestamp,
                'model_path': model_path,
                'feature_path': feature_path
            }, f, indent=2)
        logger.info(f"Results saved to: {results_path}")
        
        # Create visualizations
        self.create_visualizations(model, results, timestamp)
        
        return model_path, feature_path
    
    def create_visualizations(self, model, results, timestamp):
        """Create comprehensive visualizations"""
        logger.info("Creating visualizations...")
        
        # Set style
        plt.style.use('seaborn-v0_8')
        
        # 1. Feature Importance
        plt.figure(figsize=(12, 8))
        feature_importance = model.feature_importances_
        indices = np.argsort(feature_importance)[::-1][:20]  # Top 20 features
        
        plt.title('Top 20 Feature Importance (Comprehensive Model)')
        plt.bar(range(20), feature_importance[indices])
        plt.xticks(range(20), [self.feature_names[i] for i in indices], rotation=45, ha='right')
        plt.tight_layout()
        plt.savefig(f'results/feature_importance_{timestamp}.png', dpi=300, bbox_inches='tight')
        plt.close()
        
        # 2. Confusion Matrix
        plt.figure(figsize=(8, 6))
        sns.heatmap(results['confusion_matrix'], annot=True, fmt='d', cmap='Blues',
                   xticklabels=['Benign', 'Phishing'], yticklabels=['Benign', 'Phishing'])
        plt.title('Confusion Matrix (Comprehensive Model)')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        plt.tight_layout()
        plt.savefig(f'results/confusion_matrix_{timestamp}.png', dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info("Visualizations saved to results/ directory")
    
    def run_comprehensive_training(self):
        """Run the complete training pipeline"""
        logger.info("Starting comprehensive training pipeline...")
        
        try:
            # 1. Load all data
            df = self.load_all_data()
            
            # 2. Balance dataset
            balanced_df = self.balance_dataset(df)
            
            # 3. Extract features (sample for faster training if dataset is too large)
            max_samples = 10000  # Limit for faster training
            if len(balanced_df) > max_samples:
                logger.info(f"Dataset too large, sampling {max_samples} for training...")
                features_df = self.extract_features(balanced_df, sample_size=max_samples)
            else:
                features_df = self.extract_features(balanced_df)
            
            # 4. Prepare features and labels
            X = features_df.drop('label', axis=1)
            y = features_df['label']
            self.feature_names = X.columns.tolist()
            
            logger.info(f"Feature matrix shape: {X.shape}")
            logger.info(f"Features: {self.feature_names}")
            
            # 5. Split data
            X_train, X_temp, y_train, y_temp = train_test_split(
                X, y, test_size=0.3, random_state=42, stratify=y
            )
            X_val, X_test, y_val, y_test = train_test_split(
                X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
            )
            
            logger.info(f"Training set: {X_train.shape[0]} samples")
            logger.info(f"Validation set: {X_val.shape[0]} samples")
            logger.info(f"Test set: {X_test.shape[0]} samples")
            
            # 6. Train model
            model = self.train_model(X_train, y_train, X_val, y_val)
            
            # 7. Evaluate model
            results = self.evaluate_model(model, X_test, y_test)
            
            # 8. Save everything
            model_path, feature_path = self.save_model_and_results(model, results, self.feature_names)
            
            logger.info("Comprehensive training completed successfully!")
            logger.info(f"Final accuracy: {results['accuracy']:.4f}")
            
            return model_path, feature_path, results
            
        except Exception as e:
            logger.error(f"Training failed: {e}")
            raise

def main():
    """Main function"""
    trainer = ComprehensiveTrainer()
    model_path, feature_path, results = trainer.run_comprehensive_training()
    
    print(f"\n{'='*60}")
    print("COMPREHENSIVE TRAINING COMPLETED!")
    print(f"{'='*60}")
    print(f"Model saved to: {model_path}")
    print(f"Feature names saved to: {feature_path}")
    print(f"Final accuracy: {results['accuracy']:.4f}")
    print(f"{'='*60}")

if __name__ == "__main__":
    main()
