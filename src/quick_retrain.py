#!/usr/bin/env python3
"""
Quick Retrain Script - Uses existing processed data and adds more samples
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

def load_and_combine_data():
    """Load and combine all available data"""
    logger.info("Loading and combining all datasets...")
    
    datasets = []
    
    # 1. Load existing processed data
    try:
        processed_df = pd.read_csv('data/processed/merged_dataset.csv')
        logger.info(f"Loaded {len(processed_df)} processed URLs")
        datasets.append(processed_df)
    except Exception as e:
        logger.warning(f"Could not load processed dataset: {e}")
    
    # 2. Load phishing URLs (sample for faster processing)
    try:
        phishing_df = pd.read_csv('data/phishing_urls.csv')
        # Sample 1000 phishing URLs for faster processing
        phishing_sample = phishing_df.sample(n=min(1000, len(phishing_df)), random_state=42)
        phishing_sample['label'] = 'phishing'
        phishing_sample = phishing_sample[['url', 'label']]
        datasets.append(phishing_sample)
        logger.info(f"Loaded {len(phishing_sample)} phishing URLs (sampled)")
    except Exception as e:
        logger.error(f"Error loading phishing URLs: {e}")
    
    # 3. Load benign URLs
    try:
        benign_df = pd.read_csv('data/benign_urls.csv')
        benign_df['label'] = 'benign'
        benign_df = benign_df[['url', 'label']]
        datasets.append(benign_df)
        logger.info(f"Loaded {len(benign_df)} benign URLs")
    except Exception as e:
        logger.error(f"Error loading benign URLs: {e}")
    
    # 4. Load QR dataset
    try:
        qr_df = pd.read_csv('data/qr_codes/qr_dataset.csv')
        qr_df = qr_df[['url', 'label']]
        datasets.append(qr_df)
        logger.info(f"Loaded {len(qr_df)} QR URLs")
    except Exception as e:
        logger.error(f"Error loading QR dataset: {e}")
    
    # Combine all datasets
    if datasets:
        combined_df = pd.concat(datasets, ignore_index=True)
        logger.info(f"Combined dataset size: {len(combined_df)} URLs")
        
        # Remove duplicates
        initial_size = len(combined_df)
        combined_df = combined_df.drop_duplicates(subset=['url'])
        final_size = len(combined_df)
        logger.info(f"Removed {initial_size - final_size} duplicate URLs")
        
        # Convert labels to numeric
        combined_df['label'] = combined_df['label'].map({'phishing': 1, 'benign': 0})
        
        return combined_df
    else:
        raise Exception("No datasets could be loaded!")

def balance_dataset(df):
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

def extract_features_quick(df):
    """Extract features quickly"""
    logger.info("Extracting features...")
    
    feature_extractor = URLFeatureExtractor()
    features_list = []
    failed_count = 0
    
    for idx, row in df.iterrows():
        if idx % 100 == 0:
            logger.info(f"Processing URL {idx}/{len(df)}")
        
        try:
            url = str(row['url']).strip()
            if not url or url == 'nan':
                failed_count += 1
                continue
                
            features = feature_extractor.extract_all_features(url)
            if features:
                features['label'] = row['label']
                features_list.append(features)
            else:
                failed_count += 1
        except Exception as e:
            failed_count += 1
            if failed_count % 50 == 0:
                logger.warning(f"Failed to extract features for {failed_count} URLs")
    
    logger.info(f"Successfully extracted features for {len(features_list)} URLs")
    logger.info(f"Failed to extract features for {failed_count} URLs")
    
    if not features_list:
        raise Exception("No features could be extracted!")
    
    features_df = pd.DataFrame(features_list)
    return features_df

def train_enhanced_model(X_train, y_train, X_val, y_val):
    """Train enhanced XGBoost model"""
    logger.info("Training enhanced XGBoost model...")
    
    # Create XGBoost classifier
    xgb_classifier = xgb.XGBClassifier(
        objective='binary:logistic',
        eval_metric='logloss',
        use_label_encoder=False,
        random_state=42,
        enable_categorical=False,
        n_jobs=-1
    )
    
    # Enhanced parameter grid
    param_grid = {
        'max_depth': [4, 6, 8],
        'learning_rate': [0.05, 0.1, 0.2],
        'n_estimators': [200, 300, 500],
        'subsample': [0.8, 0.9, 1.0],
        'colsample_bytree': [0.8, 0.9, 1.0]
    }
    
    # Perform grid search
    grid_search = GridSearchCV(
        xgb_classifier,
        param_grid,
        cv=3,
        scoring='f1',
        n_jobs=-1,
        verbose=1
    )
    
    # Fit the grid search
    logger.info("Starting grid search...")
    grid_search.fit(X_train, y_train)
    
    logger.info(f"Best parameters: {grid_search.best_params_}")
    logger.info(f"Best cross-validation score: {grid_search.best_score_:.4f}")
    
    return grid_search.best_estimator_

def main():
    """Main function"""
    try:
        # 1. Load and combine data
        df = load_and_combine_data()
        
        # 2. Balance dataset
        balanced_df = balance_dataset(df)
        
        # 3. Extract features
        features_df = extract_features_quick(balanced_df)
        
        # 4. Prepare features and labels
        X = features_df.drop('label', axis=1)
        y = features_df['label']
        feature_names = X.columns.tolist()
        
        logger.info(f"Feature matrix shape: {X.shape}")
        logger.info(f"Number of features: {len(feature_names)}")
        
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
        model = train_enhanced_model(X_train, y_train, X_val, y_val)
        
        # 7. Evaluate model
        y_pred = model.predict(X_test)
        y_pred_proba = model.predict_proba(X_test)[:, 1]
        accuracy = accuracy_score(y_test, y_pred)
        
        logger.info(f"Test accuracy: {accuracy:.4f}")
        logger.info(f"Classification Report:\n{classification_report(y_test, y_pred)}")
        
        # 8. Save model
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        os.makedirs('models', exist_ok=True)
        
        model_path = f'models/xgboost_enhanced_model_{timestamp}.pkl'
        joblib.dump(model, model_path)
        
        feature_path = f'models/feature_names_enhanced_{timestamp}.pkl'
        joblib.dump(feature_names, feature_path)
        
        logger.info(f"Enhanced model saved to: {model_path}")
        logger.info(f"Feature names saved to: {feature_path}")
        
        print(f"\n{'='*60}")
        print("ENHANCED TRAINING COMPLETED!")
        print(f"{'='*60}")
        print(f"Model saved to: {model_path}")
        print(f"Feature names saved to: {feature_path}")
        print(f"Test accuracy: {accuracy:.4f}")
        print(f"Training samples: {X_train.shape[0]}")
        print(f"Features: {len(feature_names)}")
        print(f"{'='*60}")
        
        return model_path, feature_path
        
    except Exception as e:
        logger.error(f"Training failed: {e}")
        raise

if __name__ == "__main__":
    main()
