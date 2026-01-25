#!/usr/bin/env python3
"""
Model Training Module for Phishing Detection System
Trains XGBoost model with hyperparameter tuning and generates visualizations
"""

import os
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, GridSearchCV, cross_val_score
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.metrics import (classification_report, confusion_matrix, 
                           accuracy_score, precision_score, recall_score, 
                           f1_score, roc_auc_score, roc_curve)
import xgboost as xgb
import matplotlib.pyplot as plt
import seaborn as sns
import joblib
import logging
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class ModelTrainer:
    def __init__(self, data_dir="data/processed", models_dir="models", results_dir="results"):
        self.data_dir = data_dir
        self.models_dir = models_dir
        self.results_dir = results_dir
        
        # Create directories
        os.makedirs(models_dir, exist_ok=True)
        os.makedirs(results_dir, exist_ok=True)
        
        # XGBoost parameters
        self.xgb_params = {
            'max_depth': 6,
            'learning_rate': 0.1,
            'n_estimators': 200,
            'objective': 'binary:logistic',
            'eval_metric': 'logloss',
            'use_label_encoder': False,
            'random_state': 42
        }
        
        # Hyperparameter grid for tuning
        self.param_grid = {
            'max_depth': [4, 6, 8],
            'learning_rate': [0.05, 0.1, 0.15],
            'n_estimators': [100, 200, 300],
            'subsample': [0.8, 0.9, 1.0],
            'colsample_bytree': [0.8, 0.9, 1.0]
        }
    
    def load_data(self):
        """Load processed datasets"""
        logger.info("Loading processed datasets...")
        
        try:
            # Load combined dataset
            combined_path = os.path.join(self.data_dir, 'merged_dataset.csv')
            df = pd.read_csv(combined_path)
            
            logger.info(f"Loaded dataset: {df.shape}")
            logger.info(f"Label distribution: {df['label'].value_counts().to_dict()}")
            
            return df
            
        except FileNotFoundError:
            logger.error(f"Dataset file not found: {combined_path}")
            return None
        except Exception as e:
            logger.error(f"Error loading dataset: {e}")
            return None
    
    def extract_features_from_dataset(self, df):
        """Extract features from URL dataset"""
        logger.info("Extracting features from URLs...")
        
        # Import feature extractor
        from feature_engineering import URLFeatureExtractor
        
        extractor = URLFeatureExtractor()
        features_list = []
        
        for idx, row in df.iterrows():
            if idx % 1000 == 0:
                logger.info(f"Processing sample {idx}/{len(df)}")
            
            url = row['url']
            features = extractor.extract_all_features(url)
            features['url'] = url
            features['label'] = row['label']
            features_list.append(features)
        
        features_df = pd.DataFrame(features_list)
        
        logger.info(f"Feature extraction completed. Shape: {features_df.shape}")
        
        return features_df
    
    def prepare_features(self, df):
        """Prepare features for training"""
        logger.info("Preparing features for training...")
        
        # Separate features and labels
        feature_columns = [col for col in df.columns if col not in ['url', 'label']]
        X = df[feature_columns].copy()
        y = df['label'].copy()
        
        # Handle categorical features
        categorical_columns = X.select_dtypes(include=['object']).columns
        for col in categorical_columns:
            X[col] = X[col].astype(str)
            # Simple label encoding for categorical features
            le = LabelEncoder()
            X[col] = le.fit_transform(X[col])
        
        # Fill any remaining NaN values
        X = X.fillna(0)
        
        # Encode labels
        label_encoder = LabelEncoder()
        y_encoded = label_encoder.fit_transform(y)
        
        logger.info(f"Feature matrix shape: {X.shape}")
        logger.info(f"Label distribution: {dict(zip(label_encoder.classes_, np.bincount(y_encoded)))}")
        
        return X, y_encoded, feature_columns, label_encoder
    
    def split_data(self, X, y, test_size=0.2, val_size=0.2):
        """Split data into train, validation, and test sets"""
        logger.info("Splitting data into train/validation/test sets...")
        
        # First split: separate test set
        X_temp, X_test, y_temp, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        
        # Second split: separate train and validation sets
        val_size_adjusted = val_size / (1 - test_size)
        X_train, X_val, y_train, y_val = train_test_split(
            X_temp, y_temp, test_size=val_size_adjusted, random_state=42, stratify=y_temp
        )
        
        logger.info(f"Data split:")
        logger.info(f"  Train: {X_train.shape[0]} samples")
        logger.info(f"  Validation: {X_val.shape[0]} samples")
        logger.info(f"  Test: {X_test.shape[0]} samples")
        print(X_test)
        
        return X_train, X_val, X_test, y_train, y_val, y_test
    
    def train_basic_model(self, X_train, y_train, X_val, y_val):
        """Train basic XGBoost model"""
        logger.info("Training basic XGBoost model...")
        
        # Create DMatrix for XGBoost
        dtrain = xgb.DMatrix(X_train, label=y_train)
        dval = xgb.DMatrix(X_val, label=y_val)
        
        # Train model
        model = xgb.train(
            self.xgb_params,
            dtrain,
            num_boost_round=200,
            evals=[(dtrain, 'train'), (dval, 'val')],
            early_stopping_rounds=20,
            verbose_eval=False
        )
        
        logger.info("Basic model training completed")
        return model
    
    def train_tuned_model(self, X_train, y_train, X_val, y_val):
        """Train XGBoost model with hyperparameter tuning"""
        logger.info("Training XGBoost model with hyperparameter tuning...")
        
        # Create XGBoost classifier with simpler parameters
        xgb_classifier = xgb.XGBClassifier(
            objective='binary:logistic',
            eval_metric='logloss',
            use_label_encoder=False,
            random_state=42,
            enable_categorical=False
        )
        
        # Simplified parameter grid for faster training
        simple_param_grid = {
            'max_depth': [4, 6],
            'learning_rate': [0.1, 0.2],
            'n_estimators': [100, 200]
        }
        
        # Perform grid search
        grid_search = GridSearchCV(
            xgb_classifier,
            simple_param_grid,
            cv=3,
            scoring='f1',
            n_jobs=1,
            verbose=1
        )
        
        # Fit the grid search
        grid_search.fit(X_train, y_train)
        
        logger.info(f"Best parameters: {grid_search.best_params_}")
        logger.info(f"Best cross-validation score: {grid_search.best_score_:.4f}")
        
        return grid_search.best_estimator_
    
    def evaluate_model(self, model, X_test, y_test, label_encoder):
        """Evaluate model performance"""
        logger.info("Evaluating model performance...")
        
        # Make predictions
        if hasattr(model, 'predict'):
            y_pred = model.predict(X_test)
            y_pred_proba = model.predict_proba(X_test)[:, 1]
        else:
            # For XGBoost trained with xgb.train
            dtest = xgb.DMatrix(X_test)
            y_pred_proba = model.predict(dtest)
            y_pred = (y_pred_proba > 0.5).astype(int)
        
        # Calculate metrics
        accuracy = accuracy_score(y_test, y_pred)
        precision = precision_score(y_test, y_pred)
        recall = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        auc = roc_auc_score(y_test, y_pred_proba)
        
        logger.info(f"Model Performance:")
        logger.info(f"  Accuracy: {accuracy:.4f}")
        logger.info(f"  Precision: {precision:.4f}")
        logger.info(f"  Recall: {recall:.4f}")
        logger.info(f"  F1-Score: {f1:.4f}")
        logger.info(f"  AUC-ROC: {auc:.4f}")
        
        # Classification report
        class_names = label_encoder.classes_
        report = classification_report(y_test, y_pred, target_names=class_names)
        logger.info(f"Classification Report:\n{report}")
        
        return {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1': f1,
            'auc': auc,
            'y_test': y_test,
            'y_pred': y_pred,
            'y_pred_proba': y_pred_proba,
            'classification_report': report
        }
    
    def plot_confusion_matrix(self, y_test, y_pred, label_encoder):
        """Plot confusion matrix"""
        plt.figure(figsize=(8, 6))
        
        cm = confusion_matrix(y_test, y_pred)
        class_names = label_encoder.classes_
        
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                   xticklabels=class_names, yticklabels=class_names)
        
        plt.title('Confusion Matrix')
        plt.xlabel('Predicted Label')
        plt.ylabel('True Label')
        
        # Save plot
        plot_path = os.path.join(self.results_dir, 'confusion_matrix.png')
        plt.savefig(plot_path, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Confusion matrix saved to: {plot_path}")
    
    def plot_roc_curve(self, y_test, y_pred_proba):
        """Plot ROC curve"""
        plt.figure(figsize=(8, 6))
        
        fpr, tpr, _ = roc_curve(y_test, y_pred_proba)
        auc_score = roc_auc_score(y_test, y_pred_proba)
        
        plt.plot(fpr, tpr, color='darkorange', lw=2, 
                label=f'ROC curve (AUC = {auc_score:.4f})')
        plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
        
        plt.xlim([0.0, 1.0])
        plt.ylim([0.0, 1.05])
        plt.xlabel('False Positive Rate')
        plt.ylabel('True Positive Rate')
        plt.title('Receiver Operating Characteristic (ROC) Curve')
        plt.legend(loc="lower right")
        
        # Save plot
        plot_path = os.path.join(self.results_dir, 'roc_curve.png')
        plt.savefig(plot_path, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"ROC curve saved to: {plot_path}")
    
    def plot_feature_importance(self, model, feature_columns):
        """Plot feature importance"""
        plt.figure(figsize=(12, 8))
        
        if hasattr(model, 'feature_importances_'):
            importances = model.feature_importances_
        else:
            # For XGBoost trained with xgb.train
            importances = model.get_score(importance_type='weight')
            # Convert to array format
            importance_array = np.zeros(len(feature_columns))
            for i, feature in enumerate(feature_columns):
                if f'f{i}' in importances:
                    importance_array[i] = importances[f'f{i}']
            importances = importance_array
        
        # Get top 20 features
        top_indices = np.argsort(importances)[-20:]
        top_features = [feature_columns[i] for i in top_indices]
        top_importances = importances[top_indices]
        
        plt.barh(range(len(top_features)), top_importances)
        plt.yticks(range(len(top_features)), top_features)
        plt.xlabel('Feature Importance')
        plt.title('Top 20 Feature Importances')
        
        # Save plot
        plot_path = os.path.join(self.results_dir, 'feature_importance.png')
        plt.savefig(plot_path, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Feature importance plot saved to: {plot_path}")
    
    def save_model(self, model, feature_columns, label_encoder, scaler=None):
        """Save trained model and related objects"""
        logger.info("Saving model and related objects...")
        
        # Save XGBoost model
        model_path = os.path.join(self.models_dir, 'xgboost_model.pkl')
        joblib.dump(model, model_path)
        
        # Save feature columns
        features_path = os.path.join(self.models_dir, 'feature_columns.pkl')
        joblib.dump(feature_columns, features_path)
        
        # Save label encoder
        encoder_path = os.path.join(self.models_dir, 'label_encoder.pkl')
        joblib.dump(label_encoder, encoder_path)
        
        # Save scaler if provided
        if scaler:
            scaler_path = os.path.join(self.models_dir, 'scaler.pkl')
            joblib.dump(scaler, scaler_path)
        
        logger.info(f"Model saved to: {model_path}")
        logger.info(f"Feature columns saved to: {features_path}")
        logger.info(f"Label encoder saved to: {encoder_path}")
    
    def train_and_evaluate(self, use_hyperparameter_tuning=True):
        """Complete training and evaluation pipeline"""
        logger.info("Starting model training and evaluation pipeline...")
        
        # Load data
        df = self.load_data()
        if df is None:
            return None
        
        # Extract features
        features_df = self.extract_features_from_dataset(df)
        
        # Prepare features
        X, y, feature_columns, label_encoder = self.prepare_features(features_df)
        
        # Split data
        X_train, X_val, X_test, y_train, y_val, y_test = self.split_data(X, y)
        
        # Train model
        if use_hyperparameter_tuning:
            model = self.train_tuned_model(X_train, y_train, X_val, y_val)
        else:
            model = self.train_basic_model(X_train, y_train, X_val, y_val)
        
        # Evaluate model
        evaluation_results = self.evaluate_model(model, X_test, y_test, label_encoder)
        
        # Generate visualizations
        self.plot_confusion_matrix(evaluation_results['y_test'], 
                                 evaluation_results['y_pred'], label_encoder)
        self.plot_roc_curve(evaluation_results['y_test'], 
                          evaluation_results['y_pred_proba'])
        self.plot_feature_importance(model, feature_columns)
        
        # Save model
        self.save_model(model, feature_columns, label_encoder)
        
        logger.info("Model training and evaluation completed successfully!")
        
        return {
            'model': model,
            'feature_columns': feature_columns,
            'label_encoder': label_encoder,
            'evaluation_results': evaluation_results
        }

def main():
    """Main function for training the model"""
    trainer = ModelTrainer()
    
    print("Starting XGBoost model training...")
    
    # Train model with hyperparameter tuning
    result = trainer.train_and_evaluate(use_hyperparameter_tuning=True)
    
    if result:
        print(f"\nModel training completed successfully!")
        print(f"Model performance:")
        eval_results = result['evaluation_results']
        print(f"  Accuracy: {eval_results['accuracy']:.4f}")
        print(f"  Precision: {eval_results['precision']:.4f}")
        print(f"  Recall: {eval_results['recall']:.4f}")
        print(f"  F1-Score: {eval_results['f1']:.4f}")
        print(f"  AUC-ROC: {eval_results['auc']:.4f}")
        print(f"\nModel and visualizations saved to respective directories.")
    else:
        print("Model training failed!")

if __name__ == "__main__":
    main()
