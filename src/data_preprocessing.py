#!/usr/bin/env python3
"""
Data Preprocessing Pipeline for Phishing Detection System
Merges, cleans, balances, and splits datasets for model training
"""

import os
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from imblearn.over_sampling import SMOTE
import logging
import json
from datetime import datetime
import re

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class DataPreprocessor:
    def __init__(self, raw_data_dir="data/raw", processed_data_dir="data/processed"):
        self.raw_data_dir = raw_data_dir
        self.processed_data_dir = processed_data_dir
        os.makedirs(processed_data_dir, exist_ok=True)
        
    def load_datasets(self):
        """Load all CSV files from raw data directory"""
        logger.info("Loading datasets from raw directory...")
        
        datasets = []
        
        for filename in os.listdir(self.raw_data_dir):
            if filename.endswith('.csv'):
                filepath = os.path.join(self.raw_data_dir, filename)
                try:
                    df = pd.read_csv(filepath)
                    logger.info(f"Loaded {filename}: {len(df)} rows")
                    datasets.append((filename, df))
                except Exception as e:
                    logger.error(f"Error loading {filename}: {e}")
        
        return datasets
    
    def standardize_columns(self, df, filename):
        """Standardize column names across different datasets"""
        logger.info(f"Standardizing columns for {filename}")
        
        # Common column name mappings
        column_mappings = {
            'URL': 'url',
            'url': 'url',
            'website': 'url',
            'domain': 'url',
            'link': 'url',
            'Label': 'label',
            'label': 'label',
            'class': 'label',
            'type': 'label',
            'category': 'label',
            'phishing': 'label',
            'malicious': 'label',
            'benign': 'label'
        }
        
        # Rename columns
        df_renamed = df.copy()
        for old_col, new_col in column_mappings.items():
            if old_col in df_renamed.columns:
                df_renamed = df_renamed.rename(columns={old_col: new_col})
        
        # If no 'label' column found, try to infer from filename or other columns
        if 'label' not in df_renamed.columns:
            if 'phishing' in filename.lower() or 'malicious' in filename.lower():
                df_renamed['label'] = 'phishing'
            elif 'benign' in filename.lower() or 'legitimate' in filename.lower():
                df_renamed['label'] = 'benign'
            elif 'tranco' in filename.lower() or 'alexa' in filename.lower():
                df_renamed['label'] = 'benign'
            else:
                logger.warning(f"Could not infer label for {filename}, skipping")
                return None
        
        # Ensure we have both url and label columns
        if 'url' not in df_renamed.columns or 'label' not in df_renamed.columns:
            logger.warning(f"Missing required columns in {filename}")
            return None
        
        # Select only url and label columns
        df_standardized = df_renamed[['url', 'label']].copy()
        
        return df_standardized
    
    def clean_urls(self, df):
        """Clean and validate URLs"""
        logger.info("Cleaning URLs...")
        
        original_count = len(df)
        
        # Remove rows with missing URLs
        df_clean = df.dropna(subset=['url']).copy()
        
        # Remove empty strings
        df_clean = df_clean[df_clean['url'].str.strip() != ''].copy()
        
        # Basic URL validation - must contain http or https
        url_pattern = r'^https?://.+'
        df_clean = df_clean[df_clean['url'].str.match(url_pattern, na=False)].copy()
        
        # Remove duplicates
        df_clean = df_clean.drop_duplicates(subset=['url']).copy()
        
        # Convert URLs to lowercase for consistency
        df_clean['url'] = df_clean['url'].str.lower()
        
        cleaned_count = len(df_clean)
        logger.info(f"URL cleaning: {original_count} -> {cleaned_count} ({original_count - cleaned_count} removed)")
        
        return df_clean
    
    def standardize_labels(self, df):
        """Standardize label values"""
        logger.info("Standardizing labels...")
        
        df_labeled = df.copy()
        
        # Map various label formats to binary classification
        label_mapping = {
            'phishing': 'phishing',
            'malicious': 'phishing',
            'bad': 'phishing',
            '1': 'phishing',
            'benign': 'benign',
            'legitimate': 'benign',
            'good': 'benign',
            '0': 'benign',
            'safe': 'benign'
        }
        
        # Apply label mapping
        df_labeled['label'] = df_labeled['label'].str.lower().map(label_mapping)
        
        # Remove rows with unmapped labels
        df_labeled = df_labeled.dropna(subset=['label']).copy()
        
        # Count labels
        label_counts = df_labeled['label'].value_counts()
        logger.info(f"Label distribution: {dict(label_counts)}")
        
        return df_labeled
    
    def balance_dataset(self, df, target_size=25000):
        """Balance the dataset to have equal phishing and benign samples"""
        logger.info(f"Balancing dataset to {target_size} samples per class...")
        
        # Get class counts
        phishing_df = df[df['label'] == 'phishing'].copy()
        benign_df = df[df['label'] == 'benign'].copy()
        
        logger.info(f"Original distribution - Phishing: {len(phishing_df)}, Benign: {len(benign_df)}")
        
        # Sample equal amounts from each class
        min_samples = min(len(phishing_df), len(benign_df), target_size)
        
        if len(phishing_df) > min_samples:
            phishing_df = phishing_df.sample(n=min_samples, random_state=42)
        if len(benign_df) > min_samples:
            benign_df = benign_df.sample(n=min_samples, random_state=42)
        
        # Combine balanced datasets
        balanced_df = pd.concat([phishing_df, benign_df], ignore_index=True)
        
        # Shuffle the combined dataset
        balanced_df = balanced_df.sample(frac=1, random_state=42).reset_index(drop=True)
        
        logger.info(f"Balanced dataset: {len(balanced_df)} samples ({len(phishing_df)} phishing, {len(benign_df)} benign)")
        
        return balanced_df
    
    def split_dataset(self, df, test_size=0.15, val_size=0.15):
        """Split dataset into train, validation, and test sets"""
        logger.info("Splitting dataset into train/validation/test sets...")
        
        # First split: separate test set
        train_val_df, test_df = train_test_split(
            df, test_size=test_size, random_state=42, stratify=df['label']
        )
        
        # Second split: separate train and validation sets
        val_size_adjusted = val_size / (1 - test_size)  # Adjust for remaining data
        train_df, val_df = train_test_split(
            train_val_df, test_size=val_size_adjusted, random_state=42, stratify=train_val_df['label']
        )
        
        logger.info(f"Dataset split:")
        logger.info(f"  Train: {len(train_df)} samples")
        logger.info(f"  Validation: {len(val_df)} samples")
        logger.info(f"  Test: {len(test_df)} samples")
        
        return train_df, val_df, test_df
    
    def save_processed_datasets(self, train_df, val_df, test_df):
        """Save processed datasets to files"""
        logger.info("Saving processed datasets...")
        
        # Save individual splits
        train_path = os.path.join(self.processed_data_dir, 'train_dataset.csv')
        val_path = os.path.join(self.processed_data_dir, 'val_dataset.csv')
        test_path = os.path.join(self.processed_data_dir, 'test_dataset.csv')
        
        train_df.to_csv(train_path, index=False)
        val_df.to_csv(val_path, index=False)
        test_df.to_csv(test_path, index=False)
        
        # Save combined dataset
        combined_df = pd.concat([train_df, val_df, test_df], ignore_index=True)
        combined_path = os.path.join(self.processed_data_dir, 'merged_dataset.csv')
        combined_df.to_csv(combined_path, index=False)
        
        logger.info(f"Processed datasets saved to {self.processed_data_dir}")
        
        return combined_path
    
    def create_preprocessing_report(self, original_count, final_count, splits):
        """Create a preprocessing report"""
        report = {
            'preprocessing_date': datetime.now().isoformat(),
            'original_samples': original_count,
            'final_samples': final_count,
            'samples_removed': original_count - final_count,
            'removal_rate': (original_count - final_count) / original_count if original_count > 0 else 0,
            'splits': {
                'train': len(splits[0]),
                'validation': len(splits[1]),
                'test': len(splits[2])
            },
            'class_distribution': {
                'train': splits[0]['label'].value_counts().to_dict(),
                'validation': splits[1]['label'].value_counts().to_dict(),
                'test': splits[2]['label'].value_counts().to_dict()
            }
        }
        
        report_path = os.path.join(self.processed_data_dir, 'preprocessing_report.json')
        with open(report_path, 'w') as f:
            json.dump(report, f, indent=2)
        
        logger.info(f"Preprocessing report saved to {report_path}")
    
    def process_all_datasets(self):
        """Complete preprocessing pipeline"""
        logger.info("Starting data preprocessing pipeline...")
        
        # Load all datasets
        datasets = self.load_datasets()
        
        if not datasets:
            logger.error("No datasets found in raw directory")
            return None
        
        # Standardize and combine all datasets
        combined_dfs = []
        original_total = 0
        
        for filename, df in datasets:
            original_total += len(df)
            standardized_df = self.standardize_columns(df, filename)
            if standardized_df is not None:
                combined_dfs.append(standardized_df)
        
        if not combined_dfs:
            logger.error("No valid datasets found after standardization")
            return None
        
        # Combine all datasets
        combined_df = pd.concat(combined_dfs, ignore_index=True)
        logger.info(f"Combined {len(combined_dfs)} datasets: {len(combined_df)} total samples")
        
        # Clean URLs
        cleaned_df = self.clean_urls(combined_df)
        
        # Standardize labels
        labeled_df = self.standardize_labels(cleaned_df)
        
        # Balance dataset
        balanced_df = self.balance_dataset(labeled_df)
        
        # Split dataset
        train_df, val_df, test_df = self.split_dataset(balanced_df)
        
        # Save processed datasets
        combined_path = self.save_processed_datasets(train_df, val_df, test_df)
        
        # Create preprocessing report
        self.create_preprocessing_report(original_total, len(balanced_df), (train_df, val_df, test_df))
        
        logger.info("Data preprocessing completed successfully!")
        
        return {
            'train': train_df,
            'validation': val_df,
            'test': test_df,
            'combined_path': combined_path
        }

def main():
    """Main function to run data preprocessing"""
    preprocessor = DataPreprocessor()
    result = preprocessor.process_all_datasets()
    
    if result:
        print(f"\nData preprocessing completed successfully!")
        print(f"Train set: {len(result['train'])} samples")
        print(f"Validation set: {len(result['validation'])} samples")
        print(f"Test set: {len(result['test'])} samples")
        print(f"Combined dataset saved to: {result['combined_path']}")
    else:
        print("Data preprocessing failed!")

if __name__ == "__main__":
    main()
