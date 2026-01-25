#!/usr/bin/env python3
"""
Flask API for Real-Time Phishing Detection System
Provides endpoints for URL and QR code phishing detection
"""

import os
import sys
import logging
from flask import Flask, request, jsonify, render_template, send_from_directory
from flask_socketio import SocketIO, emit
import joblib
import numpy as np
import pandas as pd
from datetime import datetime
import json
import base64
import io

# Add src directory to path for imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from feature_engineering import URLFeatureExtractor
from qr_handler import QRCodeHandler

# Setup logging~
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class PhishingDetectionAPI:
    def __init__(self):
        self.app = Flask(__name__, template_folder='../templates', static_folder='../static')
        self.app.config['SECRET_KEY'] = 'phishing-detection-secret-key'
        self.socketio = SocketIO(self.app, cors_allowed_origins="*")
        
        # Load trained model and related objects
        self.model = None
        self.feature_columns = None
        self.label_encoder = None
        self.feature_extractor = URLFeatureExtractor()
        self.qr_handler = QRCodeHandler()
        
        # Statistics tracking
        self.stats = {
            'total_checks': 0,
            'phishing_detected': 0,
            'safe_detected': 0,
            'qr_codes_processed': 0,
            'start_time': datetime.now()
        }
        
        # Load model
        self.load_model()
        
        # Setup routes
        self.setup_routes()
    
    def load_model(self):
        """Load trained model and related objects"""
        try:
            models_dir = "models"
            
            # Try to load the latest enhanced model first
            import glob
            model_files = glob.glob(os.path.join(models_dir, 'xgboost_enhanced_model_*.pkl'))
            feature_files = glob.glob(os.path.join(models_dir, 'feature_names_enhanced_*.pkl'))
            
            if model_files and feature_files:
                # Get the latest enhanced model
                latest_model = max(model_files, key=os.path.getctime)
                latest_features = max(feature_files, key=os.path.getctime)
                
                self.model = joblib.load(latest_model)
                self.feature_columns = joblib.load(latest_features)
                logger.info(f"Enhanced model loaded successfully: {latest_model}")
            else:
                # Fallback to original model
                model_path = os.path.join(models_dir, 'xgboost_model.pkl')
                if os.path.exists(model_path):
                    self.model = joblib.load(model_path)
                    logger.info("Original XGBoost model loaded successfully")
                else:
                    logger.warning("No model file found. Please train the model first.")
                    return
                
                # Load feature columns
                features_path = os.path.join(models_dir, 'feature_columns.pkl')
                if os.path.exists(features_path):
                    self.feature_columns = joblib.load(features_path)
                    logger.info("Feature columns loaded successfully")
            
            # Load label encoder (if exists)
            encoder_path = os.path.join(models_dir, 'label_encoder.pkl')
            if os.path.exists(encoder_path):
                self.label_encoder = joblib.load(encoder_path)
                logger.info("Label encoder loaded successfully")
            
        except Exception as e:
            logger.error(f"Error loading model: {e}")
            self.model = None
    
    def setup_routes(self):
        """Setup Flask routes"""
        
        @self.app.route('/')
        def index():
            """Serve the main web interface"""
            return render_template('index.html')
        
        @self.app.route('/predict_url', methods=['POST'])
        def predict_url():
            """Predict if a URL is phishing or safe"""
            try:
                data = request.get_json()
                if not data or 'url' not in data:
                    return jsonify({'error': 'URL is required'}), 400
                
                url = data['url']
                
                if not self.model:
                    return jsonify({'error': 'Model not loaded'}), 500
                
                # Extract features
                features = self.feature_extractor.extract_all_features(url)
                
                # Prepare feature vector
                feature_vector = []
                for col in self.feature_columns:
                    if col in features:
                        feature_vector.append(features[col])
                    else:
                        feature_vector.append(0)
                
                feature_array = np.array(feature_vector).reshape(1, -1)
                
                # Make prediction
                if hasattr(self.model, 'predict'):
                    prediction_proba = self.model.predict_proba(feature_array)[0]
                    prediction = self.model.predict(feature_array)[0]
                else:
                    # For XGBoost models trained with xgb.train
                    import xgboost as xgb
                    dmatrix = xgb.DMatrix(feature_array)
                    prediction_proba = self.model.predict(dmatrix)[0]
                    prediction = 1 if prediction_proba > 0.5 else 0
                
                # Convert prediction to label
                if self.label_encoder:
                    predicted_label = self.label_encoder.inverse_transform([prediction])[0]
                else:
                    predicted_label = 'phishing' if prediction == 1 else 'benign'
                
                confidence = max(prediction_proba) if hasattr(prediction_proba, '__iter__') else prediction_proba
                
                # Update statistics
                self.stats['total_checks'] += 1
                if predicted_label == 'phishing':
                    self.stats['phishing_detected'] += 1
                else:
                    self.stats['safe_detected'] += 1
                
                result = {
                    'url': url,
                    'prediction': predicted_label,
                    'confidence': float(confidence),
                    'timestamp': datetime.now().isoformat()
                }
                
                # Emit real-time update
                self.socketio.emit('url_prediction', result)
                
                return jsonify(result)
                
            except Exception as e:
                logger.error(f"Error in predict_url: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/predict_qr', methods=['POST'])
        def predict_qr():
            """Predict if a QR code contains a phishing URL"""
            try:
                if 'file' not in request.files:
                    return jsonify({'error': 'No file uploaded'}), 400
                
                file = request.files['file']
                if file.filename == '':
                    return jsonify({'error': 'No file selected'}), 400
                
                # Read file data
                file_data = file.read()
                
                # Decode QR code
                qr_data = self.qr_handler.decode_qr_from_bytes(file_data)
                
                if not qr_data:
                    return jsonify({'error': 'No QR code found in image'}), 400
                
                # Check if QR data is a URL
                is_valid, message = self.qr_handler.validate_qr_data(qr_data)
                
                if not is_valid:
                    return jsonify({
                        'error': f'QR code does not contain a valid URL: {message}',
                        'qr_data': qr_data,
                        'suggestion': 'Please upload a QR code that contains a URL (e.g., https://example.com)'
                    }), 400
                
                # Predict URL
                prediction_result = self.predict_url_internal(qr_data)
                
                if 'error' in prediction_result:
                    return jsonify(prediction_result), 500
                
                # Add QR-specific information
                prediction_result['qr_data'] = qr_data
                prediction_result['qr_filename'] = file.filename
                
                # Update statistics
                self.stats['qr_codes_processed'] += 1
                
                # Emit real-time update
                self.socketio.emit('qr_prediction', prediction_result)
                
                return jsonify(prediction_result)
                
            except Exception as e:
                logger.error(f"Error in predict_qr: {e}")
                return jsonify({'error': str(e)}), 500
        
        @self.app.route('/stats', methods=['GET'])
        def get_stats():
            """Get detection statistics"""
            uptime = datetime.now() - self.stats['start_time']
            
            stats_data = {
                'total_checks': self.stats['total_checks'],
                'phishing_detected': self.stats['phishing_detected'],
                'safe_detected': self.stats['safe_detected'],
                'qr_codes_processed': self.stats['qr_codes_processed'],
                'uptime_seconds': uptime.total_seconds(),
                'uptime_formatted': str(uptime).split('.')[0],  # Remove microseconds
                'detection_rate': self.stats['phishing_detected'] / max(self.stats['total_checks'], 1)
            }
            
            return jsonify(stats_data)
        
        @self.app.route('/health', methods=['GET'])
        def health_check():
            """Health check endpoint"""
            return jsonify({
                'status': 'healthy',
                'model_loaded': self.model is not None,
                'timestamp': datetime.now().isoformat()
            })
        
        @self.socketio.on('connect')
        def handle_connect():
            """Handle client connection"""
            logger.info(f"Client connected: {request.sid}")
            emit('connected', {'message': 'Connected to phishing detection server'})
        
        @self.socketio.on('disconnect')
        def handle_disconnect():
            """Handle client disconnection"""
            logger.info(f"Client disconnected: {request.sid}")
    
    def predict_url_internal(self, url):
        """Internal method to predict URL (used by both endpoints)"""
        try:
            if not self.model:
                return {'error': 'Model not loaded'}
            
            # Extract features
            features = self.feature_extractor.extract_all_features(url)
            
            # Prepare feature vector
            feature_vector = []
            for col in self.feature_columns:
                if col in features:
                    feature_vector.append(features[col])
                else:
                    feature_vector.append(0)
            
            feature_array = np.array(feature_vector).reshape(1, -1)
            
            # Make prediction
            if hasattr(self.model, 'predict'):
                prediction_proba = self.model.predict_proba(feature_array)[0]
                prediction = self.model.predict(feature_array)[0]
            else:
                # For XGBoost models trained with xgb.train
                import xgboost as xgb
                dmatrix = xgb.DMatrix(feature_array)
                prediction_proba = self.model.predict(dmatrix)[0]
                prediction = 1 if prediction_proba > 0.5 else 0
            
            # Convert prediction to label
            if self.label_encoder:
                predicted_label = self.label_encoder.inverse_transform([prediction])[0]
            else:
                predicted_label = 'phishing' if prediction == 1 else 'benign'
            
            confidence = max(prediction_proba) if hasattr(prediction_proba, '__iter__') else prediction_proba
            
            return {
                'url': url,
                'prediction': predicted_label,
                'confidence': float(confidence),
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Error in predict_url_internal: {e}")
            return {'error': str(e)}
    
    def run(self, host='127.0.0.1', port=5000, debug=False):
        """Run the Flask application"""
        logger.info(f"Starting phishing detection API on {host}:{port}")
        
        if not self.model:
            logger.warning("Model not loaded. Please train the model first.")
            logger.info("You can train the model by running: python src/train_model.py")
        
        self.socketio.run(self.app, host=host, port=port, debug=debug)

def main():
    """Main function to run the API"""
    api = PhishingDetectionAPI()
    api.run(debug=True)

if __name__ == "__main__":
    main()
