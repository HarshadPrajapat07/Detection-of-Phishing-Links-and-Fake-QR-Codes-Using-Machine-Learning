#!/usr/bin/env python3
"""
Setup script for Phishing Detection System
Automates the initial setup and data preparation process
"""

import os
import sys
import subprocess
import logging
from pathlib import Path

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class SetupManager:
    def __init__(self):
        self.project_root = Path(__file__).parent
        self.venv_path = self.project_root / "venv"
        self.requirements_file = self.project_root / "requirements.txt"
        
    def check_python_version(self):
        """Check if Python version is compatible"""
        if sys.version_info < (3, 8):
            logger.error("Python 3.8 or higher is required")
            return False
        logger.info(f"Python version: {sys.version}")
        return True
    
    def create_virtual_environment(self):
        """Create virtual environment"""
        if self.venv_path.exists():
            logger.info("Virtual environment already exists")
            return True
        
        try:
            logger.info("Creating virtual environment...")
            subprocess.run([sys.executable, "-m", "venv", str(self.venv_path)], check=True)
            logger.info("Virtual environment created successfully")
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to create virtual environment: {e}")
            return False
    
    def install_requirements(self):
        """Install required packages"""
        if not self.requirements_file.exists():
            logger.error("requirements.txt not found")
            return False
        
        try:
            # Get pip path for virtual environment
            if os.name == 'nt':  # Windows
                pip_path = self.venv_path / "Scripts" / "pip.exe"
            else:  # Unix/Linux/Mac
                pip_path = self.venv_path / "bin" / "pip"
            
            logger.info("Installing requirements...")
            subprocess.run([str(pip_path), "install", "-r", str(self.requirements_file)], check=True)
            logger.info("Requirements installed successfully")
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to install requirements: {e}")
            return False
    
    def create_directories(self):
        """Create necessary directories"""
        directories = [
            "data/raw",
            "data/processed", 
            "data/qr_codes",
            "models",
            "results",
            "static/css",
            "static/js",
            "templates",
            "notebooks"
        ]
        
        for directory in directories:
            dir_path = self.project_root / directory
            dir_path.mkdir(parents=True, exist_ok=True)
            logger.info(f"Created directory: {directory}")
    
    def run_data_collection(self):
        """Run data collection script"""
        try:
            # Get python path for virtual environment
            if os.name == 'nt':  # Windows
                python_path = self.venv_path / "Scripts" / "python.exe"
            else:  # Unix/Linux/Mac
                python_path = self.venv_path / "bin" / "python"
            
            logger.info("Running data collection...")
            subprocess.run([str(python_path), "src/data_collection.py"], check=True)
            logger.info("Data collection completed")
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Data collection failed: {e}")
            return False
    
    def run_data_preprocessing(self):
        """Run data preprocessing script"""
        try:
            # Get python path for virtual environment
            if os.name == 'nt':  # Windows
                python_path = self.venv_path / "Scripts" / "python.exe"
            else:  # Unix/Linux/Mac
                python_path = self.venv_path / "bin" / "python"
            
            logger.info("Running data preprocessing...")
            subprocess.run([str(python_path), "src/data_preprocessing.py"], check=True)
            logger.info("Data preprocessing completed")
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Data preprocessing failed: {e}")
            return False
    
    def run_model_training(self):
        """Run model training script"""
        try:
            # Get python path for virtual environment
            if os.name == 'nt':  # Windows
                python_path = self.venv_path / "Scripts" / "python.exe"
            else:  # Unix/Linux/Mac
                python_path = self.venv_path / "bin" / "python"
            
            logger.info("Training model...")
            subprocess.run([str(python_path), "src/train_model.py"], check=True)
            logger.info("Model training completed")
            return True
        except subprocess.CalledProcessError as e:
            logger.error(f"Model training failed: {e}")
            return False
    
    def setup_complete(self):
        """Display setup completion message"""
        print("\n" + "="*60)
        print("SETUP COMPLETED SUCCESSFULLY!")
        print("="*60)
        print("\nNext steps:")
        print("1. Activate virtual environment:")
        if os.name == 'nt':  # Windows
            print("   venv\\Scripts\\activate")
        else:  # Unix/Linux/Mac
            print("   source venv/bin/activate")
        print("\n2. Start the Flask application:")
        print("   python src/app.py")
        print("\n3. Open your browser and navigate to:")
        print("   http://127.0.0.1:5000")
        print("\n4. (Optional) Run UPI simulation:")
        print("   python src/upi_simulator.py")
        print("\n" + "="*60)
    
    def run_setup(self):
        """Run complete setup process"""
        logger.info("Starting setup process...")
        
        # Check Python version
        if not self.check_python_version():
            return False
        
        # Create directories
        self.create_directories()
        
        # Create virtual environment
        if not self.create_virtual_environment():
            return False
        
        # Install requirements
        if not self.install_requirements():
            return False
        
        # Run data collection
        if not self.run_data_collection():
            logger.warning("Data collection failed, continuing with setup...")
        
        # Run data preprocessing
        if not self.run_data_preprocessing():
            logger.warning("Data preprocessing failed, continuing with setup...")
        
        # Run model training
        if not self.run_model_training():
            logger.warning("Model training failed, continuing with setup...")
        
        # Setup complete
        self.setup_complete()
        return True

def main():
    """Main function"""
    setup = SetupManager()
    success = setup.run_setup()
    
    if not success:
        logger.error("Setup failed!")
        sys.exit(1)
    
    logger.info("Setup completed successfully!")

if __name__ == "__main__":
    main()
