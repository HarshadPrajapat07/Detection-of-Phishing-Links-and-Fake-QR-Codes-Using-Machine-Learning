#!/usr/bin/env python3
"""
QR Code Handler Module for Phishing Detection System
Handles QR code decoding and generation for testing purposes
"""

import cv2
import numpy as np
from pyzbar import pyzbar
import qrcode
from PIL import Image, ImageDraw, ImageFont
import os
import logging
import random
from urllib.parse import urlparse
import io
import base64

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class QRCodeHandler:
    def __init__(self, qr_codes_dir="data/qr_codes"):
        self.qr_codes_dir = qr_codes_dir
        os.makedirs(qr_codes_dir, exist_ok=True)
        
        # Sample URLs for QR generation
        self.sample_phishing_urls = [
            "http://facebook-security-verification.serveuser.com/login",
            "https://amazon-account-update.secure-login.net/verify",
            "http://paypal-verify-account.tk/update",
            "https://microsoft-security-alert.co/confirm",
            "http://google-account-suspended.info/restore",
            "https://apple-id-verification.ml/secure",
            "http://netflix-billing-update.tk/payment",
            "https://spotify-premium-renewal.co/billing",
            "http://instagram-security-check.ml/verify",
            "https://twitter-account-verification.info/confirm"
        ]
        
        self.sample_benign_urls = [
            "https://www.google.com/search?q=python",
            "https://www.facebook.com/marketplace",
            "https://www.amazon.com/products",
            "https://www.microsoft.com/en-us",
            "https://www.apple.com/support",
            "https://www.netflix.com/browse",
            "https://www.spotify.com/premium",
            "https://www.instagram.com/explore",
            "https://www.twitter.com/home",
            "https://www.linkedin.com/feed"
        ]
    
    def decode_qr_from_image(self, image_path):
        """Decode QR code from image file"""
        try:
            # Read image
            image = cv2.imread(image_path)
            if image is None:
                logger.error(f"Could not read image: {image_path}")
                return None
            
            # Decode QR codes
            qr_codes = pyzbar.decode(image)
            
            if not qr_codes:
                logger.warning(f"No QR codes found in image: {image_path}")
                return None
            
            # Extract data from first QR code
            qr_data = qr_codes[0].data.decode('utf-8')
            logger.info(f"Decoded QR data: {qr_data}")
            
            return qr_data
            
        except Exception as e:
            logger.error(f"Error decoding QR code from {image_path}: {e}")
            return None
    
    def decode_qr_from_bytes(self, image_bytes):
        """Decode QR code from image bytes"""
        try:
            # Convert bytes to numpy array
            nparr = np.frombuffer(image_bytes, np.uint8)
            image = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
            
            if image is None:
                logger.error("Could not decode image from bytes")
                return None
            
            # Try different image processing techniques
            # 1. Original image
            qr_codes = pyzbar.decode(image)
            
            if not qr_codes:
                # 2. Convert to grayscale
                gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
                qr_codes = pyzbar.decode(gray)
            
            if not qr_codes:
                # 3. Apply threshold
                _, thresh = cv2.threshold(gray, 127, 255, cv2.THRESH_BINARY)
                qr_codes = pyzbar.decode(thresh)
            
            if not qr_codes:
                # 4. Apply adaptive threshold
                adaptive_thresh = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 11, 2)
                qr_codes = pyzbar.decode(adaptive_thresh)
            
            if not qr_codes:
                logger.warning("No QR codes found in image bytes after trying multiple processing techniques")
                return None
            
            # Extract data from first QR code
            qr_data = qr_codes[0].data.decode('utf-8')
            logger.info(f"Decoded QR data: {qr_data}")
            
            return qr_data
            
        except Exception as e:
            logger.error(f"Error decoding QR code from bytes: {e}")
            return None
    
    def generate_qr_code(self, data, filename, is_phishing=False, size=300):
        """Generate QR code image"""
        try:
            # Create QR code
            qr = qrcode.QRCode(
                version=1,
                error_correction=qrcode.constants.ERROR_CORRECT_L,
                box_size=10,
                border=4,
            )
            qr.add_data(data)
            qr.make(fit=True)
            
            # Create image
            img = qr.make_image(fill_color="black", back_color="white")
            
            # Resize image
            img = img.resize((size, size), Image.Resampling.LANCZOS)
            
            # Add label
            if is_phishing:
                img = self._add_phishing_label(img)
            else:
                img = self._add_benign_label(img)
            
            # Save image
            filepath = os.path.join(self.qr_codes_dir, filename)
            img.save(filepath)
            
            logger.info(f"Generated QR code: {filepath}")
            return filepath
            
        except Exception as e:
            logger.error(f"Error generating QR code: {e}")
            return None
    
    def _add_phishing_label(self, img):
        """Add phishing label to QR code image"""
        try:
            # Create a new image with label
            label_height = 40
            new_img = Image.new('RGB', (img.width, img.height + label_height), 'white')
            new_img.paste(img, (0, 0))
            
            # Add text
            draw = ImageDraw.Draw(new_img)
            try:
                font = ImageFont.truetype("arial.ttf", 16)
            except:
                font = ImageFont.load_default()
            
            text = "PHISHING QR CODE"
            bbox = draw.textbbox((0, 0), text, font=font)
            text_width = bbox[2] - bbox[0]
            text_x = (new_img.width - text_width) // 2
            text_y = img.height + 10
            
            draw.text((text_x, text_y), text, fill='red', font=font)
            
            return new_img
            
        except Exception as e:
            logger.error(f"Error adding phishing label: {e}")
            return img
    
    def _add_benign_label(self, img):
        """Add benign label to QR code image"""
        try:
            # Create a new image with label
            label_height = 40
            new_img = Image.new('RGB', (img.width, img.height + label_height), 'white')
            new_img.paste(img, (0, 0))
            
            # Add text
            draw = ImageDraw.Draw(new_img)
            try:
                font = ImageFont.truetype("arial.ttf", 16)
            except:
                font = ImageFont.load_default()
            
            text = "SAFE QR CODE"
            bbox = draw.textbbox((0, 0), text, font=font)
            text_width = bbox[2] - bbox[0]
            text_x = (new_img.width - text_width) // 2
            text_y = img.height + 10
            
            draw.text((text_x, text_y), text, fill='green', font=font)
            
            return new_img
            
        except Exception as e:
            logger.error(f"Error adding benign label: {e}")
            return img
    
    def generate_sample_qr_codes(self, num_phishing=10, num_benign=10):
        """Generate sample QR codes for testing"""
        logger.info(f"Generating {num_phishing} phishing and {num_benign} benign QR codes...")
        
        generated_files = []
        
        # Generate phishing QR codes
        for i in range(num_phishing):
            url = random.choice(self.sample_phishing_urls)
            filename = f"phishing_qr_{i+1}.png"
            filepath = self.generate_qr_code(url, filename, is_phishing=True)
            if filepath:
                generated_files.append(filepath)
        
        # Generate benign QR codes
        for i in range(num_benign):
            url = random.choice(self.sample_benign_urls)
            filename = f"benign_qr_{i+1}.png"
            filepath = self.generate_qr_code(url, filename, is_phishing=False)
            if filepath:
                generated_files.append(filepath)
        
        logger.info(f"Generated {len(generated_files)} QR code files")
        return generated_files
    
    def validate_qr_data(self, qr_data):
        """Validate if QR code data is a URL"""
        try:
            # Clean the data
            qr_data = qr_data.strip()
            
            # Check if it's empty
            if not qr_data:
                return False, "Empty QR code data"
            
            # Check if it looks like a URL (more flexible)
            if qr_data.startswith(('http://', 'https://', 'www.', 'ftp://')):
                # Try to parse URL
                parsed = urlparse(qr_data)
                if parsed.netloc:
                    return True, "Valid URL"
                else:
                    return False, "Invalid URL format"
            elif '.' in qr_data and ' ' not in qr_data:
                # Might be a domain without protocol, try adding https://
                test_url = f"https://{qr_data}"
                parsed = urlparse(test_url)
                if parsed.netloc:
                    return True, f"Valid URL (detected as: {test_url})"
                else:
                    return False, "Not a valid URL format"
            else:
                return False, f"QR code contains: '{qr_data}' (not a URL)"
                
        except Exception as e:
            return False, f"Validation error: {e}"
    
    def extract_url_from_qr(self, image_path):
        """Extract URL from QR code image"""
        qr_data = self.decode_qr_from_image(image_path)
        
        if qr_data is None:
            return None, "No QR code found"
        
        is_valid, message = self.validate_qr_data(qr_data)
        
        if is_valid:
            return qr_data, "URL extracted successfully"
        else:
            return None, message
    
    def create_qr_dataset(self, num_samples=100):
        """Create a dataset of QR codes with labels"""
        logger.info(f"Creating QR code dataset with {num_samples} samples...")
        
        dataset = []
        
        for i in range(num_samples):
            # Randomly choose phishing or benign
            is_phishing = random.choice([True, False])
            
            if is_phishing:
                url = random.choice(self.sample_phishing_urls)
                label = 'phishing'
            else:
                url = random.choice(self.sample_benign_urls)
                label = 'benign'
            
            # Generate QR code
            filename = f"qr_sample_{i+1}.png"
            filepath = self.generate_qr_code(url, filename, is_phishing=is_phishing)
            
            if filepath:
                dataset.append({
                    'filename': filename,
                    'filepath': filepath,
                    'url': url,
                    'label': label,
                    'is_phishing': is_phishing
                })
        
        # Save dataset info
        import pandas as pd
        df = pd.DataFrame(dataset)
        dataset_path = os.path.join(self.qr_codes_dir, 'qr_dataset.csv')
        df.to_csv(dataset_path, index=False)
        
        logger.info(f"QR dataset created with {len(dataset)} samples")
        logger.info(f"Dataset info saved to: {dataset_path}")
        
        return dataset, dataset_path
    
    def test_qr_roundtrip(self, test_urls=None):
        """Test QR code generation and decoding roundtrip"""
        if test_urls is None:
            test_urls = [
                "https://www.google.com/search?q=test",
                "http://facebook-security-verification.serveuser.com/login"
            ]
        
        logger.info("Testing QR code roundtrip...")
        
        results = []
        
        for i, url in enumerate(test_urls):
            # Generate QR code
            filename = f"test_qr_{i+1}.png"
            qr_path = self.generate_qr_code(url, filename)
            
            if qr_path:
                # Decode QR code
                decoded_url = self.decode_qr_from_image(qr_path)
                
                result = {
                    'original_url': url,
                    'decoded_url': decoded_url,
                    'success': url == decoded_url,
                    'qr_file': qr_path
                }
                results.append(result)
                
                logger.info(f"Roundtrip test {i+1}: {'SUCCESS' if result['success'] else 'FAILED'}")
                if not result['success']:
                    logger.warning(f"  Original: {url}")
                    logger.warning(f"  Decoded:  {decoded_url}")
        
        success_rate = sum(1 for r in results if r['success']) / len(results) if results else 0
        logger.info(f"Roundtrip test completed. Success rate: {success_rate:.2%}")
        
        return results

def main():
    """Main function for testing QR code handler"""
    handler = QRCodeHandler()
    
    # Test QR code generation and decoding
    print("Testing QR code handler...")
    
    # Generate sample QR codes
    handler.generate_sample_qr_codes(num_phishing=5, num_benign=5)
    
    # Test roundtrip
    handler.test_qr_roundtrip()
    
    # Create QR dataset
    dataset, dataset_path = handler.create_qr_dataset(num_samples=20)
    
    print(f"QR code handler test completed!")
    print(f"Generated QR codes in: {handler.qr_codes_dir}")
    print(f"Dataset info saved to: {dataset_path}")

if __name__ == "__main__":
    main()
