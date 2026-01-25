#!/usr/bin/env python3
"""
Automated Dataset Collection for Phishing Detection System
Downloads and organizes multiple free datasets for phishing and benign URLs
"""

import os
import requests
import pandas as pd
import json
from datetime import datetime
import time
import logging
from urllib.parse import urljoin, urlparse
import zipfile
import io

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class DatasetCollector:
    def __init__(self, data_dir="data/raw"):
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        
        # Dataset URLs and sources
        self.datasets = {
            'phishing': [
                {
                    'name': 'ISCX-URL2016',
                    'url': 'https://www.unb.ca/cic/datasets/url-2016.html',
                    'description': 'Canadian Institute for Cybersecurity phishing dataset',
                    'format': 'csv'
                },
                {
                    'name': 'PhishTank',
                    'url': 'https://www.phishtank.com/api_verified_online.php',
                    'description': 'Recent verified phishing URLs',
                    'format': 'xml',
                    'api_key': None  # Free tier
                }
            ],
            'benign': [
                {
                    'name': 'Tranco-Top10K',
                    'url': 'https://tranco-list.eu/download_daily/3G0X',
                    'description': 'Top 10K legitimate websites',
                    'format': 'csv'
                },
                {
                    'name': 'Alexa-Top1M',
                    'url': 'https://s3.amazonaws.com/alexa-static/top-1m.csv.zip',
                    'description': 'Alexa top 1M websites (backup)',
                    'format': 'csv'
                }
            ]
        }
    
    def download_file(self, url, filename, max_retries=3):
        """Download file with retry mechanism"""
        for attempt in range(max_retries):
            try:
                logger.info(f"Downloading {filename} (attempt {attempt + 1})")
                response = requests.get(url, timeout=30, stream=True)
                response.raise_for_status()
                
                filepath = os.path.join(self.data_dir, filename)
                with open(filepath, 'wb') as f:
                    for chunk in response.iter_content(chunk_size=8192):
                        f.write(chunk)
                
                logger.info(f"Successfully downloaded {filename}")
                return filepath
                
            except Exception as e:
                logger.warning(f"Download attempt {attempt + 1} failed: {e}")
                if attempt < max_retries - 1:
                    time.sleep(2 ** attempt)  # Exponential backoff
                else:
                    logger.error(f"Failed to download {filename} after {max_retries} attempts")
                    return None
    
    def download_phish_tank(self):
        """Download recent phishing URLs from PhishTank"""
        try:
            logger.info("Fetching PhishTank verified phishing URLs")
            url = "https://www.phishtank.com/api_verified_online.php"
            
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            
            # Parse XML response
            from xml.etree import ElementTree as ET
            root = ET.fromstring(response.content)
            
            phishing_urls = []
            for entry in root.findall('.//entry'):
                url_elem = entry.find('url')
                if url_elem is not None:
                    phishing_urls.append({
                        'url': url_elem.text,
                        'submission_time': entry.find('submission_time').text if entry.find('submission_time') is not None else '',
                        'verified': entry.find('verified').text if entry.find('verified') is not None else 'yes'
                    })
            
            df = pd.DataFrame(phishing_urls)
            filename = 'phish_tank_urls.csv'
            filepath = os.path.join(self.data_dir, filename)
            df.to_csv(filepath, index=False)
            
            logger.info(f"Downloaded {len(phishing_urls)} URLs from PhishTank")
            return filepath
            
        except Exception as e:
            logger.error(f"Error downloading PhishTank data: {e}")
            return None
    
    def download_tranco_list(self):
        """Download Tranco top 10K websites"""
        try:
            # Tranco provides daily updated lists
            url = "https://tranco-list.eu/download_daily/3G0X"
            filename = 'tranco_top10k.csv'
            return self.download_file(url, filename)
        except Exception as e:
            logger.error(f"Error downloading Tranco list: {e}")
            return None
    
    def download_alexa_backup(self):
        """Download Alexa top 1M websites (backup)"""
        try:
            url = "https://s3.amazonaws.com/alexa-static/top-1m.csv.zip"
            filename = 'alexa_top1m.csv.zip'
            filepath = self.download_file(url, filename)
            
            if filepath:
                # Extract zip file
                with zipfile.ZipFile(filepath, 'r') as zip_ref:
                    zip_ref.extractall(self.data_dir)
                
                logger.info("Extracted Alexa top 1M dataset")
                return os.path.join(self.data_dir, 'top-1m.csv')
            
        except Exception as e:
            logger.error(f"Error downloading Alexa backup: {e}")
            return None
    
    def create_sample_phishing_dataset(self):
        """Create a sample phishing dataset with known phishing patterns"""
        logger.info("Creating sample phishing dataset")
        
        # Known phishing URL patterns
        phishing_urls = [
            "http://facebook-security-verification.serveuser.com/",
            "https://amazon-account-update.secure-login.net/",
            "http://paypal-verify-account.tk/",
            "https://microsoft-security-alert.co/",
            "http://google-account-suspended.info/",
            "https://apple-id-verification.ml/",
            "http://netflix-billing-update.tk/",
            "https://spotify-premium-renewal.co/",
            "http://instagram-security-check.ml/",
            "https://twitter-account-verification.info/",
            "http://whatsapp-verification-code.tk/",
            "https://telegram-security-alert.ml/",
            "http://discord-account-suspended.co/",
            "https://steam-guard-code-verification.info/",
            "http://ebay-payment-update.tk/",
            "https://walmart-account-security.ml/",
            "http://target-order-confirmation.co/",
            "https://bestbuy-reward-points.info/",
            "http://homedepot-credit-card.tk/",
            "https://lowes-account-verification.ml/"
        ]
        
        # Generate more phishing URLs with common patterns
        import random
        domains = ['secure-login.net', 'account-verify.tk', 'security-alert.ml', 'payment-update.co']
        services = ['facebook', 'google', 'amazon', 'paypal', 'microsoft', 'apple', 'netflix']
        
        for _ in range(1000):
            service = random.choice(services)
            domain = random.choice(domains)
            subdomain = f"{service}-{random.choice(['security', 'verification', 'update', 'billing'])}"
            url = f"http://{subdomain}.{domain}/"
            phishing_urls.append(url)
        
        df = pd.DataFrame({
            'url': phishing_urls,
            'label': 'phishing'
        })
        
        filename = 'sample_phishing_urls.csv'
        filepath = os.path.join(self.data_dir, filename)
        df.to_csv(filepath, index=False)
        
        logger.info(f"Created sample phishing dataset with {len(phishing_urls)} URLs")
        return filepath
    
    def create_sample_benign_dataset(self):
        """Create a sample benign dataset with legitimate URLs"""
        logger.info("Creating sample benign dataset")
        
        # Known legitimate URLs
        benign_urls = [
            "https://www.google.com/",
            "https://www.facebook.com/",
            "https://www.amazon.com/",
            "https://www.microsoft.com/",
            "https://www.apple.com/",
            "https://www.netflix.com/",
            "https://www.spotify.com/",
            "https://www.instagram.com/",
            "https://www.twitter.com/",
            "https://www.linkedin.com/",
            "https://www.github.com/",
            "https://www.stackoverflow.com/",
            "https://www.wikipedia.org/",
            "https://www.youtube.com/",
            "https://www.reddit.com/",
            "https://www.ebay.com/",
            "https://www.walmart.com/",
            "https://www.target.com/",
            "https://www.bestbuy.com/",
            "https://www.homedepot.com/"
        ]
        
        # Generate more legitimate URLs
        import random
        legitimate_domains = [
            'google.com', 'facebook.com', 'amazon.com', 'microsoft.com', 'apple.com',
            'netflix.com', 'spotify.com', 'instagram.com', 'twitter.com', 'linkedin.com',
            'github.com', 'stackoverflow.com', 'wikipedia.org', 'youtube.com', 'reddit.com',
            'ebay.com', 'walmart.com', 'target.com', 'bestbuy.com', 'homedepot.com',
            'cnn.com', 'bbc.com', 'nytimes.com', 'forbes.com', 'techcrunch.com',
            'medium.com', 'quora.com', 'pinterest.com', 'tumblr.com', 'flickr.com'
        ]
        
        for _ in range(2000):
            domain = random.choice(legitimate_domains)
            protocol = random.choice(['https://', 'http://'])
            path = random.choice(['/', '/about', '/contact', '/help', '/privacy', '/terms'])
            url = f"{protocol}www.{domain}{path}"
            benign_urls.append(url)
        
        df = pd.DataFrame({
            'url': benign_urls,
            'label': 'benign'
        })
        
        filename = 'sample_benign_urls.csv'
        filepath = os.path.join(self.data_dir, filename)
        df.to_csv(filepath, index=False)
        
        logger.info(f"Created sample benign dataset with {len(benign_urls)} URLs")
        return filepath
    
    def collect_all_datasets(self):
        """Download all available datasets"""
        logger.info("Starting dataset collection...")
        
        collected_files = []
        
        # Download PhishTank data
        try:
            phish_file = self.download_phish_tank()
            if phish_file:
                collected_files.append(phish_file)
        except Exception as e:
            logger.warning(f"PhishTank download failed: {e}")
        
        # Download Tranco list
        try:
            tranco_file = self.download_tranco_list()
            if tranco_file:
                collected_files.append(tranco_file)
        except Exception as e:
            logger.warning(f"Tranco download failed: {e}")
        
        # Download Alexa backup
        try:
            alexa_file = self.download_alexa_backup()
            if alexa_file:
                collected_files.append(alexa_file)
        except Exception as e:
            logger.warning(f"Alexa backup download failed: {e}")
        
        # Create sample datasets as fallback
        sample_phishing = self.create_sample_phishing_dataset()
        sample_benign = self.create_sample_benign_dataset()
        collected_files.extend([sample_phishing, sample_benign])
        
        logger.info(f"Dataset collection completed. Files collected: {len(collected_files)}")
        
        # Create summary report
        self.create_collection_report(collected_files)
        
        return collected_files
    
    def create_collection_report(self, collected_files):
        """Create a summary report of collected datasets"""
        report = {
            'collection_date': datetime.now().isoformat(),
            'total_files': len(collected_files),
            'files': []
        }
        
        for filepath in collected_files:
            if os.path.exists(filepath):
                try:
                    df = pd.read_csv(filepath)
                    file_info = {
                        'filename': os.path.basename(filepath),
                        'size_mb': os.path.getsize(filepath) / (1024 * 1024),
                        'rows': len(df),
                        'columns': list(df.columns)
                    }
                    report['files'].append(file_info)
                except Exception as e:
                    logger.warning(f"Could not read file {filepath}: {e}")
        
        # Save report
        report_path = os.path.join(self.data_dir, 'collection_report.json')
        with open(report_path, 'w') as f:
            json.dump(report, f, indent=2)
        
        logger.info(f"Collection report saved to {report_path}")

def main():
    """Main function to run dataset collection"""
    collector = DatasetCollector()
    collected_files = collector.collect_all_datasets()
    
    print(f"\nDataset collection completed!")
    print(f"Files collected: {len(collected_files)}")
    print(f"Check the 'data/raw' directory for downloaded datasets.")
    print(f"Collection report saved as 'data/raw/collection_report.json'")

if __name__ == "__main__":
    main()
