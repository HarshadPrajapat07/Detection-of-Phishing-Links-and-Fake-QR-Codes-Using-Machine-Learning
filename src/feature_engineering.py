#!/usr/bin/env python3
"""
Feature Engineering Module for Phishing Detection System
Extracts 30+ URL-based features for machine learning model training
"""

import re
import numpy as np
import pandas as pd
from urllib.parse import urlparse, parse_qs
import tldextract
import whois
import socket
from datetime import datetime
import logging
import time
import math
from collections import Counter

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class URLFeatureExtractor:
    def __init__(self):
        self.suspicious_keywords = [
            'login', 'signin', 'secure', 'update', 'verify', 'confirm',
            'account', 'billing', 'payment', 'credit', 'card', 'bank',
            'suspended', 'locked', 'expired', 'urgent', 'immediate',
            'click', 'here', 'now', 'limited', 'offer', 'free', 'win'
        ]
        
        self.suspicious_tlds = [
            'tk', 'ml', 'ga', 'cf', 'co', 'cc', 'bit.ly', 'tinyurl.com'
        ]
        
        self.trusted_domains = [
            'google.com', 'facebook.com', 'amazon.com', 'microsoft.com',
            'apple.com', 'netflix.com', 'spotify.com', 'instagram.com',
            'twitter.com', 'linkedin.com', 'github.com', 'stackoverflow.com'
        ]
    
    def extract_all_features(self, url):
        """Extract all features from a URL"""
        try:
            features = {}
            
            # Basic URL features
            features.update(self._extract_basic_features(url))
            
            # Domain features
            features.update(self._extract_domain_features(url))
            
            # Path features
            features.update(self._extract_path_features(url))
            
            # Character analysis features
            features.update(self._extract_character_features(url))
            
            # Suspicious pattern features
            features.update(self._extract_suspicious_features(url))
            
            # Statistical features
            features.update(self._extract_statistical_features(url))
            
            return features
            
        except Exception as e:
            logger.error(f"Error extracting features from {url}: {e}")
            return self._get_default_features()
    
    def _extract_basic_features(self, url):
        """Extract basic URL structure features"""
        features = {}
        
        try:
            # URL length
            features['url_length'] = len(url)
            
            # Number of dots
            features['num_dots'] = url.count('.')
            
            # Number of hyphens
            features['num_hyphens'] = url.count('-')
            
            # Number of underscores
            features['num_underscores'] = url.count('_')
            
            # Number of slashes
            features['num_slashes'] = url.count('/')
            
            # Number of question marks
            features['num_question_marks'] = url.count('?')
            
            # Number of equal signs
            features['num_equals'] = url.count('=')
            
            # Number of ampersands
            features['num_ampersands'] = url.count('&')
            
            # Number of digits
            features['num_digits'] = sum(c.isdigit() for c in url)
            
            # Number of special characters
            special_chars = "!@#$%^&*()_+-=[]{}|;':\",./<>?"
            features['num_special_chars'] = sum(c in special_chars for c in url)
            
            # Has HTTPS
            features['has_https'] = 1 if url.startswith('https://') else 0
            
            # Has HTTP
            features['has_http'] = 1 if url.startswith('http://') else 0
            
            # Has IP address
            features['has_ip'] = self._has_ip_address(url)
            
            # Has @ symbol
            features['has_at_symbol'] = 1 if '@' in url else 0
            
            # Has double slash
            features['has_double_slash'] = 1 if '//' in url else 0
            
        except Exception as e:
            logger.error(f"Error in basic features: {e}")
        
        return features
    
    def _extract_domain_features(self, url):
        """Extract domain-related features"""
        features = {}
        
        try:
            parsed_url = urlparse(url)
            domain = parsed_url.netloc
            
            # Domain length
            features['domain_length'] = len(domain)
            
            # Extract subdomain, domain, and TLD
            extracted = tldextract.extract(url)
            subdomain = extracted.subdomain
            domain_name = extracted.domain
            tld = extracted.suffix
            
            # Subdomain length
            features['subdomain_length'] = len(subdomain)
            
            # Domain name length
            features['domain_name_length'] = len(domain_name)
            
            # TLD length
            features['tld_length'] = len(tld)
            
            # Has subdomain
            features['has_subdomain'] = 1 if subdomain else 0
            
            # Number of subdomains
            features['num_subdomains'] = len(subdomain.split('.')) if subdomain else 0
            
            # Is suspicious TLD
            features['is_suspicious_tld'] = 1 if tld in self.suspicious_tlds else 0
            
            # Is trusted domain
            full_domain = f"{domain_name}.{tld}"
            features['is_trusted_domain'] = 1 if full_domain in self.trusted_domains else 0
            
            # Domain age (simplified - would need whois lookup in production)
            features['domain_age_estimated'] = self._estimate_domain_age(domain_name)
            
        except Exception as e:
            logger.error(f"Error in domain features: {e}")
        
        return features
    
    def _extract_path_features(self, url):
        """Extract path-related features"""
        features = {}
        
        try:
            parsed_url = urlparse(url)
            path = parsed_url.path
            query = parsed_url.query
            
            # Path length
            features['path_length'] = len(path)
            
            # Query length
            features['query_length'] = len(query)
            
            # Number of path segments
            features['num_path_segments'] = len([seg for seg in path.split('/') if seg])
            
            # Number of query parameters
            if query:
                features['num_query_params'] = len(parse_qs(query))
            else:
                features['num_query_params'] = 0
            
            # Has file extension
            features['has_file_extension'] = 1 if '.' in path.split('/')[-1] else 0
            
            # File extension (encoded as numeric)
            if '.' in path:
                ext = path.split('.')[-1].lower()
                # Simple encoding for common extensions
                ext_encoding = {
                    'html': 1, 'htm': 1, 'php': 2, 'asp': 3, 'jsp': 4,
                    'pdf': 5, 'doc': 6, 'docx': 7, 'txt': 8, 'xml': 9
                }
                features['file_extension'] = ext_encoding.get(ext, 0)
            else:
                features['file_extension'] = 0
            
        except Exception as e:
            logger.error(f"Error in path features: {e}")
        
        return features
    
    def _extract_character_features(self, url):
        """Extract character analysis features"""
        features = {}
        
        try:
            # Character frequency analysis
            char_counts = Counter(url.lower())
            
            # Vowel count
            vowels = 'aeiou'
            features['vowel_count'] = sum(char_counts.get(v, 0) for v in vowels)
            
            # Consonant count
            consonants = 'bcdfghjklmnpqrstvwxyz'
            features['consonant_count'] = sum(char_counts.get(c, 0) for c in consonants)
            
            # Vowel to consonant ratio
            if features['consonant_count'] > 0:
                features['vowel_consonant_ratio'] = features['vowel_count'] / features['consonant_count']
            else:
                features['vowel_consonant_ratio'] = 0
            
            # Digit to letter ratio
            # Calculate num_digits here since it's needed for this calculation
            features['num_digits'] = sum(1 for c in url if c.isdigit())
            letter_count = features['vowel_count'] + features['consonant_count']
            if letter_count > 0:
                features['digit_letter_ratio'] = features['num_digits'] / letter_count
            else:
                features['digit_letter_ratio'] = 0
            
            # Entropy calculation
            features['entropy'] = self._calculate_entropy(url)
            
            # Repeated character ratio
            features['repeated_char_ratio'] = self._calculate_repeated_char_ratio(url)
            
        except Exception as e:
            logger.error(f"Error in character features: {e}")
        
        return features
    
    def _extract_suspicious_features(self, url):
        """Extract features related to suspicious patterns"""
        features = {}
        
        try:
            url_lower = url.lower()
            
            # Suspicious keyword count
            features['suspicious_keyword_count'] = sum(1 for keyword in self.suspicious_keywords if keyword in url_lower)
            
            # Has suspicious keywords
            features['has_suspicious_keywords'] = 1 if features['suspicious_keyword_count'] > 0 else 0
            
            # Suspicious pattern detection
            features['has_port_number'] = 1 if ':' in url and any(char.isdigit() for char in url.split(':')[-1]) else 0
            
            features['has_hex_encoding'] = 1 if '%' in url else 0
            
            features['has_unicode_encoding'] = 1 if any(ord(c) > 127 for c in url) else 0
            
            # Short URL service detection
            short_url_services = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly']
            features['is_short_url'] = 1 if any(service in url_lower for service in short_url_services) else 0
            
        except Exception as e:
            logger.error(f"Error in suspicious features: {e}")
        
        return features
    
    def _extract_statistical_features(self, url):
        """Extract statistical features"""
        features = {}
        
        try:
            # Average character frequency
            char_counts = Counter(url.lower())
            if len(url) > 0:
                features['avg_char_frequency'] = np.mean(list(char_counts.values()))
            else:
                features['avg_char_frequency'] = 0
            
            # Character diversity (unique chars / total chars)
            features['char_diversity'] = len(set(url.lower())) / len(url) if len(url) > 0 else 0
            
            # URL complexity score (combination of various factors)
            complexity_score = (
                features.get('url_length', 0) * 0.1 +
                features.get('num_special_chars', 0) * 0.2 +
                features.get('num_subdomains', 0) * 0.3 +
                features.get('suspicious_keyword_count', 0) * 0.4
            )
            features['complexity_score'] = complexity_score
            
        except Exception as e:
            logger.error(f"Error in statistical features: {e}")
        
        return features
    
    def _has_ip_address(self, url):
        """Check if URL contains an IP address"""
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        return 1 if re.search(ip_pattern, url) else 0
    
    def _estimate_domain_age(self, domain_name):
        """Estimate domain age based on heuristics (simplified)"""
        # This is a simplified version - in production, you'd use whois lookup
        # For now, return a random age estimation
        return np.random.randint(1, 10)  # 1-10 years
    
    def _calculate_entropy(self, text):
        """Calculate Shannon entropy of the text"""
        if not text:
            return 0
        
        char_counts = Counter(text.lower())
        total_chars = len(text)
        
        entropy = 0
        for count in char_counts.values():
            probability = count / total_chars
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _calculate_repeated_char_ratio(self, text):
        """Calculate ratio of repeated characters"""
        if not text:
            return 0
        
        char_counts = Counter(text.lower())
        repeated_chars = sum(1 for count in char_counts.values() if count > 1)
        
        return repeated_chars / len(set(text.lower())) if len(set(text.lower())) > 0 else 0
    
    def _get_default_features(self):
        """Return default feature values when extraction fails"""
        default_features = {}
        
        # Basic features
        basic_features = [
            'url_length', 'num_dots', 'num_hyphens', 'num_underscores', 'num_slashes',
            'num_question_marks', 'num_equals', 'num_ampersands', 'num_digits',
            'num_special_chars', 'has_https', 'has_http', 'has_ip', 'has_at_symbol',
            'has_double_slash'
        ]
        
        # Domain features
        domain_features = [
            'domain_length', 'subdomain_length', 'domain_name_length', 'tld_length',
            'has_subdomain', 'num_subdomains', 'is_suspicious_tld', 'is_trusted_domain',
            'domain_age_estimated'
        ]
        
        # Path features
        path_features = [
            'path_length', 'query_length', 'num_path_segments', 'num_query_params',
            'has_file_extension'
        ]
        
        # Character features
        char_features = [
            'vowel_count', 'consonant_count', 'vowel_consonant_ratio', 'digit_letter_ratio',
            'entropy', 'repeated_char_ratio'
        ]
        
        # Suspicious features
        suspicious_features = [
            'suspicious_keyword_count', 'has_suspicious_keywords', 'has_port_number',
            'has_hex_encoding', 'has_unicode_encoding', 'is_short_url'
        ]
        
        # Statistical features
        statistical_features = [
            'avg_char_frequency', 'char_diversity', 'complexity_score'
        ]
        
        all_features = (basic_features + domain_features + path_features + 
                       char_features + suspicious_features + statistical_features)
        
        for feature in all_features:
            default_features[feature] = 0
        
        return default_features

def extract_features_from_dataset(df, max_samples=None):
    """Extract features from a dataset of URLs"""
    logger.info("Starting feature extraction from dataset...")
    
    extractor = URLFeatureExtractor()
    
    # Limit samples for testing
    if max_samples and len(df) > max_samples:
        df = df.sample(n=max_samples, random_state=42)
        logger.info(f"Limited to {max_samples} samples for feature extraction")
    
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

def main():
    """Main function for testing feature extraction"""
    # Test with sample URLs
    test_urls = [
        "https://www.google.com/search?q=test",
        "http://facebook-security-verification.serveuser.com/login",
        "https://amazon.com/products/laptop",
        "http://paypal-verify-account.tk/update"
    ]
    
    extractor = URLFeatureExtractor()
    
    for url in test_urls:
        print(f"\nURL: {url}")
        features = extractor.extract_all_features(url)
        print(f"Features extracted: {len(features)}")
        for key, value in features.items():
            print(f"  {key}: {value}")

if __name__ == "__main__":
    main()
