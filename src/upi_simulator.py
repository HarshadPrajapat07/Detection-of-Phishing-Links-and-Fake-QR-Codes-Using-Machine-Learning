#!/usr/bin/env python3
"""
UPI Transaction Simulator for Real-Time Phishing Detection Demo
Generates synthetic UPI transactions with URLs/QR codes for testing
"""

import os
import time
import random
import requests
import pandas as pd
import logging
from datetime import datetime, timedelta
from faker import Faker
import json

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class UPITransactionSimulator:
    def __init__(self, api_url="http://127.0.0.1:5000"):
        self.api_url = api_url
        self.fake = Faker()
        
        # UPI transaction types
        self.transaction_types = [
            'merchant_payment', 'peer_to_peer', 'bill_payment', 'recharge',
            'money_transfer', 'online_shopping', 'food_delivery', 'ride_booking'
        ]
        
        # Sample merchant names and URLs
        self.merchants = {
            'legitimate': [
                {'name': 'Amazon India', 'url': 'https://www.amazon.in'},
                {'name': 'Flipkart', 'url': 'https://www.flipkart.com'},
                {'name': 'Paytm', 'url': 'https://www.paytm.com'},
                {'name': 'Swiggy', 'url': 'https://www.swiggy.com'},
                {'name': 'Zomato', 'url': 'https://www.zomato.com'},
                {'name': 'Uber', 'url': 'https://www.uber.com/in'},
                {'name': 'Ola', 'url': 'https://www.ola.in'},
                {'name': 'Netflix', 'url': 'https://www.netflix.com'},
                {'name': 'Spotify', 'url': 'https://www.spotify.com/in'},
                {'name': 'Google Play', 'url': 'https://play.google.com'}
            ],
            'phishing': [
                {'name': 'Amazon Security Alert', 'url': 'http://amazon-security-verification.tk/login'},
                {'name': 'Flipkart Account Update', 'url': 'http://flipkart-account-update.ml/verify'},
                {'name': 'Paytm Payment Failed', 'url': 'http://paytm-payment-failed.co/retry'},
                {'name': 'Swiggy Order Confirmation', 'url': 'http://swiggy-order-confirm.tk/payment'},
                {'name': 'Zomato Premium Renewal', 'url': 'http://zomato-premium-renewal.ml/billing'},
                {'name': 'Uber Ride Cancelled', 'url': 'http://uber-ride-cancelled.co/refund'},
                {'name': 'Ola Account Suspended', 'url': 'http://ola-account-suspended.tk/restore'},
                {'name': 'Netflix Billing Issue', 'url': 'http://netflix-billing-issue.ml/update'},
                {'name': 'Spotify Premium Expired', 'url': 'http://spotify-premium-expired.co/renew'},
                {'name': 'Google Account Locked', 'url': 'http://google-account-locked.tk/unlock'}
            ]
        }
        
        # UPI IDs
        self.upi_ids = [
            'user@paytm', 'customer@phonepe', 'person@googlepay', 'buyer@bharatpe',
            'shopper@amazonpay', 'client@mobikwik', 'user@freecharge', 'member@jupiter'
        ]
        
        # Transaction amounts (in INR)
        self.amount_ranges = {
            'merchant_payment': (50, 5000),
            'peer_to_peer': (100, 10000),
            'bill_payment': (500, 2000),
            'recharge': (100, 1000),
            'money_transfer': (500, 50000),
            'online_shopping': (200, 8000),
            'food_delivery': (150, 2000),
            'ride_booking': (100, 1500)
        }
    
    def generate_transaction(self):
        """Generate a synthetic UPI transaction"""
        transaction_type = random.choice(self.transaction_types)
        
        # Randomly choose legitimate or phishing merchant
        is_phishing = random.choice([True, False])
        merchant_category = 'phishing' if is_phishing else 'legitimate'
        merchant = random.choice(self.merchants[merchant_category])
        
        # Generate transaction details
        transaction = {
            'transaction_id': f"TXN{random.randint(100000, 999999)}",
            'timestamp': datetime.now().isoformat(),
            'type': transaction_type,
            'merchant_name': merchant['name'],
            'merchant_url': merchant['url'],
            'amount': random.randint(*self.amount_ranges[transaction_type]),
            'currency': 'INR',
            'sender_upi': random.choice(self.upi_ids),
            'receiver_upi': f"{merchant['name'].lower().replace(' ', '')}@upi",
            'status': 'pending',
            'is_phishing': is_phishing,
            'description': self.generate_transaction_description(transaction_type, merchant['name'])
        }
        
        return transaction
    
    def generate_transaction_description(self, transaction_type, merchant_name):
        """Generate transaction description based on type and merchant"""
        descriptions = {
            'merchant_payment': f"Payment to {merchant_name}",
            'peer_to_peer': f"Money transfer to {self.fake.name()}",
            'bill_payment': f"Electricity bill payment - {self.fake.random_int(100000, 999999)}",
            'recharge': f"Mobile recharge - {self.fake.phone_number()}",
            'money_transfer': f"Transfer to {self.fake.name()}",
            'online_shopping': f"Purchase from {merchant_name}",
            'food_delivery': f"Food order from {merchant_name}",
            'ride_booking': f"Ride booking with {merchant_name}"
        }
        
        return descriptions.get(transaction_type, f"Transaction with {merchant_name}")
    
    def send_transaction_to_api(self, transaction):
        """Send transaction to phishing detection API"""
        try:
            # Check the merchant URL for phishing
            response = requests.post(
                f"{self.api_url}/predict_url",
                json={'url': transaction['merchant_url']},
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                transaction['detection_result'] = result['prediction']
                transaction['confidence'] = result['confidence']
                transaction['status'] = 'completed'
                
                # Log detection result
                if result['prediction'] == 'phishing':
                    logger.warning(f"PHISHING DETECTED: {transaction['merchant_url']} (Confidence: {result['confidence']:.2%})")
                else:
                    logger.info(f"SAFE: {transaction['merchant_url']} (Confidence: {result['confidence']:.2%})")
                
            else:
                logger.error(f"API request failed: {response.status_code}")
                transaction['detection_result'] = 'error'
                transaction['status'] = 'failed'
                
        except Exception as e:
            logger.error(f"Error sending transaction to API: {e}")
            transaction['detection_result'] = 'error'
            transaction['status'] = 'failed'
        
        return transaction
    
    def run_simulation(self, duration_minutes=10, interval_seconds=3):
        """Run UPI transaction simulation"""
        logger.info(f"Starting UPI transaction simulation for {duration_minutes} minutes...")
        logger.info(f"Transaction interval: {interval_seconds} seconds")
        
        start_time = datetime.now()
        end_time = start_time + timedelta(minutes=duration_minutes)
        
        transactions = []
        
        try:
            while datetime.now() < end_time:
                # Generate and process transaction
                transaction = self.generate_transaction()
                transaction = self.send_transaction_to_api(transaction)
                transactions.append(transaction)
                
                # Display transaction info
                self.display_transaction(transaction)
                
                # Wait for next transaction
                time.sleep(interval_seconds)
                
        except KeyboardInterrupt:
            logger.info("Simulation interrupted by user")
        
        # Save simulation results
        self.save_simulation_results(transactions)
        
        logger.info(f"Simulation completed. Processed {len(transactions)} transactions.")
        
        return transactions
    
    def display_transaction(self, transaction):
        """Display transaction information"""
        status_color = "🔴" if transaction.get('detection_result') == 'phishing' else "🟢"
        
        print(f"\n{status_color} Transaction #{transaction['transaction_id']}")
        print(f"   Type: {transaction['type']}")
        print(f"   Merchant: {transaction['merchant_name']}")
        print(f"   URL: {transaction['merchant_url']}")
        print(f"   Amount: ₹{transaction['amount']}")
        print(f"   Result: {transaction.get('detection_result', 'processing')}")
        
        if 'confidence' in transaction:
            print(f"   Confidence: {transaction['confidence']:.2%}")
    
    def save_simulation_results(self, transactions):
        """Save simulation results to CSV"""
        if not transactions:
            return
        
        # Create DataFrame
        df = pd.DataFrame(transactions)
        
        # Save to CSV
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"upi_simulation_{timestamp}.csv"
        filepath = os.path.join("data", "processed", filename)
        
        # Create directory if it doesn't exist
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        
        df.to_csv(filepath, index=False)
        logger.info(f"Simulation results saved to: {filepath}")
        
        # Generate summary
        self.generate_simulation_summary(df)
    
    def generate_simulation_summary(self, df):
        """Generate simulation summary statistics"""
        total_transactions = len(df)
        phishing_detected = len(df[df.get('detection_result') == 'phishing'])
        safe_detected = len(df[df.get('detection_result') == 'benign'])
        
        summary = {
            'simulation_date': datetime.now().isoformat(),
            'total_transactions': total_transactions,
            'phishing_detected': phishing_detected,
            'safe_detected': safe_detected,
            'detection_rate': phishing_detected / max(total_transactions, 1),
            'average_confidence': df['confidence'].mean() if 'confidence' in df.columns else 0,
            'transaction_types': df['type'].value_counts().to_dict(),
            'merchants': df['merchant_name'].value_counts().to_dict()
        }
        
        # Save summary
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        summary_file = f"upi_simulation_summary_{timestamp}.json"
        summary_path = os.path.join("data", "processed", summary_file)
        
        with open(summary_path, 'w') as f:
            json.dump(summary, f, indent=2)
        
        logger.info(f"Simulation summary saved to: {summary_path}")
        
        # Display summary
        print(f"\n{'='*50}")
        print(f"SIMULATION SUMMARY")
        print(f"{'='*50}")
        print(f"Total Transactions: {total_transactions}")
        print(f"Phishing Detected: {phishing_detected}")
        print(f"Safe Detected: {safe_detected}")
        print(f"Detection Rate: {summary['detection_rate']:.2%}")
        print(f"Average Confidence: {summary['average_confidence']:.2%}")
        print(f"{'='*50}")
    
    def run_batch_simulation(self, num_transactions=50):
        """Run batch simulation without real-time delays"""
        logger.info(f"Running batch simulation with {num_transactions} transactions...")
        
        transactions = []
        
        for i in range(num_transactions):
            transaction = self.generate_transaction()
            transaction = self.send_transaction_to_api(transaction)
            transactions.append(transaction)
            
            if (i + 1) % 10 == 0:
                logger.info(f"Processed {i + 1}/{num_transactions} transactions")
        
        # Save results
        self.save_simulation_results(transactions)
        
        return transactions

def main():
    """Main function to run UPI simulation"""
    import argparse
    
    parser = argparse.ArgumentParser(description='UPI Transaction Simulator')
    parser.add_argument('--mode', choices=['realtime', 'batch'], default='realtime',
                       help='Simulation mode: realtime or batch')
    parser.add_argument('--duration', type=int, default=10,
                       help='Duration in minutes for realtime mode')
    parser.add_argument('--interval', type=int, default=3,
                       help='Interval in seconds between transactions')
    parser.add_argument('--count', type=int, default=50,
                       help='Number of transactions for batch mode')
    parser.add_argument('--api-url', default='http://127.0.0.1:5000',
                       help='API URL for phishing detection')
    
    args = parser.parse_args()
    
    simulator = UPITransactionSimulator(api_url=args.api_url)
    
    if args.mode == 'realtime':
        simulator.run_simulation(
            duration_minutes=args.duration,
            interval_seconds=args.interval
        )
    else:
        simulator.run_batch_simulation(num_transactions=args.count)

if __name__ == "__main__":
    main()
