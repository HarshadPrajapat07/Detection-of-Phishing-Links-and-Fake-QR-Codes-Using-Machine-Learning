// Main JavaScript for Phishing Detection System Frontend

class PhishingDetectionApp {
    constructor() {
        this.socket = null;
        this.detectionHistory = [];
        this.init();
    }

    init() {
        this.setupSocketConnection();
        this.setupEventListeners();
        this.updateCurrentTime();
        this.loadStats();
        
        // Update time every second
        setInterval(() => this.updateCurrentTime(), 1000);
        
        // Load stats every 30 seconds
        setInterval(() => this.loadStats(), 30000);
    }

    setupSocketConnection() {
        this.socket = io();
        
        this.socket.on('connect', () => {
            this.updateConnectionStatus(true);
            this.showToast('Connected to server', 'success');
        });
        
        this.socket.on('disconnect', () => {
            this.updateConnectionStatus(false);
            this.showToast('Disconnected from server', 'error');
        });
        
        this.socket.on('url_prediction', (data) => {
            this.handleUrlPrediction(data);
        });
        
        this.socket.on('qr_prediction', (data) => {
            this.handleQrPrediction(data);
        });
        
        this.socket.on('connected', (data) => {
            console.log('Server message:', data.message);
        });
    }

    setupEventListeners() {
        // URL form submission
        document.getElementById('url-form').addEventListener('submit', (e) => {
            e.preventDefault();
            this.checkUrl();
        });
        
        // QR form submission
        document.getElementById('qr-form').addEventListener('submit', (e) => {
            e.preventDefault();
            this.checkQrCode();
        });
    }

    async checkUrl() {
        const urlInput = document.getElementById('url-input');
        const url = urlInput.value.trim();
        
        if (!url) {
            this.showToast('Please enter a URL', 'error');
            return;
        }
        
        if (!this.isValidUrl(url)) {
            this.showToast('Please enter a valid URL', 'error');
            return;
        }
        
        this.showLoading(true);
        
        try {
            const response = await fetch('/predict_url', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({ url: url })
            });
            
            const result = await response.json();
            
            if (response.ok) {
                this.displayUrlResult(result);
                this.addToHistory(result, 'url');
                this.showToast('URL checked successfully', 'success');
            } else {
                this.showToast(result.error || 'Error checking URL', 'error');
            }
        } catch (error) {
            console.error('Error:', error);
            this.showToast('Network error. Please try again.', 'error');
        } finally {
            this.showLoading(false);
        }
    }

    async checkQrCode() {
        const fileInput = document.getElementById('qr-file');
        const file = fileInput.files[0];
        
        if (!file) {
            this.showToast('Please select a QR code image', 'error');
            return;
        }
        
        this.showLoading(true);
        
        try {
            const formData = new FormData();
            formData.append('file', file);
            
            const response = await fetch('/predict_qr', {
                method: 'POST',
                body: formData
            });
            
            const result = await response.json();
            
            if (response.ok) {
                this.displayQrResult(result);
                this.addToHistory(result, 'qr');
                this.showToast('QR code checked successfully', 'success');
            } else {
                this.showToast(result.error || 'Error checking QR code', 'error');
            }
        } catch (error) {
            console.error('Error:', error);
            this.showToast('Network error. Please try again.', 'error');
        } finally {
            this.showLoading(false);
        }
    }

    displayUrlResult(result) {
        const resultDiv = document.getElementById('url-result');
        const predictionSpan = document.getElementById('url-prediction');
        const confidenceSpan = document.getElementById('url-confidence');
        const urlSpan = document.getElementById('url-checked');
        
        // Update result display
        predictionSpan.textContent = result.prediction;
        predictionSpan.className = `px-3 py-1 rounded-full text-sm font-medium ${
            result.prediction === 'phishing' 
                ? 'bg-red-100 text-red-800' 
                : 'bg-green-100 text-green-800'
        }`;
        
        confidenceSpan.textContent = `${(result.confidence * 100).toFixed(1)}%`;
        urlSpan.textContent = result.url;
        
        resultDiv.classList.remove('hidden');
        resultDiv.classList.add('slide-in');
    }

    displayQrResult(result) {
        const resultDiv = document.getElementById('qr-result');
        const predictionSpan = document.getElementById('qr-prediction');
        const confidenceSpan = document.getElementById('qr-confidence');
        const qrDataSpan = document.getElementById('qr-data');
        const filenameSpan = document.getElementById('qr-filename');
        
        // Update result display
        predictionSpan.textContent = result.prediction;
        predictionSpan.className = `px-3 py-1 rounded-full text-sm font-medium ${
            result.prediction === 'phishing' 
                ? 'bg-red-100 text-red-800' 
                : 'bg-green-100 text-green-800'
        }`;
        
        confidenceSpan.textContent = `${(result.confidence * 100).toFixed(1)}%`;
        qrDataSpan.textContent = result.qr_data;
        filenameSpan.textContent = result.qr_filename;
        
        resultDiv.classList.remove('hidden');
        resultDiv.classList.add('slide-in');
    }

    handleUrlPrediction(data) {
        this.displayUrlResult(data);
        this.addToHistory(data, 'url');
    }

    handleQrPrediction(data) {
        this.displayQrResult(data);
        this.addToHistory(data, 'qr');
    }

    addToHistory(result, type) {
        const historyItem = {
            ...result,
            type: type,
            timestamp: new Date().toLocaleString()
        };
        
        this.detectionHistory.unshift(historyItem);
        
        // Keep only last 50 items
        if (this.detectionHistory.length > 50) {
            this.detectionHistory = this.detectionHistory.slice(0, 50);
        }
        
        this.updateHistoryDisplay();
    }

    updateHistoryDisplay() {
        const historyContainer = document.getElementById('detection-history');
        
        if (this.detectionHistory.length === 0) {
            historyContainer.innerHTML = `
                <div class="text-center text-gray-500 py-8">
                    <i class="fas fa-inbox text-4xl mb-4"></i>
                    <p>No detections yet. Start checking URLs or QR codes!</p>
                </div>
            `;
            return;
        }
        
        const historyHTML = this.detectionHistory.map(item => `
            <div class="flex items-center justify-between p-4 bg-gray-50 rounded-lg border slide-in">
                <div class="flex items-center space-x-4">
                    <div class="p-2 rounded-full ${
                        item.type === 'url' ? 'bg-blue-100 text-blue-600' : 'bg-green-100 text-green-600'
                    }">
                        <i class="fas ${item.type === 'url' ? 'fa-link' : 'fa-qrcode'}"></i>
                    </div>
                    <div>
                        <div class="font-medium text-gray-900">
                            ${item.type === 'url' ? item.url : item.qr_data}
                        </div>
                        <div class="text-sm text-gray-500">${item.timestamp}</div>
                    </div>
                </div>
                <div class="flex items-center space-x-3">
                    <span class="px-3 py-1 rounded-full text-sm font-medium ${
                        item.prediction === 'phishing' 
                            ? 'bg-red-100 text-red-800' 
                            : 'bg-green-100 text-green-800'
                    }">
                        ${item.prediction}
                    </span>
                    <span class="text-sm font-medium text-gray-600">
                        ${(item.confidence * 100).toFixed(1)}%
                    </span>
                </div>
            </div>
        `).join('');
        
        historyContainer.innerHTML = historyHTML;
    }

    async loadStats() {
        try {
            const response = await fetch('/stats');
            const stats = await response.json();
            
            document.getElementById('total-checks').textContent = stats.total_checks;
            document.getElementById('phishing-detected').textContent = stats.phishing_detected;
            document.getElementById('safe-detected').textContent = stats.safe_detected;
            document.getElementById('qr-processed').textContent = stats.qr_codes_processed;
            
        } catch (error) {
            console.error('Error loading stats:', error);
        }
    }

    updateConnectionStatus(connected) {
        const statusDot = document.getElementById('connection-status');
        const statusText = document.getElementById('connection-text');
        
        if (connected) {
            statusDot.className = 'w-3 h-3 bg-green-500 rounded-full pulse-animation';
            statusText.textContent = 'Connected';
        } else {
            statusDot.className = 'w-3 h-3 bg-red-500 rounded-full';
            statusText.textContent = 'Disconnected';
        }
    }

    updateCurrentTime() {
        const now = new Date();
        const timeString = now.toLocaleTimeString();
        document.getElementById('current-time').textContent = timeString;
    }

    showLoading(show) {
        const overlay = document.getElementById('loading-overlay');
        if (show) {
            overlay.classList.remove('hidden');
            overlay.classList.add('flex');
        } else {
            overlay.classList.add('hidden');
            overlay.classList.remove('flex');
        }
    }

    showToast(message, type = 'info') {
        const toastContainer = document.getElementById('toast-container');
        
        const toast = document.createElement('div');
        toast.className = `flex items-center space-x-3 p-4 rounded-lg shadow-lg slide-in ${
            type === 'success' ? 'bg-green-100 text-green-800 border border-green-200' :
            type === 'error' ? 'bg-red-100 text-red-800 border border-red-200' :
            'bg-blue-100 text-blue-800 border border-blue-200'
        }`;
        
        toast.innerHTML = `
            <i class="fas ${
                type === 'success' ? 'fa-check-circle' :
                type === 'error' ? 'fa-exclamation-circle' :
                'fa-info-circle'
            }"></i>
            <span>${message}</span>
            <button onclick="this.parentElement.remove()" class="ml-auto text-gray-500 hover:text-gray-700">
                <i class="fas fa-times"></i>
            </button>
        `;
        
        toastContainer.appendChild(toast);
        
        // Auto remove after 5 seconds
        setTimeout(() => {
            if (toast.parentElement) {
                toast.remove();
            }
        }, 5000);
    }

    isValidUrl(string) {
        try {
            new URL(string);
            return true;
        } catch (_) {
            return false;
        }
    }
}

// Initialize the app when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    new PhishingDetectionApp();
});
