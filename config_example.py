"""
Configuration Example for Karza Aadhaar Analyzer
================================================

Replace the placeholder values with your actual credentials.
IMPORTANT: Never commit this file with real credentials to version control!
"""

# Your Karza API Key
KARZA_API_KEY = "your_karza_api_key_here"

# API Endpoints
API_ENDPOINTS = {
    "otp": "https://api.karza.in/v3/eaadhaar/otp",
    "file": "https://api.karza.in/v3/eaadhaar/file"
}

# Output paths
OUTPUT_CONFIG = {
    "photo_path": "aadhaar_photo.jpg",
    "data_path": "aadhaar_data.json",
    "report_path": "analysis_report.json"
}
