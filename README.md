# Karza Aadhaar Deep Analysis Tool

A comprehensive Python tool for deep analysis of Aadhaar data using Karza APIs.

## 🎯 Features

This tool performs comprehensive analysis of:

| Category | Details |
|----------|---------|
| **NAME** | Extraction, format detection, validation, word count analysis |
| **ADDRESS** | Full parsing, component extraction, completeness scoring, urban/rural detection |
| **AADHAAR FRONT** | Unmasked number validation, Verhoeff algorithm verification |
| **AADHAAR BACK** | Full data extraction from e-Aadhaar |
| **PHOTOS** | Base64 photo extraction and saving to file |
| **MOBILE** | Linked mobile verification status |

## 📋 Prerequisites

- Python 3.7+
- Karza API Key (Get from [Karza](https://karza.in))
- Valid Aadhaar number with registered mobile

## 🔧 Installation

```bash
# Clone or download the project
cd karza_api

# Install dependencies
pip install -r requirements.txt
```

## 🚀 Usage

### Method 1: Run the Interactive Program

```bash
python aadhaar_analyzer.py
```

Follow the prompts:
1. Enter your Karza API Key
2. Enter the 12-digit Aadhaar number (unmasked)
3. Enter the OTP received on registered mobile
4. View the comprehensive analysis report

### Method 2: Use as a Module

```python
from aadhaar_analyzer import KarzaAadhaarAnalyzer

# Initialize with API key
analyzer = KarzaAadhaarAnalyzer("your_karza_api_key")

# Step 1: Generate OTP
response = analyzer.generate_otp("123456789012")

# Step 2: Verify OTP and fetch data
result = analyzer.verify_otp_and_fetch_data("123456")

# Step 3: Perform deep analysis
analysis = analyzer.deep_analysis()

# Save outputs
analyzer.save_photo("photo.jpg")
analyzer.export_data("data.json")

# Get quick summary
summary = analyzer.get_summary()
print(summary)
```

## 📊 Analysis Output

The tool provides:

### 1. Personal Information Analysis
- Name format detection (Single/First-Last/Extended)
- Age calculation from DOB
- Gender validation
- Relationship extraction (S/O, D/O, W/O, C/O)

### 2. Address Analysis
- Component-wise parsing (House, Street, VTC, District, State, Pincode)
- Address completeness score (0-100%)
- Pincode region detection
- Urban/Rural classification
- State validation

### 3. Aadhaar Number Analysis
- 12-digit format validation
- **Verhoeff algorithm verification** (checksums)
- Issuing entity detection

### 4. Photo Analysis
- Presence check
- Size estimation
- Format detection

### 5. Mobile Analysis
- Link status
- Verification status

### 6. Data Quality Score
- Overall score (0-100%) based on all factors

## 📁 Output Files

| File | Description |
|------|-------------|
| `aadhaar_photo.jpg` | Extracted photo from Aadhaar |
| `aadhaar_data.json` | Complete extracted data in JSON format |
| `analysis_report.json` | Full analysis report |

## 🔐 API Endpoints Used

| Endpoint | Purpose |
|----------|---------|
| `POST https://api.karza.in/v3/eaadhaar/otp` | Generate OTP for verification |
| `POST https://api.karza.in/v3/eaadhaar/file` | Fetch e-Aadhaar data after OTP verification |

## 📝 API Request/Response Examples

### OTP Generation Request
```json
{
    "aadhaarNo": "123456789012",
    "consent": "Y"
}
```

### OTP Verification Request
```json
{
    "requestId": "abc123-def456",
    "otp": "123456"
}
```

## ⚠️ Important Notes

1. **Consent Required**: User must provide consent for data access
2. **Valid Aadhaar**: Must start with 2-9 (not 0 or 1)
3. **Mobile Linked**: OTP will be sent to UIDAI-registered mobile only
4. **API Limits**: Check Karza's rate limits for your plan
5. **Data Security**: Handle Aadhaar data as per UIDAI guidelines

## 🔒 Security Best Practices

- Never log or store full Aadhaar numbers
- Use masked format (XXXX-XXXX-1234) for display
- Secure your API keys
- Follow UIDAI data handling guidelines
- Implement proper access controls

## 📜 License

This project is for educational and authorized use only. Ensure compliance with UIDAI regulations.

## 🤝 Support

For API issues, contact [Karza Support](https://karza.in/contact)
