"""
Karza Aadhaar Verification Web Application
==========================================
A Flask-based web application for Aadhaar verification and deep analysis
using Karza APIs.

APIs:
- https://api.karza.in/v3/eaadhaar/otp
- https://api.karza.in/v3/eaadhaar/file
"""

from flask import Flask, render_template, request, jsonify, session
import requests
import json
import base64
import re
import os
from datetime import datetime
from typing import Dict, Any, Optional

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Karza API Configuration
KARZA_API_KEY = os.environ.get("KARZA_API_KEY", "")  # Set your API key here or in environment
KARZA_BASE_URL = "https://api.karza.in/v3/eaadhaar"


class KarzaAadhaarService:
    """Service class for Karza Aadhaar API interactions"""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
        self.headers = {
            "Content-Type": "application/json",
            "x-karza-key": api_key
        }
    
    def generate_otp(self, aadhaar_number: str, consent: str = "Y") -> Dict[str, Any]:
        """
        Generate OTP for Aadhaar verification
        API: https://api.karza.in/v3/eaadhaar/otp
        """
        payload = {
            "aadhaarNo": aadhaar_number,
            "consent": consent
        }
        
        try:
            response = requests.post(
                f"{KARZA_BASE_URL}/otp",
                headers=self.headers,
                json=payload,
                timeout=30
            )
            return response.json()
        except requests.exceptions.RequestException as e:
            return {"error": True, "message": str(e)}
    
    def verify_otp_and_get_data(self, request_id: str, otp: str) -> Dict[str, Any]:
        """
        Verify OTP and fetch Aadhaar data
        API: https://api.karza.in/v3/eaadhaar/file
        """
        payload = {
            "requestId": request_id,
            "otp": otp
        }
        
        try:
            response = requests.post(
                f"{KARZA_BASE_URL}/file",
                headers=self.headers,
                json=payload,
                timeout=30
            )
            return response.json()
        except requests.exceptions.RequestException as e:
            return {"error": True, "message": str(e)}


class AadhaarAnalyzer:
    """Deep analysis of Aadhaar data"""
    
    @staticmethod
    def validate_aadhaar_format(aadhaar: str) -> bool:
        """Validate Aadhaar number format (12 digits, starts with 2-9)"""
        aadhaar = aadhaar.replace(" ", "").replace("-", "")
        return bool(re.match(r'^[2-9]\d{11}$', aadhaar))
    
    @staticmethod
    def mask_aadhaar(aadhaar: str) -> str:
        """Mask Aadhaar showing only last 4 digits"""
        aadhaar = aadhaar.replace(" ", "").replace("-", "")
        if len(aadhaar) >= 12:
            return f"XXXX-XXXX-{aadhaar[-4:]}"
        return aadhaar
    
    @staticmethod
    def verify_verhoeff(aadhaar: str) -> bool:
        """Verify Aadhaar using Verhoeff checksum algorithm"""
        aadhaar = aadhaar.replace(" ", "").replace("-", "")
        if not aadhaar or len(aadhaar) != 12:
            return False
        
        d = [
            [0,1,2,3,4,5,6,7,8,9],
            [1,2,3,4,0,6,7,8,9,5],
            [2,3,4,0,1,7,8,9,5,6],
            [3,4,0,1,2,8,9,5,6,7],
            [4,0,1,2,3,9,5,6,7,8],
            [5,9,8,7,6,0,4,3,2,1],
            [6,5,9,8,7,1,0,4,3,2],
            [7,6,5,9,8,2,1,0,4,3],
            [8,7,6,5,9,3,2,1,0,4],
            [9,8,7,6,5,4,3,2,1,0]
        ]
        
        p = [
            [0,1,2,3,4,5,6,7,8,9],
            [1,5,7,6,2,8,3,0,9,4],
            [5,8,0,3,7,9,6,1,4,2],
            [8,9,1,6,0,4,3,5,2,7],
            [9,4,5,3,1,2,6,8,7,0],
            [4,2,8,6,5,7,3,9,0,1],
            [2,7,9,3,8,0,6,4,1,5],
            [7,0,4,6,9,1,3,2,5,8]
        ]
        
        try:
            c = 0
            reversed_aadhaar = aadhaar[::-1]
            for i, char in enumerate(reversed_aadhaar):
                c = d[c][p[i % 8][int(char)]]
            return c == 0
        except Exception:
            return False
    
    @staticmethod
    def calculate_age(dob: str) -> Optional[int]:
        """Calculate age from date of birth"""
        if not dob:
            return None
        for fmt in ["%d-%m-%Y", "%Y-%m-%d", "%d/%m/%Y"]:
            try:
                birth_date = datetime.strptime(dob, fmt)
                today = datetime.today()
                age = today.year - birth_date.year
                if (today.month, today.day) < (birth_date.month, birth_date.day):
                    age -= 1
                return age
            except ValueError:
                continue
        return None
    
    @staticmethod
    def get_region_from_pincode(pincode: str) -> str:
        """Get region from pincode first digit"""
        regions = {
            "1": "Delhi, Haryana, HP, J&K, Punjab, Chandigarh",
            "2": "UP, Uttarakhand",
            "3": "Rajasthan, Gujarat, Daman & Diu, Dadra & Nagar Haveli",
            "4": "Maharashtra, Goa, MP, Chhattisgarh",
            "5": "AP, Telangana, Karnataka",
            "6": "Tamil Nadu, Kerala, Puducherry, Lakshadweep",
            "7": "West Bengal, Odisha, A&N Islands, Sikkim, NE States",
            "8": "Bihar, Jharkhand",
            "9": "Army Post Office / Field Post Office"
        }
        if pincode and len(pincode) >= 1:
            return regions.get(pincode[0], "Unknown")
        return "Unknown"
    
    @staticmethod
    def detect_address_type(address: str) -> str:
        """Detect if address is Urban or Rural"""
        if not address:
            return "Unknown"
        address_lower = address.lower()
        urban = ["apartment", "flat", "tower", "society", "complex", "building", "floor", "block"]
        rural = ["village", "gram", "tehsil", "taluk", "block", "grama"]
        
        urban_score = sum(1 for w in urban if w in address_lower)
        rural_score = sum(1 for w in rural if w in address_lower)
        
        if urban_score > rural_score:
            return "Urban"
        elif rural_score > urban_score:
            return "Rural"
        return "Unknown"
    
    @staticmethod
    def detect_relationship(care_of: str) -> str:
        """Detect relationship from care_of field"""
        if not care_of:
            return "Unknown"
        care_of_lower = care_of.lower()
        if "s/o" in care_of_lower or "son of" in care_of_lower:
            return "Son of"
        elif "d/o" in care_of_lower or "daughter of" in care_of_lower:
            return "Daughter of"
        elif "w/o" in care_of_lower or "wife of" in care_of_lower:
            return "Wife of"
        elif "c/o" in care_of_lower or "care of" in care_of_lower:
            return "Care of"
        return "Other"
    
    @classmethod
    def analyze(cls, aadhaar_number: str, data: Dict) -> Dict[str, Any]:
        """Perform deep analysis on Aadhaar data"""
        result = data.get("result", {})
        
        # Extract address components
        address = result.get("address", {})
        if isinstance(address, str):
            address = {"splitAddress": address}
        
        full_address = result.get("splitAddress", "") or (
            ", ".join(filter(None, [
                address.get("house", ""),
                address.get("street", ""),
                address.get("landmark", ""),
                address.get("vtc", ""),
                address.get("po", ""),
                address.get("dist", ""),
                address.get("state", ""),
                address.get("pincode", "")
            ]))
        )
        
        pincode = address.get("pincode", "") or result.get("pincode", "")
        state = address.get("state", "") or result.get("state", "")
        dob = result.get("dob", "")
        care_of = result.get("careOf", "")
        
        # Calculate scores
        address_fields = [
            address.get("house", ""),
            address.get("street", ""),
            address.get("vtc", ""),
            address.get("dist", ""),
            address.get("state", ""),
            pincode
        ]
        address_completeness = round((sum(1 for f in address_fields if f) / len(address_fields)) * 100, 2)
        
        # Quality score calculation
        quality_score = 0
        if result.get("name"):
            quality_score += 20
        if cls.calculate_age(dob):
            quality_score += 10
        quality_score += (address_completeness / 100) * 30
        if cls.validate_aadhaar_format(aadhaar_number):
            quality_score += 10
        if cls.verify_verhoeff(aadhaar_number):
            quality_score += 10
        if result.get("photo"):
            quality_score += 10
        if result.get("mobileHash"):
            quality_score += 10
        
        return {
            "personal": {
                "name": result.get("name", ""),
                "dob": dob,
                "age": cls.calculate_age(dob),
                "gender": result.get("gender", ""),
                "care_of": care_of,
                "relationship": cls.detect_relationship(care_of)
            },
            "aadhaar": {
                "number": aadhaar_number,
                "masked": cls.mask_aadhaar(aadhaar_number),
                "format_valid": cls.validate_aadhaar_format(aadhaar_number),
                "verhoeff_valid": cls.verify_verhoeff(aadhaar_number)
            },
            "address": {
                "full": full_address,
                "house": address.get("house", ""),
                "street": address.get("street", ""),
                "landmark": address.get("landmark", ""),
                "vtc": address.get("vtc", ""),
                "post_office": address.get("po", ""),
                "district": address.get("dist", ""),
                "state": state,
                "pincode": pincode,
                "region": cls.get_region_from_pincode(pincode),
                "type": cls.detect_address_type(full_address),
                "completeness": address_completeness
            },
            "photo": {
                "available": bool(result.get("photo")),
                "data": result.get("photo", "")
            },
            "mobile": {
                "linked": bool(result.get("mobileHash")),
                "hash": result.get("mobileHash", "")
            },
            "email": {
                "linked": bool(result.get("emailHash")),
                "hash": result.get("emailHash", "")
            },
            "quality_score": round(quality_score, 2),
            "timestamp": datetime.now().isoformat()
        }


# Initialize service
karza_service = KarzaAadhaarService(KARZA_API_KEY)


@app.route('/')
def index():
    """Main page"""
    return render_template('index.html')


@app.route('/api/validate-aadhaar', methods=['POST'])
def validate_aadhaar():
    """Validate Aadhaar number format"""
    data = request.json
    aadhaar = data.get('aadhaar', '').replace(" ", "").replace("-", "")
    
    is_valid = AadhaarAnalyzer.validate_aadhaar_format(aadhaar)
    verhoeff_valid = AadhaarAnalyzer.verify_verhoeff(aadhaar)
    
    return jsonify({
        "valid": is_valid,
        "verhoeff": verhoeff_valid,
        "masked": AadhaarAnalyzer.mask_aadhaar(aadhaar) if is_valid else ""
    })


@app.route('/api/generate-otp', methods=['POST'])
def generate_otp():
    """Generate OTP for Aadhaar verification"""
    data = request.json
    aadhaar = data.get('aadhaar', '').replace(" ", "").replace("-", "")
    api_key = data.get('api_key', '') or KARZA_API_KEY
    
    if not AadhaarAnalyzer.validate_aadhaar_format(aadhaar):
        return jsonify({"success": False, "message": "Invalid Aadhaar number format"})
    
    if not api_key:
        return jsonify({"success": False, "message": "API key is required"})
    
    # Update service with provided API key
    service = KarzaAadhaarService(api_key)
    result = service.generate_otp(aadhaar)
    
    if result.get("error"):
        return jsonify({"success": False, "message": result.get("message", "API Error")})
    
    if result.get("statusCode") == 101 or result.get("requestId"):
        session['request_id'] = result.get("requestId")
        session['aadhaar'] = aadhaar
        session['api_key'] = api_key
        return jsonify({
            "success": True,
            "message": "OTP sent successfully to registered mobile",
            "request_id": result.get("requestId")
        })
    else:
        return jsonify({
            "success": False,
            "message": result.get("message", result.get("error", "Failed to generate OTP"))
        })


@app.route('/api/verify-otp', methods=['POST'])
def verify_otp():
    """Verify OTP and fetch Aadhaar data"""
    data = request.json
    otp = data.get('otp', '')
    request_id = data.get('request_id', '') or session.get('request_id', '')
    api_key = session.get('api_key', '') or KARZA_API_KEY
    aadhaar = session.get('aadhaar', '')
    
    if not request_id:
        return jsonify({"success": False, "message": "No active OTP session. Please generate OTP first."})
    
    if not otp or len(otp) != 6:
        return jsonify({"success": False, "message": "Please enter a valid 6-digit OTP"})
    
    service = KarzaAadhaarService(api_key)
    result = service.verify_otp_and_get_data(request_id, otp)
    
    if result.get("error"):
        return jsonify({"success": False, "message": result.get("message", "API Error")})
    
    if result.get("statusCode") == 101:
        # Perform deep analysis
        analysis = AadhaarAnalyzer.analyze(aadhaar, result)
        
        # Clear session
        session.pop('request_id', None)
        session.pop('aadhaar', None)
        
        return jsonify({
            "success": True,
            "message": "Verification successful",
            "data": analysis
        })
    else:
        return jsonify({
            "success": False,
            "message": result.get("message", result.get("error", "Verification failed"))
        })


@app.route('/api/demo-data', methods=['GET'])
def demo_data():
    """Return demo data for testing UI"""
    demo_analysis = {
        "personal": {
            "name": "NITISH KUMAR",
            "dob": "15-08-1995",
            "age": 30,
            "gender": "Male",
            "care_of": "S/O RAJESH KUMAR",
            "relationship": "Son of"
        },
        "aadhaar": {
            "number": "234567891234",
            "masked": "XXXX-XXXX-1234",
            "format_valid": True,
            "verhoeff_valid": True
        },
        "address": {
            "full": "123, Main Street, Near Bus Stand, Sector 15, New Delhi, Delhi, 110001",
            "house": "123",
            "street": "Main Street",
            "landmark": "Near Bus Stand",
            "vtc": "Sector 15",
            "post_office": "Saket",
            "district": "New Delhi",
            "state": "Delhi",
            "pincode": "110001",
            "region": "Delhi, Haryana, HP, J&K, Punjab, Chandigarh",
            "type": "Urban",
            "completeness": 100.0
        },
        "photo": {
            "available": True,
            "data": ""
        },
        "mobile": {
            "linked": True,
            "hash": "a1b2c3d4e5f6..."
        },
        "email": {
            "linked": True,
            "hash": "x1y2z3..."
        },
        "quality_score": 95.5,
        "timestamp": datetime.now().isoformat()
    }
    return jsonify({"success": True, "data": demo_analysis})


if __name__ == '__main__':
    print("\n" + "="*60)
    print("🔐 KARZA AADHAAR VERIFICATION WEB APP")
    print("="*60)
    print("\n📍 Open in browser: http://127.0.0.1:5000")
    print("\n⚠️  Make sure to set your Karza API key!")
    print("="*60 + "\n")
    
    app.run(debug=True, host='127.0.0.1', port=5000)
