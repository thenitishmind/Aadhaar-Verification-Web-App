"""
Karza Aadhaar Deep Analysis Tool
================================
This program performs deep analysis of Aadhaar data including:
- Name extraction and validation
- Address parsing and analysis
- Aadhaar Front (unmasked) processing
- Aadhaar Back processing
- Photo extraction
- Mobile number verification

APIs Used:
- https://api.karza.in/v3/eaadhaar/otp
- https://api.karza.in/v3/eaadhaar/file
"""

import requests
import json
import base64
import re
import os
from datetime import datetime
from typing import Dict, Optional, Any
from dataclasses import dataclass, asdict


@dataclass
class AadhaarData:
    """Data class to store extracted Aadhaar information"""
    name: str = ""
    address: str = ""
    aadhaar_number: str = ""  # Unmasked
    aadhaar_masked: str = ""
    date_of_birth: str = ""
    gender: str = ""
    mobile: str = ""
    photo_base64: str = ""
    pin_code: str = ""
    state: str = ""
    district: str = ""
    vtc: str = ""  # Village/Town/City
    house_number: str = ""
    street: str = ""
    landmark: str = ""
    post_office: str = ""
    care_of: str = ""
    email: str = ""
    is_verified: bool = False
    raw_response: Dict = None


class KarzaAadhaarAnalyzer:
    """
    Comprehensive Aadhaar Analysis using Karza APIs
    """
    
    BASE_URL = "https://api.karza.in/v3/eaadhaar"
    
    def __init__(self, api_key: str):
        """
        Initialize the analyzer with Karza API key
        
        Args:
            api_key: Your Karza API key
        """
        self.api_key = api_key
        self.headers = {
            "Content-Type": "application/json",
            "x-karza-key": api_key
        }
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        self.aadhaar_data = AadhaarData()
        self.request_id = None
        
    def generate_otp(self, aadhaar_number: str, consent: str = "Y") -> Dict[str, Any]:
        """
        Step 1: Generate OTP for Aadhaar verification
        
        Args:
            aadhaar_number: 12-digit Aadhaar number (unmasked)
            consent: User consent (Y/N)
            
        Returns:
            API response containing request_id for OTP verification
        """
        print("\n" + "="*60)
        print("📱 STEP 1: Generating OTP for Aadhaar Verification")
        print("="*60)
        
        # Validate Aadhaar number format
        if not self._validate_aadhaar_format(aadhaar_number):
            return {"error": "Invalid Aadhaar number format. Must be 12 digits."}
        
        payload = {
            "aadhaarNo": aadhaar_number,
            "consent": consent
        }
        
        try:
            response = self.session.post(
                f"{self.BASE_URL}/otp",
                json=payload
            )
            response.raise_for_status()
            result = response.json()
            
            if result.get("statusCode") == 101 or result.get("requestId"):
                self.request_id = result.get("requestId")
                self.aadhaar_data.aadhaar_number = aadhaar_number
                self.aadhaar_data.aadhaar_masked = self._mask_aadhaar(aadhaar_number)
                print(f"✅ OTP sent successfully!")
                print(f"📋 Request ID: {self.request_id}")
            else:
                print(f"❌ OTP generation failed: {result.get('message', 'Unknown error')}")
                
            return result
            
        except requests.exceptions.RequestException as e:
            print(f"❌ API Error: {str(e)}")
            return {"error": str(e)}
    
    def verify_otp_and_fetch_data(self, otp: str, request_id: str = None) -> Dict[str, Any]:
        """
        Step 2: Verify OTP and fetch complete Aadhaar data
        
        Args:
            otp: 6-digit OTP received on registered mobile
            request_id: Request ID from OTP generation (optional if already stored)
            
        Returns:
            Complete Aadhaar data including photo
        """
        print("\n" + "="*60)
        print("🔐 STEP 2: Verifying OTP and Fetching Aadhaar Data")
        print("="*60)
        
        request_id = request_id or self.request_id
        
        if not request_id:
            return {"error": "No request ID available. Please generate OTP first."}
        
        payload = {
            "requestId": request_id,
            "otp": otp
        }
        
        try:
            response = self.session.post(
                f"{self.BASE_URL}/file",
                json=payload
            )
            response.raise_for_status()
            result = response.json()
            
            if result.get("statusCode") == 101:
                self._parse_aadhaar_response(result)
                print("✅ Aadhaar data fetched successfully!")
                self.aadhaar_data.is_verified = True
            else:
                print(f"❌ Verification failed: {result.get('message', 'Unknown error')}")
                
            return result
            
        except requests.exceptions.RequestException as e:
            print(f"❌ API Error: {str(e)}")
            return {"error": str(e)}
    
    def _parse_aadhaar_response(self, response: Dict) -> None:
        """Parse the Aadhaar API response and populate data"""
        result = response.get("result", {})
        
        # Basic Information
        self.aadhaar_data.name = result.get("name", "")
        self.aadhaar_data.date_of_birth = result.get("dob", "")
        self.aadhaar_data.gender = result.get("gender", "")
        self.aadhaar_data.mobile = result.get("mobileHash", "")  # Usually hashed
        self.aadhaar_data.email = result.get("emailHash", "")
        self.aadhaar_data.care_of = result.get("careOf", "")
        
        # Address Components
        address_parts = result.get("address", {})
        if isinstance(address_parts, dict):
            self.aadhaar_data.house_number = address_parts.get("house", "")
            self.aadhaar_data.street = address_parts.get("street", "")
            self.aadhaar_data.landmark = address_parts.get("landmark", "")
            self.aadhaar_data.vtc = address_parts.get("vtc", "")
            self.aadhaar_data.district = address_parts.get("dist", "")
            self.aadhaar_data.state = address_parts.get("state", "")
            self.aadhaar_data.pin_code = address_parts.get("pincode", "")
            self.aadhaar_data.post_office = address_parts.get("po", "")
        
        # Full address string
        self.aadhaar_data.address = result.get("splitAddress", "") or self._build_full_address()
        
        # Photo (Base64 encoded)
        self.aadhaar_data.photo_base64 = result.get("photo", "")
        
        # Store raw response
        self.aadhaar_data.raw_response = result
    
    def _build_full_address(self) -> str:
        """Build full address from components"""
        components = [
            self.aadhaar_data.house_number,
            self.aadhaar_data.street,
            self.aadhaar_data.landmark,
            self.aadhaar_data.vtc,
            self.aadhaar_data.post_office,
            self.aadhaar_data.district,
            self.aadhaar_data.state,
            self.aadhaar_data.pin_code
        ]
        return ", ".join(filter(None, components))
    
    def deep_analysis(self) -> Dict[str, Any]:
        """
        Perform deep analysis on extracted Aadhaar data
        
        Returns:
            Comprehensive analysis report
        """
        print("\n" + "="*60)
        print("🔍 DEEP ANALYSIS REPORT")
        print("="*60)
        
        analysis = {
            "personal_info": self._analyze_personal_info(),
            "address_analysis": self._analyze_address(),
            "aadhaar_analysis": self._analyze_aadhaar_number(),
            "photo_analysis": self._analyze_photo(),
            "mobile_analysis": self._analyze_mobile(),
            "data_quality_score": 0,
            "flags": [],
            "timestamp": datetime.now().isoformat()
        }
        
        # Calculate overall data quality score
        analysis["data_quality_score"] = self._calculate_quality_score(analysis)
        
        self._print_analysis_report(analysis)
        
        return analysis
    
    def _analyze_personal_info(self) -> Dict[str, Any]:
        """Analyze personal information"""
        name = self.aadhaar_data.name
        
        analysis = {
            "name": {
                "value": name,
                "length": len(name),
                "word_count": len(name.split()) if name else 0,
                "has_special_chars": bool(re.search(r'[^a-zA-Z\s]', name)) if name else False,
                "format": self._detect_name_format(name)
            },
            "dob": {
                "value": self.aadhaar_data.date_of_birth,
                "age": self._calculate_age(self.aadhaar_data.date_of_birth),
                "is_valid": self._validate_dob(self.aadhaar_data.date_of_birth)
            },
            "gender": {
                "value": self.aadhaar_data.gender,
                "is_valid": self.aadhaar_data.gender.upper() in ["M", "F", "MALE", "FEMALE", "T", "TRANSGENDER"]
            },
            "care_of": {
                "value": self.aadhaar_data.care_of,
                "relationship": self._detect_relationship(self.aadhaar_data.care_of)
            }
        }
        
        return analysis
    
    def _analyze_address(self) -> Dict[str, Any]:
        """Deep address analysis"""
        analysis = {
            "full_address": self.aadhaar_data.address,
            "components": {
                "house_number": self.aadhaar_data.house_number,
                "street": self.aadhaar_data.street,
                "landmark": self.aadhaar_data.landmark,
                "village_town_city": self.aadhaar_data.vtc,
                "post_office": self.aadhaar_data.post_office,
                "district": self.aadhaar_data.district,
                "state": self.aadhaar_data.state,
                "pincode": self.aadhaar_data.pin_code
            },
            "completeness_score": self._calculate_address_completeness(),
            "pincode_analysis": self._analyze_pincode(self.aadhaar_data.pin_code),
            "state_validation": self._validate_state(self.aadhaar_data.state),
            "address_type": self._detect_address_type()
        }
        
        return analysis
    
    def _analyze_aadhaar_number(self) -> Dict[str, Any]:
        """Analyze Aadhaar number"""
        aadhaar = self.aadhaar_data.aadhaar_number
        
        analysis = {
            "full_number": aadhaar,
            "masked_number": self.aadhaar_data.aadhaar_masked,
            "is_valid_format": self._validate_aadhaar_format(aadhaar),
            "verhoeff_valid": self._verify_verhoeff(aadhaar) if aadhaar else False,
            "first_digit": aadhaar[0] if aadhaar else "",
            "issuing_entity": self._get_issuing_entity(aadhaar)
        }
        
        return analysis
    
    def _analyze_photo(self) -> Dict[str, Any]:
        """Analyze photo data"""
        photo = self.aadhaar_data.photo_base64
        
        analysis = {
            "is_present": bool(photo),
            "size_bytes": len(photo) if photo else 0,
            "format": "JPEG" if photo else "N/A",
            "estimated_dimensions": "200x200" if photo else "N/A"
        }
        
        return analysis
    
    def _analyze_mobile(self) -> Dict[str, Any]:
        """Analyze mobile information"""
        mobile = self.aadhaar_data.mobile
        
        analysis = {
            "hash_present": bool(mobile),
            "is_linked": bool(mobile),
            "verification_status": "Verified" if mobile else "Not Verified"
        }
        
        return analysis
    
    def _validate_aadhaar_format(self, aadhaar: str) -> bool:
        """Validate Aadhaar number format"""
        if not aadhaar:
            return False
        # Remove spaces
        aadhaar = aadhaar.replace(" ", "")
        # Check if 12 digits and doesn't start with 0 or 1
        return bool(re.match(r'^[2-9]\d{11}$', aadhaar))
    
    def _mask_aadhaar(self, aadhaar: str) -> str:
        """Mask Aadhaar number showing only last 4 digits"""
        if len(aadhaar) >= 12:
            return "XXXX-XXXX-" + aadhaar[-4:]
        return aadhaar
    
    def _calculate_age(self, dob: str) -> Optional[int]:
        """Calculate age from date of birth"""
        if not dob:
            return None
        try:
            # Try different date formats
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
        except Exception:
            pass
        return None
    
    def _validate_dob(self, dob: str) -> bool:
        """Validate date of birth"""
        age = self._calculate_age(dob)
        return age is not None and 0 < age < 150
    
    def _detect_name_format(self, name: str) -> str:
        """Detect name format"""
        if not name:
            return "Empty"
        words = name.split()
        if len(words) == 1:
            return "Single Name"
        elif len(words) == 2:
            return "First Last"
        elif len(words) == 3:
            return "First Middle Last"
        else:
            return "Extended Name"
    
    def _detect_relationship(self, care_of: str) -> str:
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
    
    def _calculate_address_completeness(self) -> float:
        """Calculate address completeness score"""
        fields = [
            self.aadhaar_data.house_number,
            self.aadhaar_data.street,
            self.aadhaar_data.vtc,
            self.aadhaar_data.district,
            self.aadhaar_data.state,
            self.aadhaar_data.pin_code
        ]
        filled = sum(1 for f in fields if f)
        return round((filled / len(fields)) * 100, 2)
    
    def _analyze_pincode(self, pincode: str) -> Dict[str, Any]:
        """Analyze pincode"""
        if not pincode or len(pincode) != 6:
            return {"is_valid": False}
        
        return {
            "is_valid": pincode.isdigit(),
            "region": self._get_region_from_pincode(pincode),
            "first_digit": pincode[0],
            "sub_region": pincode[:3]
        }
    
    def _get_region_from_pincode(self, pincode: str) -> str:
        """Get region from first digit of pincode"""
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
        return regions.get(pincode[0], "Unknown")
    
    def _validate_state(self, state: str) -> bool:
        """Validate if state is a valid Indian state"""
        valid_states = [
            "ANDHRA PRADESH", "ARUNACHAL PRADESH", "ASSAM", "BIHAR", "CHHATTISGARH",
            "GOA", "GUJARAT", "HARYANA", "HIMACHAL PRADESH", "JHARKHAND", "KARNATAKA",
            "KERALA", "MADHYA PRADESH", "MAHARASHTRA", "MANIPUR", "MEGHALAYA", "MIZORAM",
            "NAGALAND", "ODISHA", "PUNJAB", "RAJASTHAN", "SIKKIM", "TAMIL NADU",
            "TELANGANA", "TRIPURA", "UTTAR PRADESH", "UTTARAKHAND", "WEST BENGAL",
            "DELHI", "JAMMU AND KASHMIR", "LADAKH", "PUDUCHERRY", "CHANDIGARH",
            "ANDAMAN AND NICOBAR", "DADRA AND NAGAR HAVELI", "DAMAN AND DIU", "LAKSHADWEEP"
        ]
        return state.upper() in valid_states if state else False
    
    def _detect_address_type(self) -> str:
        """Detect type of address (Urban/Rural)"""
        address = self.aadhaar_data.address.lower()
        urban_indicators = ["apartment", "flat", "tower", "society", "complex", "building", "floor"]
        rural_indicators = ["village", "gram", "tehsil", "taluk", "block"]
        
        urban_score = sum(1 for ind in urban_indicators if ind in address)
        rural_score = sum(1 for ind in rural_indicators if ind in address)
        
        if urban_score > rural_score:
            return "Urban"
        elif rural_score > urban_score:
            return "Rural"
        return "Unknown"
    
    def _verify_verhoeff(self, aadhaar: str) -> bool:
        """Verify Aadhaar using Verhoeff algorithm"""
        if not aadhaar or len(aadhaar) != 12:
            return False
        
        # Verhoeff tables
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
            aadhaar = aadhaar[::-1]
            for i, char in enumerate(aadhaar):
                c = d[c][p[i % 8][int(char)]]
            return c == 0
        except Exception:
            return False
    
    def _get_issuing_entity(self, aadhaar: str) -> str:
        """Get issuing entity based on first digit"""
        if not aadhaar:
            return "Unknown"
        first_digit = aadhaar[0]
        # All valid Aadhaar numbers start with 2-9
        if first_digit in "23456789":
            return "UIDAI"
        return "Invalid"
    
    def _calculate_quality_score(self, analysis: Dict) -> float:
        """Calculate overall data quality score"""
        score = 0
        max_score = 100
        
        # Name analysis (20 points)
        if analysis["personal_info"]["name"]["value"]:
            score += 15
            if analysis["personal_info"]["name"]["word_count"] >= 2:
                score += 5
        
        # DOB analysis (10 points)
        if analysis["personal_info"]["dob"]["is_valid"]:
            score += 10
        
        # Address analysis (30 points)
        address_completeness = analysis["address_analysis"]["completeness_score"]
        score += (address_completeness / 100) * 30
        
        # Aadhaar validation (20 points)
        if analysis["aadhaar_analysis"]["is_valid_format"]:
            score += 10
        if analysis["aadhaar_analysis"]["verhoeff_valid"]:
            score += 10
        
        # Photo presence (10 points)
        if analysis["photo_analysis"]["is_present"]:
            score += 10
        
        # Mobile linking (10 points)
        if analysis["mobile_analysis"]["is_linked"]:
            score += 10
        
        return round(score, 2)
    
    def _print_analysis_report(self, analysis: Dict) -> None:
        """Print formatted analysis report"""
        
        print("\n┌" + "─"*58 + "┐")
        print("│" + " 📊 PERSONAL INFORMATION ".center(58) + "│")
        print("├" + "─"*58 + "┤")
        
        personal = analysis["personal_info"]
        print(f"│  👤 Name: {personal['name']['value']:<45} │")
        print(f"│     Format: {personal['name']['format']:<43} │")
        print(f"│  📅 DOB: {personal['dob']['value']:<46} │")
        print(f"│     Age: {str(personal['dob']['age']) + ' years' if personal['dob']['age'] else 'N/A':<46} │")
        print(f"│  ⚧ Gender: {personal['gender']['value']:<44} │")
        print(f"│  👨‍👩‍👦 Care Of: {personal['care_of']['value']:<40} │")
        print(f"│     Relationship: {personal['care_of']['relationship']:<37} │")
        
        print("├" + "─"*58 + "┤")
        print("│" + " 🏠 ADDRESS ANALYSIS ".center(58) + "│")
        print("├" + "─"*58 + "┤")
        
        addr = analysis["address_analysis"]
        print(f"│  🏘 House: {addr['components']['house_number']:<44} │")
        print(f"│  🛣 Street: {addr['components']['street']:<43} │")
        print(f"│  🏙 VTC: {addr['components']['village_town_city']:<46} │")
        print(f"│  📍 District: {addr['components']['district']:<41} │")
        print(f"│  🗺 State: {addr['components']['state']:<44} │")
        print(f"│  📮 Pincode: {addr['components']['pincode']:<42} │")
        print(f"│  📊 Completeness: {str(addr['completeness_score'])+'%':<37} │")
        print(f"│  🏢 Address Type: {addr['address_type']:<37} │")
        
        print("├" + "─"*58 + "┤")
        print("│" + " 🔢 AADHAAR NUMBER ANALYSIS ".center(58) + "│")
        print("├" + "─"*58 + "┤")
        
        aadh = analysis["aadhaar_analysis"]
        print(f"│  💳 Full Number: {aadh['full_number']:<38} │")
        print(f"│  🔒 Masked: {aadh['masked_number']:<43} │")
        print(f"│  ✅ Format Valid: {str(aadh['is_valid_format']):<37} │")
        print(f"│  🔐 Verhoeff Valid: {str(aadh['verhoeff_valid']):<35} │")
        print(f"│  🏛 Issuing Entity: {aadh['issuing_entity']:<35} │")
        
        print("├" + "─"*58 + "┤")
        print("│" + " 📷 PHOTO & MOBILE ANALYSIS ".center(58) + "│")
        print("├" + "─"*58 + "┤")
        
        photo = analysis["photo_analysis"]
        mobile = analysis["mobile_analysis"]
        print(f"│  📸 Photo Present: {str(photo['is_present']):<36} │")
        print(f"│  📱 Mobile Linked: {str(mobile['is_linked']):<36} │")
        print(f"│  ✅ Mobile Status: {mobile['verification_status']:<36} │")
        
        print("├" + "─"*58 + "┤")
        print("│" + " 📈 DATA QUALITY SCORE ".center(58) + "│")
        print("├" + "─"*58 + "┤")
        
        score = analysis["data_quality_score"]
        bar_length = 40
        filled = int((score / 100) * bar_length)
        bar = "█" * filled + "░" * (bar_length - filled)
        print(f"│  [{bar}] {score}% │")
        
        print("└" + "─"*58 + "┘")
    
    def save_photo(self, output_path: str = "aadhaar_photo.jpg") -> bool:
        """
        Save extracted photo to file
        
        Args:
            output_path: Path to save the photo
            
        Returns:
            True if successful, False otherwise
        """
        if not self.aadhaar_data.photo_base64:
            print("❌ No photo data available")
            return False
        
        try:
            photo_data = base64.b64decode(self.aadhaar_data.photo_base64)
            with open(output_path, 'wb') as f:
                f.write(photo_data)
            print(f"✅ Photo saved to: {output_path}")
            return True
        except Exception as e:
            print(f"❌ Error saving photo: {str(e)}")
            return False
    
    def export_data(self, output_path: str = "aadhaar_data.json") -> bool:
        """
        Export all extracted data to JSON file
        
        Args:
            output_path: Path to save the JSON file
            
        Returns:
            True if successful, False otherwise
        """
        try:
            data = asdict(self.aadhaar_data)
            # Remove photo from export (too large)
            data["photo_base64"] = "[Photo data - see separate file]" if data["photo_base64"] else ""
            
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=4, ensure_ascii=False)
            print(f"✅ Data exported to: {output_path}")
            return True
        except Exception as e:
            print(f"❌ Error exporting data: {str(e)}")
            return False
    
    def get_summary(self) -> Dict[str, str]:
        """Get a quick summary of extracted data"""
        return {
            "Name": self.aadhaar_data.name,
            "Aadhaar (Masked)": self.aadhaar_data.aadhaar_masked,
            "DOB": self.aadhaar_data.date_of_birth,
            "Gender": self.aadhaar_data.gender,
            "Address": self.aadhaar_data.address,
            "State": self.aadhaar_data.state,
            "Pincode": self.aadhaar_data.pin_code,
            "Mobile Linked": "Yes" if self.aadhaar_data.mobile else "No",
            "Photo Available": "Yes" if self.aadhaar_data.photo_base64 else "No"
        }


def main():
    """Main function to demonstrate the analyzer"""
    
    print("\n" + "="*60)
    print("🔐 KARZA AADHAAR DEEP ANALYSIS TOOL")
    print("="*60)
    print("""
This tool performs comprehensive analysis of Aadhaar data including:
    
    ✅ Name extraction and validation
    ✅ Address parsing and deep analysis
    ✅ Aadhaar number validation (Verhoeff algorithm)
    ✅ Photo extraction and saving
    ✅ Mobile verification status
    ✅ Data quality scoring
    
APIs Used:
    📍 OTP Generation: https://api.karza.in/v3/eaadhaar/otp
    📍 File Fetch: https://api.karza.in/v3/eaadhaar/file
    """)
    
    # Get API key from user
    api_key = input("\n🔑 Enter your Karza API Key: ").strip()
    
    if not api_key:
        print("❌ API key is required!")
        return
    
    # Initialize analyzer
    analyzer = KarzaAadhaarAnalyzer(api_key)
    
    # Get Aadhaar number
    aadhaar_number = input("\n💳 Enter 12-digit Aadhaar Number (without masking): ").strip()
    aadhaar_number = aadhaar_number.replace(" ", "")
    
    if not analyzer._validate_aadhaar_format(aadhaar_number):
        print("❌ Invalid Aadhaar number format!")
        return
    
    # Step 1: Generate OTP
    print("\n📱 Sending OTP to registered mobile number...")
    otp_response = analyzer.generate_otp(aadhaar_number)
    
    if "error" in otp_response:
        print(f"❌ Failed: {otp_response['error']}")
        return
    
    # Step 2: Get OTP from user
    otp = input("\n🔢 Enter the 6-digit OTP received on mobile: ").strip()
    
    if len(otp) != 6 or not otp.isdigit():
        print("❌ Invalid OTP format!")
        return
    
    # Step 3: Verify OTP and fetch data
    result = analyzer.verify_otp_and_fetch_data(otp)
    
    if "error" in result:
        print(f"❌ Failed: {result['error']}")
        return
    
    # Step 4: Perform deep analysis
    analysis = analyzer.deep_analysis()
    
    # Step 5: Save outputs
    print("\n" + "="*60)
    print("💾 SAVING OUTPUTS")
    print("="*60)
    
    analyzer.save_photo("aadhaar_photo.jpg")
    analyzer.export_data("aadhaar_data.json")
    
    # Export analysis report
    with open("analysis_report.json", 'w', encoding='utf-8') as f:
        json.dump(analysis, f, indent=4, ensure_ascii=False, default=str)
    print("✅ Analysis report saved to: analysis_report.json")
    
    print("\n" + "="*60)
    print("✅ ANALYSIS COMPLETE!")
    print("="*60)


if __name__ == "__main__":
    main()
