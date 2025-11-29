/**
 * Karza Aadhaar Verification Web App
 * JavaScript Controller
 */

document.addEventListener('DOMContentLoaded', function() {
    // Elements
    const apiKeyInput = document.getElementById('api-key');
    const aadhaarInput = document.getElementById('aadhaar-input');
    const consentCheck = document.getElementById('consent-check');
    const generateOtpBtn = document.getElementById('generate-otp-btn');
    const verifyOtpBtn = document.getElementById('verify-otp-btn');
    const backBtn = document.getElementById('back-btn');
    const resendBtn = document.getElementById('resend-btn');
    const newVerificationBtn = document.getElementById('new-verification-btn');
    const downloadBtn = document.getElementById('download-btn');
    const otpDigits = document.querySelectorAll('.otp-digit');
    const otpInput = document.getElementById('otp-input');
    
    // Sections
    const step1 = document.getElementById('step-1');
    const step2 = document.getElementById('step-2');
    const step3 = document.getElementById('step-3');
    
    // State
    let countdownInterval = null;
    let analysisData = null;
    
    // ===== Aadhaar Input Formatting =====
    aadhaarInput.addEventListener('input', function(e) {
        let value = e.target.value.replace(/\D/g, '');
        
        // Format with spaces: XXXX XXXX XXXX
        if (value.length > 8) {
            value = value.slice(0, 4) + ' ' + value.slice(4, 8) + ' ' + value.slice(8, 12);
        } else if (value.length > 4) {
            value = value.slice(0, 4) + ' ' + value.slice(4, 8);
        }
        
        e.target.value = value;
        
        // Validate on input
        const rawAadhaar = value.replace(/\s/g, '');
        if (rawAadhaar.length === 12) {
            validateAadhaar(rawAadhaar);
        } else {
            clearValidation();
        }
        
        updateGenerateButton();
    });
    
    // Handle Enter key on Aadhaar input
    aadhaarInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            e.preventDefault();
            if (!generateOtpBtn.disabled) {
                generateOtpBtn.click();
            }
        }
    });
    
    // ===== Validate Aadhaar =====
    async function validateAadhaar(aadhaar) {
        try {
            const response = await fetch('/api/validate-aadhaar', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ aadhaar: aadhaar })
            });
            
            const data = await response.json();
            
            const formatStatus = document.getElementById('format-status');
            const verhoeffStatus = document.getElementById('verhoeff-status');
            
            if (data.valid) {
                formatStatus.innerHTML = '<i class="fas fa-check-circle"></i> Format Valid';
                formatStatus.className = 'valid';
                aadhaarInput.classList.add('valid');
                aadhaarInput.classList.remove('invalid');
            } else {
                formatStatus.innerHTML = '<i class="fas fa-times-circle"></i> Invalid Format';
                formatStatus.className = 'invalid';
                aadhaarInput.classList.add('invalid');
                aadhaarInput.classList.remove('valid');
            }
            
            if (data.verhoeff) {
                verhoeffStatus.innerHTML = '<i class="fas fa-check-circle"></i> Verhoeff Valid';
                verhoeffStatus.className = 'valid';
            } else {
                verhoeffStatus.innerHTML = '<i class="fas fa-times-circle"></i> Verhoeff Invalid';
                verhoeffStatus.className = 'invalid';
            }
            
        } catch (error) {
            console.error('Validation error:', error);
        }
    }
    
    function clearValidation() {
        document.getElementById('format-status').innerHTML = '';
        document.getElementById('verhoeff-status').innerHTML = '';
        aadhaarInput.classList.remove('valid', 'invalid');
    }
    
    // ===== Update Generate Button =====
    function updateGenerateButton() {
        const aadhaar = aadhaarInput.value.replace(/\s/g, '');
        const hasApiKey = apiKeyInput.value.trim().length > 0;
        const hasValidAadhaar = aadhaar.length === 12;
        const hasConsent = consentCheck.checked;
        
        generateOtpBtn.disabled = !(hasApiKey && hasValidAadhaar && hasConsent);
    }
    
    apiKeyInput.addEventListener('input', updateGenerateButton);
    consentCheck.addEventListener('change', updateGenerateButton);
    
    // ===== Generate OTP =====
    generateOtpBtn.addEventListener('click', async function() {
        const apiKey = apiKeyInput.value.trim();
        const aadhaar = aadhaarInput.value.replace(/\s/g, '');
        
        if (!apiKey || aadhaar.length !== 12) {
            showToast('Please fill all required fields', 'error');
            return;
        }
        
        showLoading('Sending OTP to registered mobile...');
        
        try {
            const response = await fetch('/api/generate-otp', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    aadhaar: aadhaar,
                    api_key: apiKey
                })
            });
            
            const data = await response.json();
            hideLoading();
            
            if (data.success) {
                showToast('OTP sent successfully!', 'success');
                goToStep(2);
                startCountdown();
            } else {
                showToast(data.message || 'Failed to send OTP', 'error');
            }
            
        } catch (error) {
            hideLoading();
            showToast('Network error. Please try again.', 'error');
            console.error('Error:', error);
        }
    });
    
    // ===== OTP Input Handling =====
    otpDigits.forEach((digit, index) => {
        digit.addEventListener('input', function(e) {
            const value = e.target.value.replace(/\D/g, '');
            e.target.value = value.slice(-1);
            
            // Move to next input
            if (value && index < otpDigits.length - 1) {
                otpDigits[index + 1].focus();
            }
            
            updateOtpValue();
        });
        
        digit.addEventListener('keydown', function(e) {
            // Move to previous on backspace
            if (e.key === 'Backspace' && !e.target.value && index > 0) {
                otpDigits[index - 1].focus();
            }
            
            // Submit on Enter if complete
            if (e.key === 'Enter') {
                const otp = getOtpValue();
                if (otp.length === 6) {
                    verifyOtpBtn.click();
                }
            }
        });
        
        // Paste handling
        digit.addEventListener('paste', function(e) {
            e.preventDefault();
            const pastedData = e.clipboardData.getData('text').replace(/\D/g, '').slice(0, 6);
            
            pastedData.split('').forEach((char, i) => {
                if (otpDigits[i]) {
                    otpDigits[i].value = char;
                }
            });
            
            if (pastedData.length > 0) {
                const focusIndex = Math.min(pastedData.length, 5);
                otpDigits[focusIndex].focus();
            }
            
            updateOtpValue();
        });
    });
    
    function getOtpValue() {
        return Array.from(otpDigits).map(d => d.value).join('');
    }
    
    function updateOtpValue() {
        const otp = getOtpValue();
        otpInput.value = otp;
        verifyOtpBtn.disabled = otp.length !== 6;
    }
    
    // ===== Verify OTP =====
    verifyOtpBtn.addEventListener('click', async function() {
        const otp = getOtpValue();
        
        if (otp.length !== 6) {
            showToast('Please enter complete OTP', 'error');
            return;
        }
        
        showLoading('Verifying OTP and fetching data...');
        
        try {
            const response = await fetch('/api/verify-otp', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ otp: otp })
            });
            
            const data = await response.json();
            hideLoading();
            
            if (data.success) {
                analysisData = data.data;
                showToast('Verification successful!', 'success');
                displayResults(data.data);
                goToStep(3);
            } else {
                showToast(data.message || 'Verification failed', 'error');
            }
            
        } catch (error) {
            hideLoading();
            showToast('Network error. Please try again.', 'error');
            console.error('Error:', error);
        }
    });
    
    // ===== Display Results =====
    function displayResults(data) {
        // Quality Score
        const score = data.quality_score || 0;
        document.getElementById('quality-score').textContent = Math.round(score);
        
        const scoreCircle = document.getElementById('score-circle');
        const circumference = 2 * Math.PI * 45;
        const offset = circumference - (score / 100) * circumference;
        setTimeout(() => {
            scoreCircle.style.strokeDashoffset = offset;
        }, 100);
        
        // Personal Info
        document.getElementById('result-name').textContent = data.personal?.name || '-';
        document.getElementById('result-dob').textContent = data.personal?.dob || '-';
        document.getElementById('result-age').textContent = data.personal?.age ? `${data.personal.age} years` : '-';
        document.getElementById('result-gender').textContent = data.personal?.gender || '-';
        document.getElementById('result-careof').textContent = data.personal?.care_of || '-';
        document.getElementById('result-relationship').textContent = data.personal?.relationship || '-';
        
        // Photo
        if (data.photo?.available && data.photo?.data) {
            const photoContainer = document.getElementById('photo-container');
            photoContainer.innerHTML = `<img src="data:image/jpeg;base64,${data.photo.data}" alt="Photo">`;
        }
        
        // Aadhaar
        document.getElementById('result-aadhaar-masked').textContent = data.aadhaar?.masked || 'XXXX-XXXX-XXXX';
        document.getElementById('result-aadhaar-full').textContent = `Full: ${data.aadhaar?.number || 'Hidden'}`;
        
        const badgeFormat = document.getElementById('badge-format');
        const badgeVerhoeff = document.getElementById('badge-verhoeff');
        
        if (data.aadhaar?.format_valid) {
            badgeFormat.className = 'badge valid';
            badgeFormat.innerHTML = '<i class="fas fa-check"></i> Format Valid';
        } else {
            badgeFormat.className = 'badge invalid';
            badgeFormat.innerHTML = '<i class="fas fa-times"></i> Format Invalid';
        }
        
        if (data.aadhaar?.verhoeff_valid) {
            badgeVerhoeff.className = 'badge valid';
            badgeVerhoeff.innerHTML = '<i class="fas fa-check"></i> Verhoeff Valid';
        } else {
            badgeVerhoeff.className = 'badge invalid';
            badgeVerhoeff.innerHTML = '<i class="fas fa-times"></i> Verhoeff Invalid';
        }
        
        // Address
        document.getElementById('result-full-address').textContent = data.address?.full || '-';
        document.getElementById('result-house').textContent = data.address?.house || '-';
        document.getElementById('result-street').textContent = data.address?.street || '-';
        document.getElementById('result-landmark').textContent = data.address?.landmark || '-';
        document.getElementById('result-vtc').textContent = data.address?.vtc || '-';
        document.getElementById('result-po').textContent = data.address?.post_office || '-';
        document.getElementById('result-district').textContent = data.address?.district || '-';
        document.getElementById('result-state').textContent = data.address?.state || '-';
        document.getElementById('result-pincode').textContent = data.address?.pincode || '-';
        document.getElementById('result-region').textContent = data.address?.region || '-';
        document.getElementById('result-addr-type').textContent = data.address?.type || '-';
        document.getElementById('result-completeness').textContent = `${data.address?.completeness || 0}%`;
        
        // Mobile & Email Status
        const mobileIcon = document.getElementById('mobile-status-icon');
        const emailIcon = document.getElementById('email-status-icon');
        
        if (data.mobile?.linked) {
            mobileIcon.className = 'status-icon linked';
            document.getElementById('result-mobile-status').textContent = 'Linked & Verified';
        } else {
            mobileIcon.className = 'status-icon not-linked';
            document.getElementById('result-mobile-status').textContent = 'Not Linked';
        }
        
        if (data.email?.linked) {
            emailIcon.className = 'status-icon linked';
            document.getElementById('result-email-status').textContent = 'Linked';
        } else {
            emailIcon.className = 'status-icon not-linked';
            document.getElementById('result-email-status').textContent = 'Not Linked';
        }
    }
    
    // ===== Navigation =====
    function goToStep(step) {
        step1.classList.remove('active');
        step2.classList.remove('active');
        step3.classList.remove('active');
        
        if (step === 1) step1.classList.add('active');
        else if (step === 2) step2.classList.add('active');
        else if (step === 3) step3.classList.add('active');
    }
    
    backBtn.addEventListener('click', function() {
        clearOtpInputs();
        stopCountdown();
        goToStep(1);
    });
    
    newVerificationBtn.addEventListener('click', function() {
        resetForm();
        goToStep(1);
    });
    
    // ===== Countdown Timer =====
    function startCountdown() {
        let seconds = 30;
        const timerSpan = document.getElementById('timer');
        const countdownSpan = document.getElementById('countdown');
        
        resendBtn.disabled = true;
        timerSpan.style.display = 'inline';
        resendBtn.style.display = 'none';
        
        countdownInterval = setInterval(() => {
            seconds--;
            countdownSpan.textContent = seconds;
            
            if (seconds <= 0) {
                stopCountdown();
                timerSpan.style.display = 'none';
                resendBtn.style.display = 'inline';
                resendBtn.disabled = false;
            }
        }, 1000);
    }
    
    function stopCountdown() {
        if (countdownInterval) {
            clearInterval(countdownInterval);
            countdownInterval = null;
        }
    }
    
    resendBtn.addEventListener('click', function() {
        generateOtpBtn.click();
    });
    
    // ===== Helper Functions =====
    function clearOtpInputs() {
        otpDigits.forEach(d => d.value = '');
        otpInput.value = '';
        verifyOtpBtn.disabled = true;
    }
    
    function resetForm() {
        aadhaarInput.value = '';
        clearValidation();
        clearOtpInputs();
        stopCountdown();
        analysisData = null;
        
        // Reset photo
        document.getElementById('photo-container').innerHTML = '<i class="fas fa-user-circle"></i>';
        
        // Reset score circle
        document.getElementById('score-circle').style.strokeDashoffset = 283;
        document.getElementById('quality-score').textContent = '0';
    }
    
    function showLoading(text = 'Processing...') {
        document.getElementById('loading-text').textContent = text;
        document.getElementById('loading-overlay').classList.add('active');
    }
    
    function hideLoading() {
        document.getElementById('loading-overlay').classList.remove('active');
    }
    
    function showToast(message, type = 'info') {
        const toast = document.getElementById('toast');
        const toastIcon = toast.querySelector('.toast-icon');
        const toastMessage = toast.querySelector('.toast-message');
        
        toast.className = 'toast ' + type;
        toastMessage.textContent = message;
        
        if (type === 'success') {
            toastIcon.className = 'toast-icon fas fa-check-circle';
        } else if (type === 'error') {
            toastIcon.className = 'toast-icon fas fa-exclamation-circle';
        } else if (type === 'warning') {
            toastIcon.className = 'toast-icon fas fa-exclamation-triangle';
        } else {
            toastIcon.className = 'toast-icon fas fa-info-circle';
        }
        
        toast.classList.add('show');
        
        setTimeout(() => {
            toast.classList.remove('show');
        }, 3000);
    }
    
    // ===== Download Report =====
    downloadBtn.addEventListener('click', function() {
        if (!analysisData) {
            showToast('No data to download', 'warning');
            return;
        }
        
        const reportContent = generateReport(analysisData);
        const blob = new Blob([reportContent], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        
        const a = document.createElement('a');
        a.href = url;
        a.download = `aadhaar_analysis_${new Date().toISOString().slice(0, 10)}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        
        showToast('Report downloaded successfully!', 'success');
    });
    
    function generateReport(data) {
        const report = {
            ...data,
            generated_at: new Date().toISOString(),
            report_version: '1.0'
        };
        
        // Remove photo data from report (too large)
        if (report.photo) {
            report.photo = {
                available: report.photo.available,
                data: report.photo.available ? '[Base64 data removed]' : null
            };
        }
        
        return JSON.stringify(report, null, 2);
    }
});
