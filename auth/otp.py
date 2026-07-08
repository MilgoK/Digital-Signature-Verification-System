import random
from datetime import datetime, timedelta
from database.db import db
from models import OTP, User
from flask_mail import Mail, Message

mail = Mail()

def generate_otp():
    """Generate a 6-digit OTP"""
    return str(random.randint(100000, 999999))

def send_otp_email(user_email, otp_code):
    """Send OTP to user's email"""
    try:
        msg = Message(
            subject='Your 2FA Verification Code - Digital Signature System',
            recipients=[user_email],
            html=f'''
            <html>
            <body style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
                <div style="background: #2c3e50; padding: 20px; text-align: center; color: white; border-radius: 10px 10px 0 0;">
                    <h1>🔐 Digital Signature System</h1>
                </div>
                <div style="border: 1px solid #ddd; padding: 30px; border-radius: 0 0 10px 10px; background: #f9f9f9;">
                    <h2 style="color: #333;">Two-Factor Authentication</h2>
                    <p style="color: #555;">Your verification code is:</p>
                    <div style="background: #fff; padding: 20px; font-size: 36px; text-align: center; letter-spacing: 8px; font-weight: bold; border-radius: 5px; border: 2px dashed #2c3e50; color: #2c3e50;">
                        {otp_code}
                    </div>
                    <p style="color: #666; margin-top: 20px;">
                        🔒 This code will expire in <strong>5 minutes</strong>.
                    </p>
                    <p style="color: #999; font-size: 12px;">
                        If you didn't request this code, please ignore this email.
                    </p>
                    <hr style="border: none; border-top: 1px solid #eee; margin: 20px 0;">
                    <p style="color: #999; font-size: 12px; text-align: center;">
                        🔐 Digital Signature System - Secure Document Signing with RSA-PSS
                    </p>
                </div>
            </body>
            </html>
            '''
        )
        mail.send(msg)
        return True
    except Exception as e:
        print(f"Error sending email: {e}")
        return False

def save_otp(user_id, otp_code):
    """Save OTP to database"""
    # Delete any existing unused OTPs for this user
    OTP.query.filter_by(user_id=user_id, is_used=False).delete()
    
    otp = OTP(
        user_id=user_id,
        otp_code=otp_code,
        expires_at=datetime.utcnow() + timedelta(minutes=5)
    )
    db.session.add(otp)
    db.session.commit()
    return otp

def verify_otp(user_id, otp_code):
    """Verify OTP"""
    otp = OTP.query.filter_by(
        user_id=user_id,
        otp_code=otp_code,
        is_used=False
    ).first()
    
    if not otp:
        return False, "Invalid OTP code. Please try again."
    
    if datetime.utcnow() > otp.expires_at:
        return False, "OTP has expired. Please request a new one."
    
    # Mark as used
    otp.is_used = True
    db.session.commit()
    
    return True, "OTP verified successfully"

def get_user_email(user_id):
    """Get user email by ID"""
    user = User.query.get(user_id)
    return user.email if user else None