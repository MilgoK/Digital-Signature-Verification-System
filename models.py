from database.db import db
from flask_bcrypt import Bcrypt
from datetime import datetime

bcrypt = Bcrypt()

class User(db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # RSA key pair
    public_key = db.Column(db.Text, nullable=True)
    private_key = db.Column(db.Text, nullable=True)
    
    # 2FA OTP fields
    otp_secret = db.Column(db.String(32), nullable=True)
    otp_enabled = db.Column(db.Boolean, default=False)
    
    def set_password(self, password):
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    
    def check_password(self, password):
        return bcrypt.check_password_hash(self.password_hash, password)
    
    def generate_rsa_keys(self):
        """Generate RSA key pair for the user"""
        from crypto.rsa import generate_rsa_key_pair, save_keys_to_file
        
        keys = generate_rsa_key_pair(key_size=4096)
        self.public_key = keys['public_key']
        self.private_key = keys['private_key']
        
        # Save to files
        save_keys_to_file(self.id, keys['private_key'], keys['public_key'])
        
        return keys
    
    def __repr__(self):
        return f'<User {self.username}>'


class ActivityLog(db.Model):
    __tablename__ = 'activity_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    activity_type = db.Column(db.String(50), nullable=False)
    # Types: 'key_generated', 'document_signed', 'signature_verified', 'tampered_detected'
    document_name = db.Column(db.String(200), nullable=True)
    status = db.Column(db.String(50), nullable=True)  # 'success', 'failed', 'warning'
    details = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    
    user = db.relationship('User', backref='activities')
    
    def __repr__(self):
        return f'<ActivityLog {self.activity_type} - {self.timestamp}>'


class OTP(db.Model):
    __tablename__ = 'otps'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    otp_code = db.Column(db.String(6), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_used = db.Column(db.Boolean, default=False)
    
    user = db.relationship('User', backref='otps')
    
    def __repr__(self):
        return f'<OTP {self.otp_code} - {self.user_id}>'
