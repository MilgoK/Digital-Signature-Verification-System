from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file, get_flashed_messages
from database.db import db, migrate
from config import Config
from models import User, ActivityLog, OTP, bcrypt
from datetime import timedelta, datetime
import os
import json
import hashlib
import base64

# Import all functions from crypto.rsa
from crypto.rsa import (
    generate_rsa_key_pair, 
    sign_document as rsa_sign, 
    verify_signature, 
    save_keys_to_file, 
    sign_hash, 
    compute_hash
)

# Import OTP functions (kept for future use)
from auth.otp import generate_otp, send_otp_email, save_otp, verify_otp
from flask_mail import Mail

app = Flask(__name__)
app.config.from_object(Config)
app.permanent_session_lifetime = timedelta(days=7)

# Initialize extensions
db.init_app(app)
migrate.init_app(app, db)
bcrypt.init_app(app)

# Initialize mail (kept for future use)
mail = Mail(app)

# ============= HOME =============
@app.route('/')
def home():
    return render_template('home.html')

# ============= REGISTER =============
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        
        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash('Username already exists!', 'danger')
            return redirect(url_for('register'))
        
        existing_email = User.query.filter_by(email=email).first()
        if existing_email:
            flash('Email already registered!', 'danger')
            return redirect(url_for('register'))
        
        user = User(username=username, email=email)
        user.set_password(password)
        
        db.session.add(user)
        db.session.commit()
        
        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html')

# ============= LOGIN =============
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        user = User.query.filter_by(username=username).first()
        
        if user and user.check_password(password):
            session['user_id'] = user.id
            session['username'] = user.username
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password!', 'danger')
    
    return render_template('login.html')

# ============= DASHBOARD =============
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('Please login first!', 'warning')
        return redirect(url_for('login'))
    
    user = User.query.get(session['user_id'])
    has_keys = user.public_key is not None
    
    recent_activities = ActivityLog.query.filter_by(user_id=user.id).order_by(ActivityLog.timestamp.desc()).limit(5).all()
    
    successful_verifications = ActivityLog.query.filter_by(user_id=user.id, activity_type='signature_verified', status='success').count()
    failed_verifications = ActivityLog.query.filter_by(user_id=user.id, activity_type='signature_verified', status='failed').count()
    
    total = successful_verifications + failed_verifications
    detection_accuracy = round((successful_verifications / total * 100) if total > 0 else 100, 2)
    
    flash_messages = []
    for category, message in get_flashed_messages(with_categories=True):
        flash_messages.append({'category': category, 'message': message})
    flash_json = json.dumps(flash_messages)
    
    return render_template('dashboard.html', 
                         user=user, 
                         has_keys=has_keys, 
                         recent_activities=recent_activities,
                         successful_verifications=successful_verifications,
                         failed_verifications=failed_verifications,
                         detection_accuracy=detection_accuracy,
                         flash_json=flash_json)

# ============= GENERATE RSA KEY PAIR =============
@app.route('/generate_keys')
def generate_keys():
    if 'user_id' not in session:
        flash('Please login first!', 'warning')
        return redirect(url_for('login'))
    
    user = User.query.get(session['user_id'])
    
    if user.public_key:
        flash('You already have RSA keys!', 'info')
        return redirect(url_for('dashboard'))
    
    # Generate 2048-bit RSA key pair
    keys = generate_rsa_key_pair(key_size=2048)
    
    user.public_key = keys['public_key']
    user.private_key = keys['private_key']
    
    save_keys_to_file(user.id, keys['private_key'], keys['public_key'])
    db.session.commit()
    
    activity = ActivityLog(user_id=user.id, activity_type='key_generated', status='success', 
                          details='2048-bit RSA key pair generated')
    db.session.add(activity)
    db.session.commit()
    
    flash('🔑 2048-bit RSA key pair generated successfully!', 'success')
    return redirect(url_for('dashboard'))

# ============================================================
# PHASE 1: DOCUMENT SIGNING WORKFLOW
# ============================================================

# STEP 1: HASH DOCUMENT
@app.route('/hash-document', methods=['POST'])
def hash_document():
    if 'user_id' not in session:
        flash('Please login first!', 'warning')
        return redirect(url_for('login'))
    
    if 'document' not in request.files:
        flash('No file selected!', 'danger')
        return redirect(url_for('dashboard'))
    
    file = request.files['document']
    if file.filename == '':
        flash('No file selected!', 'danger')
        return redirect(url_for('dashboard'))
    
    document_content = file.read()
    filename = file.filename
    
    # Compute SHA-256 hash
    hash_value = hashlib.sha256(document_content).hexdigest()
    
    # Save hashed document
    os.makedirs('hashes', exist_ok=True)
    hash_filename = f"{filename}.hash"
    hash_path = os.path.join('hashes', f"user_{session['user_id']}_{hash_filename}")
    with open(hash_path, 'w') as f:
        f.write(hash_value)
    
    # Save original document for later use
    os.makedirs('uploads', exist_ok=True)
    doc_path = os.path.join('uploads', f"user_{session['user_id']}_{filename}")
    with open(doc_path, 'wb') as f:
        f.write(document_content)
    
    # Store in session
    session['hash_result'] = hash_value
    session['hash_filename'] = hash_filename
    session['original_filename'] = filename
    
    # Log activity
    activity = ActivityLog(user_id=session['user_id'], activity_type='document_hashed', status='success', document_name=filename)
    db.session.add(activity)
    db.session.commit()
    
    flash('✅ Document hashed successfully!', 'success')
    return redirect(url_for('dashboard'))

# DOWNLOAD HASHED DOCUMENT
@app.route('/download-hashed/<filename>')
def download_hashed_file(filename):
    if 'user_id' not in session:
        flash('Please login first!', 'warning')
        return redirect(url_for('login'))
    
    file_path = os.path.join('hashes', f"user_{session['user_id']}_{filename}")
    if not os.path.exists(file_path):
        flash('Hashed file not found!', 'danger')
        return redirect(url_for('dashboard'))
    
    return send_file(file_path, as_attachment=True)

# STEP 2: SIGN THE HASH
@app.route('/sign-hashed', methods=['POST'])
def sign_hashed():
    if 'user_id' not in session:
        flash('Please login first!', 'warning')
        return redirect(url_for('login'))
    
    if 'hash_result' not in session:
        flash('Please hash a document first! (Step 1)', 'warning')
        return redirect(url_for('dashboard'))
    
    user = User.query.get(session['user_id'])
    if not user.public_key:
        flash('Please generate RSA keys first!', 'warning')
        return redirect(url_for('dashboard'))
    
    # Get the hash value from session
    hash_value = session.get('hash_result')
    
    # Sign the hash with private key
    signature = sign_hash(hash_value, user.private_key)
    
    # Save signature
    os.makedirs('signatures', exist_ok=True)
    sig_filename = f"{session.get('original_filename', 'document')}.sig"
    sig_path = os.path.join('signatures', f"user_{session['user_id']}_{sig_filename}")
    with open(sig_path, 'wb') as f:
        f.write(signature)
    
    session['signature_result'] = True
    session['signature_filename'] = sig_filename
    
    # Log activity
    activity = ActivityLog(user_id=session['user_id'], activity_type='document_signed', status='success', document_name=sig_filename)
    db.session.add(activity)
    db.session.commit()
    
    flash('✅ Hash signed successfully!', 'success')
    return redirect(url_for('dashboard'))

# DOWNLOAD SIGNATURE
@app.route('/download-signature/<filename>')
def download_signature_file(filename):
    if 'user_id' not in session:
        flash('Please login first!', 'warning')
        return redirect(url_for('login'))
    
    file_path = os.path.join('signatures', f"user_{session['user_id']}_{filename}")
    if not os.path.exists(file_path):
        flash('Signature file not found!', 'danger')
        return redirect(url_for('dashboard'))
    
    return send_file(file_path, as_attachment=True)

# ============================================================
# PHASE 2: VERIFICATION WORKFLOW (FIXED)
# ============================================================

@app.route('/verify-integrity', methods=['POST'])
def verify_integrity():
    print("\n" + "="*60)
    print("🔍 VERIFY INTEGRITY - ROUTE CALLED")
    print("="*60)
    
    if 'user_id' not in session:
        print("❌ User not logged in")
        flash('Please login first!', 'warning')
        return redirect(url_for('login'))
    
    print(f"User ID: {session.get('user_id')}")
    print(f"Files in request: {list(request.files.keys())}")
    print(f"Form data: {list(request.form.keys())}")
    
    # Check if files were uploaded
    if 'original_document' not in request.files:
        print("❌ original_document not in request.files")
        flash('Please upload the original document!', 'danger')
        return redirect(url_for('dashboard'))
    
    if 'signature_file' not in request.files:
        print("❌ signature_file not in request.files")
        flash('Please upload the signature file!', 'danger')
        return redirect(url_for('dashboard'))
    
    doc_file = request.files['original_document']
    sig_file = request.files['signature_file']
    public_key_pem = request.form.get('public_key', '').strip()
    
    print(f"Document file: {doc_file.filename}")
    print(f"Signature file: {sig_file.filename}")
    print(f"Public key length: {len(public_key_pem)}")
    
    if doc_file.filename == '':
        print("❌ No document selected")
        flash('Please select the original document!', 'danger')
        return redirect(url_for('dashboard'))
    
    if sig_file.filename == '':
        print("❌ No signature selected")
        flash('Please select the signature file!', 'danger')
        return redirect(url_for('dashboard'))
    
    if not public_key_pem:
        print("❌ No public key pasted")
        flash('Please paste the sender\'s public key!', 'danger')
        return redirect(url_for('dashboard'))
    
    try:
        print("Reading document content...")
        document_content = doc_file.read()
        print(f"Document size: {len(document_content)} bytes")
        
        print("Reading signature...")
        signature = sig_file.read()
        print(f"Signature size: {len(signature)} bytes")
        
        # Step 1: Hash the document
        print("Computing new hash...")
        new_hash = hashlib.sha256(document_content).hexdigest()
        print(f"New hash: {new_hash[:32]}...")
        
        # Step 2: Verify the signature
        print("Verifying signature...")
        is_valid = verify_signature(document_content, signature, public_key_pem)
        print(f"Signature valid: {is_valid}")
        
        # Store results in session
        session['verification_result'] = 'valid' if is_valid else 'invalid'
        session['new_hash'] = new_hash
        session['verified_hash'] = new_hash
        
        # Log activity
        activity_type = 'signature_verified'
        status = 'success' if is_valid else 'failed'
        details = f"Document: {doc_file.filename}, Result: {'Valid' if is_valid else 'Invalid'}"
        
        activity = ActivityLog(
            user_id=session['user_id'],
            activity_type=activity_type,
            status=status,
            document_name=doc_file.filename,
            details=details
        )
        db.session.add(activity)
        db.session.commit()
        print("Activity logged")
        
        flash('Verification complete!', 'success')
        print("✅ Redirecting to dashboard...")
        return redirect(url_for('dashboard'))
        
    except Exception as e:
        print(f"❌ ERROR: {str(e)}")
        import traceback
        traceback.print_exc()
        flash(f'Error during verification: {str(e)}', 'danger')
        return redirect(url_for('dashboard'))

# ============================================================
# DEBUG ROUTE - TEST FILE UPLOAD
# ============================================================

@app.route('/debug-verify', methods=['GET', 'POST'])
def debug_verify():
    if request.method == 'POST':
        print("\n" + "="*60)
        print("🔍 DEBUG VERIFY - POST RECEIVED")
        print("="*60)
        print(f"Files in request: {list(request.files.keys())}")
        print(f"Form data: {list(request.form.keys())}")
        
        if 'original_document' in request.files:
            doc = request.files['original_document']
            print(f"Document: {doc.filename}")
        
        if 'signature_file' in request.files:
            sig = request.files['signature_file']
            print(f"Signature: {sig.filename}")
        
        public_key = request.form.get('public_key', '')
        print(f"Public key length: {len(public_key)}")
        print("="*60)
        
        return "<h1 style='color:green;'>✅ Debug data received! Check your terminal.</h1>"
    
    return '''
    <!DOCTYPE html>
    <html>
    <head><title>Debug Verify</title></head>
    <body style="background:#0a0e17; color:white; font-family:Arial; padding:40px;">
        <h1 style="color:#00d4ff;">🔍 Debug Verify Form</h1>
        <p style="color:#8892b0;">This form will show you what data is being sent.</p>
        <form method="POST" enctype="multipart/form-data">
            <div style="margin:15px 0;">
                <label style="color:#ccd6f6;">📄 Document:</label><br>
                <input type="file" name="original_document" required style="padding:10px; background:#0f1a2e; color:white; border:1px solid #1e2d45; border-radius:8px; width:100%;">
            </div>
            <div style="margin:15px 0;">
                <label style="color:#ccd6f6;">✍️ Signature (.sig):</label><br>
                <input type="file" name="signature_file" required style="padding:10px; background:#0f1a2e; color:white; border:1px solid #1e2d45; border-radius:8px; width:100%;">
            </div>
            <div style="margin:15px 0;">
                <label style="color:#ccd6f6;">🔓 Public Key:</label><br>
                <textarea name="public_key" rows="4" style="width:100%; padding:10px; background:#0f1a2e; color:white; border:1px solid #1e2d45; border-radius:8px;"></textarea>
            </div>
            <button type="submit" style="padding:12px 30px; background:#00d4ff; border:none; border-radius:8px; color:#0a0e17; font-weight:bold; cursor:pointer;">Submit</button>
        </form>
        <p style="margin-top:20px; color:#8892b0;">Check your terminal after submitting.</p>
    </body>
    </html>
    '''

# ============================================================
# LOGOUT
# ============================================================
@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully!', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    print("=" * 60)
    print("🔐 Digital Signature Verification System")
    print("Using RSA Cryptography for Document Integrity")
    print("")
    print("📌 Visit: http://127.0.0.1:5001")
    print("")
    print("📝 PHASE 1: Document Signing Workflow")
    print("   1️⃣ Hash Document (Step 1)")
    print("   2️⃣ Sign the Hash (Step 2)")
    print("")
    print("🔍 PHASE 2: Verification Workflow")
    print("   Upload → Hash → Decrypt → Compare")
    print("")
    print("🔧 Debug Route: http://127.0.0.1:5001/debug-verify")
    print("=" * 60)
    app.run(debug=True, port=5001)