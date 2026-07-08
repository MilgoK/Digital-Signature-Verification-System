from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import os
import hashlib
import base64

def generate_rsa_key_pair(key_size=2048):
    """Generate RSA public and private key pair with specified key size"""
    
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    return {
        'private_key': private_pem.decode('utf-8'),
        'public_key': public_pem.decode('utf-8'),
        'private_key_obj': private_key,
        'public_key_obj': public_key
    }

def compute_hash(document_content):
    """Step 1: Compute SHA-256 hash of document"""
    return hashlib.sha256(document_content).hexdigest()

def sign_hash(hash_value, private_key_pem):
    """Step 2: Sign the hash with RSA-PSS"""
    
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode('utf-8'),
        password=None,
        backend=default_backend()
    )
    
    hash_bytes = bytes.fromhex(hash_value)
    
    signature = private_key.sign(
        hash_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    
    return signature

def sign_document(document_content, private_key_pem):
    """Complete signing process: hash then sign"""
    hash_value = compute_hash(document_content)
    signature = sign_hash(hash_value, private_key_pem)
    return signature, hash_value

def verify_signature(document_content, signature, public_key_pem):
    """Verify signature by re-hashing and comparing"""
    
    public_key = serialization.load_pem_public_key(
        public_key_pem.encode('utf-8'),
        backend=default_backend()
    )
    
    document_hash = hashlib.sha256(document_content).digest()
    
    try:
        public_key.verify(
            signature,
            document_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

def save_keys_to_file(user_id, private_key, public_key):
    """Save keys to files"""
    
    key_dir = f'keys/user_{user_id}'
    os.makedirs(key_dir, exist_ok=True)
    
    with open(f'{key_dir}/private_key.pem', 'w') as f:
        f.write(private_key)
    
    with open(f'{key_dir}/public_key.pem', 'w') as f:
        f.write(public_key)
    
    return key_dir