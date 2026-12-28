import os
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from datetime import datetime
import io
import uuid

from src.database import db
from src.encryption import encryption_engine

app = Flask(__name__)
app.secret_key = os.environ.get('SESSION_SECRET', 'secure-evidence-system-key-2024')
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024

UPLOAD_FOLDER = os.environ.get('UPLOAD_FOLDER', '/tmp/uploads' if os.environ.get('VERCEL') else 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
if not os.environ.get('VERCEL'):
    os.makedirs('data', exist_ok=True)


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('home'))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('home'))
        if session.get('role') != 'admin':
            flash('Access denied. Administrator privileges required.', 'danger')
            return redirect(url_for('home'))
        return f(*args, **kwargs)
    return decorated_function


def operator_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('home'))
        if session.get('role') != 'operator':
            flash('Access denied. Operator privileges required.', 'danger')
            return redirect(url_for('home'))
        return f(*args, **kwargs)
    return decorated_function


@app.route('/')
def home():
    return render_template('home.html')


@app.route('/admin/signup', methods=['GET', 'POST'])
def admin_signup():
    if request.method == 'POST':
        user_id = request.form.get('employee_id')
        name = request.form.get('name')
        email = request.form.get('email')
        phone = request.form.get('phone')
        department = request.form.get('department')
        clearance_level = request.form.get('clearance_level')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        
        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return redirect(url_for('admin_signup'))
        
        if len(password) < 8:
            flash('Password must be at least 8 characters long.', 'danger')
            return redirect(url_for('admin_signup'))
        
        existing_user = db.get_user(user_id)
        if existing_user:
            flash('Employee ID already exists.', 'danger')
            return redirect(url_for('admin_signup'))
        
        existing_email = db.get_user_by_email(email)
        if existing_email:
            flash('Email already registered.', 'danger')
            return redirect(url_for('admin_signup'))
        
        user_data = {
            'user_id': user_id,
            'name': name,
            'email': email,
            'phone': phone,
            'department': department,
            'clearance_level': clearance_level,
            'password_hash': generate_password_hash(password),
            'role': 'admin',
            'status': 'active',
            'created_at': datetime.now().isoformat()
        }
        
        if db.create_user(user_data):
            db.log_audit({
                'user_id': user_id,
                'action_type': 'user_registration',
                'description': f'System Security Administrator {name} registered',
                'ip_address': request.remote_addr
            })
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('admin_login'))
        else:
            flash('Registration failed. Please try again.', 'danger')
    
    return render_template('admin/signup.html')


@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        user_id = request.form.get('employee_id')
        password = request.form.get('password')
        
        user = db.get_user(user_id)
        
        if user and user.get('role') == 'admin' and check_password_hash(user['password_hash'], password):
            session['user_id'] = user_id
            session['name'] = user['name']
            session['role'] = 'admin'
            session['clearance_level'] = user.get('clearance_level')
            
            db.log_audit({
                'user_id': user_id,
                'action_type': 'login',
                'description': f'Administrator {user["name"]} logged in',
                'ip_address': request.remote_addr
            })
            
            flash(f'Welcome back, {user["name"]}!', 'success')
            return redirect(url_for('admin_dashboard'))
        else:
            flash('Invalid credentials or unauthorized access.', 'danger')
            db.log_audit({
                'user_id': user_id or 'unknown',
                'action_type': 'login_failed',
                'description': 'Failed administrator login attempt',
                'ip_address': request.remote_addr
            })
    
    return render_template('admin/login.html')


@app.route('/operator/signup', methods=['GET', 'POST'])
def operator_signup():
    if request.method == 'POST':
        user_id = request.form.get('operator_id')
        name = request.form.get('name')
        email = request.form.get('email')
        phone = request.form.get('phone')
        department = request.form.get('department')
        assignment = request.form.get('assignment')
        supervisor = request.form.get('supervisor')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        
        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return redirect(url_for('operator_signup'))
        
        if len(password) < 8:
            flash('Password must be at least 8 characters long.', 'danger')
            return redirect(url_for('operator_signup'))
        
        existing_user = db.get_user(user_id)
        if existing_user:
            flash('Operator ID already exists.', 'danger')
            return redirect(url_for('operator_signup'))
        
        existing_email = db.get_user_by_email(email)
        if existing_email:
            flash('Email already registered.', 'danger')
            return redirect(url_for('operator_signup'))
        
        user_data = {
            'user_id': user_id,
            'name': name,
            'email': email,
            'phone': phone,
            'department': department,
            'assignment': assignment,
            'supervisor': supervisor,
            'password_hash': generate_password_hash(password),
            'role': 'operator',
            'status': 'active',
            'created_at': datetime.now().isoformat()
        }
        
        if db.create_user(user_data):
            db.log_audit({
                'user_id': user_id,
                'action_type': 'user_registration',
                'description': f'Evidence Operator {name} registered',
                'ip_address': request.remote_addr
            })
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('operator_login'))
        else:
            flash('Registration failed. Please try again.', 'danger')
    
    return render_template('operator/signup.html')


@app.route('/operator/login', methods=['GET', 'POST'])
def operator_login():
    if request.method == 'POST':
        user_id = request.form.get('operator_id')
        password = request.form.get('password')
        
        user = db.get_user(user_id)
        
        if user and user.get('role') == 'operator' and check_password_hash(user['password_hash'], password):
            session['user_id'] = user_id
            session['name'] = user['name']
            session['role'] = 'operator'
            
            db.log_audit({
                'user_id': user_id,
                'action_type': 'login',
                'description': f'Operator {user["name"]} logged in',
                'ip_address': request.remote_addr
            })
            
            flash(f'Welcome back, {user["name"]}!', 'success')
            return redirect(url_for('operator_dashboard'))
        else:
            flash('Invalid credentials or unauthorized access.', 'danger')
            db.log_audit({
                'user_id': user_id or 'unknown',
                'action_type': 'login_failed',
                'description': 'Failed operator login attempt',
                'ip_address': request.remote_addr
            })
    
    return render_template('operator/login.html')


@app.route('/logout')
def logout():
    user_id = session.get('user_id')
    name = session.get('name')
    
    if user_id:
        db.log_audit({
            'user_id': user_id,
            'action_type': 'logout',
            'description': f'User {name} logged out',
            'ip_address': request.remote_addr
        })
    
    session.clear()
    flash('You have been logged out successfully.', 'info')
    return redirect(url_for('home'))


@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    stats = db.get_statistics()
    recent_logs = db.get_audit_logs()[:5]
    return render_template('admin/dashboard.html', stats=stats, recent_logs=recent_logs)


@app.route('/admin/evidence-upload', methods=['GET', 'POST'])
@admin_required
def admin_evidence_upload():
    if request.method == 'POST':
        if 'evidence_file' not in request.files:
            flash('No file selected.', 'danger')
            return redirect(url_for('admin_evidence_upload'))
        
        file = request.files['evidence_file']
        if file.filename == '':
            flash('No file selected.', 'danger')
            return redirect(url_for('admin_evidence_upload'))
        
        evidence_id = f"EVD-{datetime.now().strftime('%Y%m%d')}-{str(uuid.uuid4())[:8].upper()}"
        filename = secure_filename(file.filename)
        
        evidence_metadata = {
            'filename': filename,
            'case_number': request.form.get('case_number'),
            'description': request.form.get('description'),
            'category': request.form.get('category'),
            'priority': request.form.get('priority'),
            'uploaded_by': session.get('user_id'),
            'uploader_name': session.get('name')
        }
        
        file_data = file.read()
        
        if db.store_evidence(evidence_id, evidence_metadata, file_data):
            db.log_audit({
                'user_id': session.get('user_id'),
                'action_type': 'evidence_upload',
                'description': f'Evidence {evidence_id} uploaded: {filename}',
                'evidence_id': evidence_id,
                'ip_address': request.remote_addr
            })
            flash(f'Evidence uploaded and encrypted successfully. ID: {evidence_id}', 'success')
        else:
            flash('Failed to upload evidence.', 'danger')
        
        return redirect(url_for('admin_evidence_upload'))
    
    evidence_list = db.get_all_evidence()
    return render_template('admin/evidence_upload.html', evidence_list=evidence_list)


@app.route('/admin/access-control', methods=['GET', 'POST'])
@admin_required
def admin_access_control():
    if request.method == 'POST':
        action = request.form.get('action')
        operator_id = request.form.get('operator_id')
        evidence_id = request.form.get('evidence_id')
        
        if action == 'grant':
            access_start = request.form.get('access_start') or None
            access_end = request.form.get('access_end') or None
            
            if db.grant_permission(operator_id, evidence_id, session.get('user_id'), access_start, access_end):
                db.log_audit({
                    'user_id': session.get('user_id'),
                    'action_type': 'permission_grant',
                    'description': f'Access granted to {operator_id} for evidence {evidence_id}',
                    'operator_id': operator_id,
                    'evidence_id': evidence_id,
                    'ip_address': request.remote_addr
                })
                flash(f'Access granted to operator {operator_id} for evidence {evidence_id}.', 'success')
        
        elif action == 'revoke':
            if db.revoke_permission(operator_id, evidence_id):
                db.log_audit({
                    'user_id': session.get('user_id'),
                    'action_type': 'permission_revoke',
                    'description': f'Access revoked from {operator_id} for evidence {evidence_id}',
                    'operator_id': operator_id,
                    'evidence_id': evidence_id,
                    'ip_address': request.remote_addr
                })
                flash(f'Access revoked from operator {operator_id} for evidence {evidence_id}.', 'success')
        
        return redirect(url_for('admin_access_control'))
    
    operators = db.get_all_users(role='operator')
    evidence_list = db.get_all_evidence()
    permissions = db.get_all_permissions()
    pending_requests = db.get_all_access_requests(status='pending')
    
    return render_template('admin/access_control.html', 
                         operators=operators, 
                         evidence_list=evidence_list, 
                         permissions=permissions,
                         pending_requests=pending_requests)


@app.route('/admin/process-request', methods=['POST'])
@admin_required
def admin_process_request():
    request_id = request.form.get('request_id')
    action = request.form.get('action')
    
    access_request = db.get_access_request(request_id)
    if access_request:
        access_request['status'] = action
        access_request['processed_by'] = session.get('user_id')
        access_request['processed_at'] = datetime.now().isoformat()
        
        db.update_access_request(request_id, access_request)
        
        if action == 'approved':
            db.grant_permission(
                access_request['operator_id'],
                access_request['evidence_id'],
                session.get('user_id')
            )
        
        db.log_audit({
            'user_id': session.get('user_id'),
            'action_type': 'request_processed',
            'description': f'Access request {request_id} {action}',
            'request_id': request_id,
            'ip_address': request.remote_addr
        })
        
        flash(f'Access request {action}.', 'success')
    
    return redirect(url_for('admin_access_control'))


@app.route('/admin/audit-logs')
@admin_required
def admin_audit_logs():
    user_filter = request.args.get('user_id')
    action_filter = request.args.get('action_type')
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    
    filters = {}
    if user_filter:
        filters['user_id'] = user_filter
    if action_filter:
        filters['action_type'] = action_filter
    if start_date:
        filters['start_date'] = start_date
    if end_date:
        filters['end_date'] = end_date
    
    logs = db.get_audit_logs(filters if filters else None)
    users = db.get_all_users()
    
    action_types = ['login', 'logout', 'login_failed', 'user_registration', 
                    'evidence_upload', 'evidence_access', 'evidence_download',
                    'permission_grant', 'permission_revoke', 'request_processed',
                    'settings_update', 'user_update', 'user_delete', 'integrity_check']
    
    return render_template('admin/audit_logs.html', 
                         logs=logs, 
                         users=users,
                         action_types=action_types,
                         filters=filters)


@app.route('/admin/verification')
@admin_required
def admin_verification():
    evidence_list = db.get_all_evidence()
    return render_template('admin/verification.html', evidence_list=evidence_list)


@app.route('/admin/verify-evidence/<evidence_id>')
@admin_required
def verify_evidence(evidence_id):
    result = db.verify_evidence_integrity(evidence_id)
    
    db.log_audit({
        'user_id': session.get('user_id'),
        'action_type': 'integrity_check',
        'description': f'Integrity verification for evidence {evidence_id}: {"Valid" if result["valid"] else "Invalid"}',
        'evidence_id': evidence_id,
        'ip_address': request.remote_addr
    })
    
    return jsonify(result)


@app.route('/admin/settings', methods=['GET', 'POST'])
@admin_required
def admin_settings():
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'update_settings':
            settings = {
                'max_file_size': request.form.get('max_file_size', '50'),
                'session_timeout': request.form.get('session_timeout', '30'),
                'min_password_length': request.form.get('min_password_length', '8'),
                'require_2fa': request.form.get('require_2fa', 'off') == 'on',
                'auto_lock_timeout': request.form.get('auto_lock_timeout', '15')
            }
            db.update_settings('security', settings)
            
            db.log_audit({
                'user_id': session.get('user_id'),
                'action_type': 'settings_update',
                'description': 'Security settings updated',
                'ip_address': request.remote_addr
            })
            
            flash('Settings updated successfully.', 'success')
        
        elif action == 'update_user':
            user_id = request.form.get('user_id')
            status = request.form.get('status')
            
            user = db.get_user(user_id)
            if user:
                user['status'] = status
                db.update_user(user_id, user)
                
                db.log_audit({
                    'user_id': session.get('user_id'),
                    'action_type': 'user_update',
                    'description': f'User {user_id} status changed to {status}',
                    'target_user': user_id,
                    'ip_address': request.remote_addr
                })
                
                flash(f'User {user_id} status updated.', 'success')
        
        elif action == 'delete_user':
            user_id = request.form.get('user_id')
            
            if user_id != session.get('user_id'):
                if db.delete_user(user_id):
                    db.log_audit({
                        'user_id': session.get('user_id'),
                        'action_type': 'user_delete',
                        'description': f'User {user_id} deleted',
                        'target_user': user_id,
                        'ip_address': request.remote_addr
                    })
                    flash(f'User {user_id} deleted.', 'success')
            else:
                flash('Cannot delete your own account.', 'danger')
        
        return redirect(url_for('admin_settings'))
    
    stats = db.get_statistics()
    users = db.get_all_users()
    settings = db.get_settings('security') or {}
    
    return render_template('admin/settings.html', 
                         stats=stats, 
                         users=users, 
                         settings=settings)


@app.route('/operator/dashboard')
@operator_required
def operator_dashboard():
    permissions = db.get_operator_permissions(session.get('user_id'))
    requests = db.get_operator_requests(session.get('user_id'))
    
    authorized_evidence = []
    for perm in permissions:
        evidence = db.get_evidence(perm['evidence_id'])
        if evidence:
            authorized_evidence.append(evidence)
    
    return render_template('operator/dashboard.html', 
                         authorized_evidence=authorized_evidence,
                         requests=requests)


@app.route('/operator/request-access', methods=['GET', 'POST'])
@operator_required
def operator_request_access():
    if request.method == 'POST':
        evidence_id = request.form.get('evidence_id')
        justification = request.form.get('justification')
        urgency = request.form.get('urgency')
        
        request_id = f"REQ-{datetime.now().strftime('%Y%m%d')}-{str(uuid.uuid4())[:8].upper()}"
        
        request_data = {
            'request_id': request_id,
            'operator_id': session.get('user_id'),
            'operator_name': session.get('name'),
            'evidence_id': evidence_id,
            'justification': justification,
            'urgency': urgency,
            'status': 'pending',
            'created_at': datetime.now().isoformat()
        }
        
        if db.create_access_request(request_data):
            db.log_audit({
                'user_id': session.get('user_id'),
                'action_type': 'access_request',
                'description': f'Access request {request_id} submitted for evidence {evidence_id}',
                'request_id': request_id,
                'evidence_id': evidence_id,
                'ip_address': request.remote_addr
            })
            flash(f'Access request submitted. Request ID: {request_id}', 'success')
        else:
            flash('Failed to submit access request.', 'danger')
        
        return redirect(url_for('operator_request_access'))
    
    evidence_list = db.get_all_evidence()
    my_requests = db.get_operator_requests(session.get('user_id'))
    
    return render_template('operator/request_access.html', 
                         evidence_list=evidence_list,
                         my_requests=my_requests)


@app.route('/operator/view-evidence')
@operator_required
def operator_view_evidence():
    permissions = db.get_operator_permissions(session.get('user_id'))
    
    authorized_evidence = []
    for perm in permissions:
        evidence = db.get_evidence(perm['evidence_id'])
        if evidence:
            evidence['permission'] = perm
            authorized_evidence.append(evidence)
    
    return render_template('operator/view_evidence.html', 
                         authorized_evidence=authorized_evidence)


@app.route('/operator/download-evidence/<evidence_id>')
@operator_required
def operator_download_evidence(evidence_id):
    if not db.check_permission(session.get('user_id'), evidence_id):
        flash('Access denied. You do not have permission to access this evidence.', 'danger')
        return redirect(url_for('operator_view_evidence'))
    
    evidence = db.get_evidence(evidence_id)
    if not evidence:
        flash('Evidence not found.', 'danger')
        return redirect(url_for('operator_view_evidence'))
    
    decrypted_data = db.decrypt_evidence(evidence_id)
    if not decrypted_data:
        flash('Failed to decrypt evidence.', 'danger')
        return redirect(url_for('operator_view_evidence'))
    
    db.log_audit({
        'user_id': session.get('user_id'),
        'action_type': 'evidence_download',
        'description': f'Evidence {evidence_id} downloaded by operator',
        'evidence_id': evidence_id,
        'ip_address': request.remote_addr
    })
    
    filename = evidence['metadata'].get('filename', 'evidence_file')
    
    return send_file(
        io.BytesIO(decrypted_data),
        as_attachment=True,
        download_name=filename
    )


@app.route('/operator/activity-history')
@operator_required
def operator_activity_history():
    logs = db.get_audit_logs({'user_id': session.get('user_id')})
    requests = db.get_operator_requests(session.get('user_id'))
    
    return render_template('operator/activity_history.html', 
                         logs=logs,
                         requests=requests)


@app.after_request
def add_cache_control(response):
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(host='0.0.0.0', port=port, debug=debug)
