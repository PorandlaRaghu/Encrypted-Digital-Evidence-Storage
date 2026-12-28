import lmdb
import json
import os
import time
from datetime import datetime
from src.encryption import encryption_engine
import base64


class LMDBDatabase:
    def __init__(self, db_path=None):
        if db_path is None:
            default_path = '/tmp/evidence_db' if os.environ.get('VERCEL') else 'data/evidence_db'
            db_path = os.environ.get('DB_PATH', default_path)
        self.db_path = db_path
        os.makedirs(db_path, exist_ok=True)
        default_map_size = 100 * 1024 * 1024 if os.environ.get('VERCEL') else 1024 * 1024 * 1024
        map_size = int(os.environ.get('LMDB_MAP_SIZE', default_map_size))
        self.env = lmdb.open(db_path, map_size=map_size, max_dbs=10)
        
        self.users_db = self.env.open_db(b'users')
        self.evidence_db = self.env.open_db(b'evidence')
        self.keys_db = self.env.open_db(b'keys')
        self.permissions_db = self.env.open_db(b'permissions')
        self.access_requests_db = self.env.open_db(b'access_requests')
        self.audit_db = self.env.open_db(b'audit')
        self.settings_db = self.env.open_db(b'settings')

    def _serialize(self, data):
        return json.dumps(data).encode('utf-8')

    def _deserialize(self, data):
        if data is None:
            return None
        return json.loads(data.decode('utf-8'))

    def create_user(self, user_data: dict) -> bool:
        user_id = user_data.get('user_id')
        with self.env.begin(write=True) as txn:
            existing = txn.get(user_id.encode(), db=self.users_db)
            if existing:
                return False
            txn.put(user_id.encode(), self._serialize(user_data), db=self.users_db)
        return True

    def get_user(self, user_id: str) -> dict:
        with self.env.begin() as txn:
            data = txn.get(user_id.encode(), db=self.users_db)
            return self._deserialize(data)

    def get_user_by_email(self, email: str) -> dict:
        with self.env.begin() as txn:
            cursor = txn.cursor(db=self.users_db)
            for key, value in cursor:
                user = self._deserialize(value)
                if user.get('email') == email:
                    return user
        return None

    def get_all_users(self, role: str = None) -> list:
        users = []
        with self.env.begin() as txn:
            cursor = txn.cursor(db=self.users_db)
            for key, value in cursor:
                user = self._deserialize(value)
                if role is None or user.get('role') == role:
                    users.append(user)
        return users

    def update_user(self, user_id: str, user_data: dict) -> bool:
        with self.env.begin(write=True) as txn:
            existing = txn.get(user_id.encode(), db=self.users_db)
            if not existing:
                return False
            txn.put(user_id.encode(), self._serialize(user_data), db=self.users_db)
        return True

    def delete_user(self, user_id: str) -> bool:
        with self.env.begin(write=True) as txn:
            return txn.delete(user_id.encode(), db=self.users_db)

    def store_evidence(self, evidence_id: str, evidence_data: dict, file_data: bytes) -> bool:
        key = encryption_engine.generate_key()
        encrypted_data, iv = encryption_engine.encrypt(file_data, key)
        file_hash = encryption_engine.compute_hash(file_data)
        
        evidence_record = {
            'evidence_id': evidence_id,
            'metadata': evidence_data,
            'encrypted_data': base64.b64encode(encrypted_data).decode('utf-8'),
            'iv': base64.b64encode(iv).decode('utf-8'),
            'file_hash': file_hash,
            'encryption_status': 'encrypted',
            'created_at': datetime.now().isoformat(),
            'last_accessed': None,
            'access_count': 0
        }
        
        with self.env.begin(write=True) as txn:
            txn.put(evidence_id.encode(), self._serialize(evidence_record), db=self.evidence_db)
            txn.put(evidence_id.encode(), base64.b64encode(key).decode('utf-8').encode(), db=self.keys_db)
        
        return True

    def get_evidence(self, evidence_id: str) -> dict:
        with self.env.begin() as txn:
            data = txn.get(evidence_id.encode(), db=self.evidence_db)
            return self._deserialize(data)

    def get_all_evidence(self) -> list:
        evidence_list = []
        with self.env.begin() as txn:
            cursor = txn.cursor(db=self.evidence_db)
            for key, value in cursor:
                evidence = self._deserialize(value)
                evidence_list.append(evidence)
        return evidence_list

    def decrypt_evidence(self, evidence_id: str) -> bytes:
        with self.env.begin() as txn:
            evidence_data = txn.get(evidence_id.encode(), db=self.evidence_db)
            key_data = txn.get(evidence_id.encode(), db=self.keys_db)
            
            if not evidence_data or not key_data:
                return None
            
            evidence = self._deserialize(evidence_data)
            key = base64.b64decode(key_data.decode())
            encrypted_data = base64.b64decode(evidence['encrypted_data'])
            iv = base64.b64decode(evidence['iv'])
            
            decrypted_data = encryption_engine.decrypt(encrypted_data, key, iv)
            
            evidence['last_accessed'] = datetime.now().isoformat()
            evidence['access_count'] += 1
            txn_write = self.env.begin(write=True)
            txn_write.put(evidence_id.encode(), self._serialize(evidence), db=self.evidence_db)
            txn_write.commit()
            
            return decrypted_data

    def verify_evidence_integrity(self, evidence_id: str) -> dict:
        decrypted_data = self.decrypt_evidence(evidence_id)
        if not decrypted_data:
            return {'valid': False, 'error': 'Evidence not found'}
        
        with self.env.begin() as txn:
            evidence_data = txn.get(evidence_id.encode(), db=self.evidence_db)
            evidence = self._deserialize(evidence_data)
            
        computed_hash = encryption_engine.compute_hash(decrypted_data)
        stored_hash = evidence.get('file_hash')
        
        return {
            'valid': computed_hash == stored_hash,
            'computed_hash': computed_hash,
            'stored_hash': stored_hash,
            'encryption_status': evidence.get('encryption_status')
        }

    def delete_evidence(self, evidence_id: str) -> bool:
        with self.env.begin(write=True) as txn:
            txn.delete(evidence_id.encode(), db=self.evidence_db)
            txn.delete(evidence_id.encode(), db=self.keys_db)
        return True

    def grant_permission(self, operator_id: str, evidence_id: str, granted_by: str, 
                         access_window_start: str = None, access_window_end: str = None) -> bool:
        permission_id = f"{operator_id}_{evidence_id}"
        permission_data = {
            'permission_id': permission_id,
            'operator_id': operator_id,
            'evidence_id': evidence_id,
            'granted_by': granted_by,
            'granted_at': datetime.now().isoformat(),
            'access_window_start': access_window_start,
            'access_window_end': access_window_end,
            'status': 'active'
        }
        
        with self.env.begin(write=True) as txn:
            txn.put(permission_id.encode(), self._serialize(permission_data), db=self.permissions_db)
        return True

    def revoke_permission(self, operator_id: str, evidence_id: str) -> bool:
        permission_id = f"{operator_id}_{evidence_id}"
        with self.env.begin(write=True) as txn:
            return txn.delete(permission_id.encode(), db=self.permissions_db)

    def check_permission(self, operator_id: str, evidence_id: str) -> bool:
        permission_id = f"{operator_id}_{evidence_id}"
        with self.env.begin() as txn:
            data = txn.get(permission_id.encode(), db=self.permissions_db)
            if not data:
                return False
            
            permission = self._deserialize(data)
            if permission.get('status') != 'active':
                return False
            
            now = datetime.now()
            if permission.get('access_window_start'):
                start = datetime.fromisoformat(permission['access_window_start'])
                if now < start:
                    return False
            if permission.get('access_window_end'):
                end = datetime.fromisoformat(permission['access_window_end'])
                if now > end:
                    return False
            
            return True

    def get_operator_permissions(self, operator_id: str) -> list:
        permissions = []
        with self.env.begin() as txn:
            cursor = txn.cursor(db=self.permissions_db)
            for key, value in cursor:
                permission = self._deserialize(value)
                if permission.get('operator_id') == operator_id and permission.get('status') == 'active':
                    permissions.append(permission)
        return permissions

    def get_all_permissions(self) -> list:
        permissions = []
        with self.env.begin() as txn:
            cursor = txn.cursor(db=self.permissions_db)
            for key, value in cursor:
                permissions.append(self._deserialize(value))
        return permissions

    def create_access_request(self, request_data: dict) -> bool:
        request_id = request_data.get('request_id')
        with self.env.begin(write=True) as txn:
            txn.put(request_id.encode(), self._serialize(request_data), db=self.access_requests_db)
        return True

    def get_access_request(self, request_id: str) -> dict:
        with self.env.begin() as txn:
            data = txn.get(request_id.encode(), db=self.access_requests_db)
            return self._deserialize(data)

    def get_all_access_requests(self, status: str = None) -> list:
        requests = []
        with self.env.begin() as txn:
            cursor = txn.cursor(db=self.access_requests_db)
            for key, value in cursor:
                request = self._deserialize(value)
                if status is None or request.get('status') == status:
                    requests.append(request)
        return requests

    def get_operator_requests(self, operator_id: str) -> list:
        requests = []
        with self.env.begin() as txn:
            cursor = txn.cursor(db=self.access_requests_db)
            for key, value in cursor:
                request = self._deserialize(value)
                if request.get('operator_id') == operator_id:
                    requests.append(request)
        return requests

    def update_access_request(self, request_id: str, request_data: dict) -> bool:
        with self.env.begin(write=True) as txn:
            txn.put(request_id.encode(), self._serialize(request_data), db=self.access_requests_db)
        return True

    def log_audit(self, audit_data: dict) -> bool:
        audit_id = f"{int(time.time() * 1000)}_{audit_data.get('user_id', 'system')}"
        audit_data['audit_id'] = audit_id
        audit_data['timestamp'] = datetime.now().isoformat()
        
        with self.env.begin(write=True) as txn:
            txn.put(audit_id.encode(), self._serialize(audit_data), db=self.audit_db)
        return True

    def get_audit_logs(self, filters: dict = None) -> list:
        logs = []
        with self.env.begin() as txn:
            cursor = txn.cursor(db=self.audit_db)
            for key, value in cursor:
                log = self._deserialize(value)
                if filters:
                    match = True
                    if filters.get('user_id') and log.get('user_id') != filters['user_id']:
                        match = False
                    if filters.get('action_type') and log.get('action_type') != filters['action_type']:
                        match = False
                    if filters.get('start_date'):
                        log_date = datetime.fromisoformat(log['timestamp']).date()
                        start = datetime.fromisoformat(filters['start_date']).date()
                        if log_date < start:
                            match = False
                    if filters.get('end_date'):
                        log_date = datetime.fromisoformat(log['timestamp']).date()
                        end = datetime.fromisoformat(filters['end_date']).date()
                        if log_date > end:
                            match = False
                    if match:
                        logs.append(log)
                else:
                    logs.append(log)
        return sorted(logs, key=lambda x: x['timestamp'], reverse=True)

    def get_settings(self, key: str = None) -> dict:
        with self.env.begin() as txn:
            if key:
                data = txn.get(key.encode(), db=self.settings_db)
                return self._deserialize(data)
            else:
                settings = {}
                cursor = txn.cursor(db=self.settings_db)
                for k, v in cursor:
                    settings[k.decode()] = self._deserialize(v)
                return settings

    def update_settings(self, key: str, value: dict) -> bool:
        with self.env.begin(write=True) as txn:
            txn.put(key.encode(), self._serialize(value), db=self.settings_db)
        return True

    def get_statistics(self) -> dict:
        with self.env.begin() as txn:
            admin_count = 0
            operator_count = 0
            cursor = txn.cursor(db=self.users_db)
            for key, value in cursor:
                user = self._deserialize(value)
                if user.get('role') == 'admin':
                    admin_count += 1
                elif user.get('role') == 'operator':
                    operator_count += 1
            
            evidence_count = 0
            encrypted_count = 0
            cursor = txn.cursor(db=self.evidence_db)
            for key, value in cursor:
                evidence_count += 1
                evidence = self._deserialize(value)
                if evidence.get('encryption_status') == 'encrypted':
                    encrypted_count += 1
            
            request_count = 0
            pending_count = 0
            cursor = txn.cursor(db=self.access_requests_db)
            for key, value in cursor:
                request_count += 1
                request = self._deserialize(value)
                if request.get('status') == 'pending':
                    pending_count += 1
            
            audit_count = 0
            cursor = txn.cursor(db=self.audit_db)
            for key, value in cursor:
                audit_count += 1
        
        return {
            'total_admins': admin_count,
            'total_operators': operator_count,
            'total_evidence': evidence_count,
            'encrypted_evidence': encrypted_count,
            'total_requests': request_count,
            'pending_requests': pending_count,
            'total_audit_logs': audit_count
        }


db = LMDBDatabase()
