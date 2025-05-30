import json
import logging
import requests

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("SecureChat")

class ApiClient:

    def __init__(self, base_url="http://localhost:8000"):
        self.base_url = base_url
        self.session = requests.Session()
        self.timeout = 15

    def _request(self, method, endpoint, **kwargs):
        url = f"{self.base_url}{endpoint}"
        try:
            response = self.session.request(method, url, timeout=self.timeout, **kwargs)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.Timeout:
            logger.error(f"Request timed out: {method} {url}")
            raise TimeoutError(f"Request to {url} timed out.")
        except requests.exceptions.ConnectionError:
            logger.error(f"Connection error: {method} {url}")
            raise ConnectionError(f"Could not connect to {self.base_url}.")
        except requests.exceptions.HTTPError as e:
            logger.error(f"HTTP error: {e.response.status_code} {method} {url} - {e.response.text}")
            raise e
        except requests.exceptions.RequestException as e:
            logger.error(f"Request exception: {method} {url} - {e}")
            raise e
        except json.JSONDecodeError:
            logger.error(f"Failed to decode JSON response from {method} {url}")
            raise ValueError(f"Invalid JSON response from {url}")
    
    def register(self, username: str, password: str):
        data = {"username": username, "password": password}
        return self._request("post", "/auth/register", json=data)

    def login(self, username: str, password: str):
        data = {"username": username, "password": password}
        return self._request("post", "/auth/login", json=data)

    def create_chat(self, user_id, algorithm, mode, padding):
        data = {"user_id": user_id, "algorithm": algorithm, "encryption_mode": mode, 'padding_mode': padding}
        return self._request("post", "/chat/create", json=data)

    def join_chat(self, chat_id, user_id):
        data = {"chat_id": chat_id, "user_id": user_id}
        return self._request("post", "/chat/join", json=data)

    def leave_chat(self, chat_id, user_id):
        data = {"chat_id": chat_id, "user_id": user_id}
        return self._request("post", "/chat/leave", json=data)

    def close_chat(self, chat_id, user_id):
        data = {"chat_id": chat_id, "user_id": user_id}
        return self._request("post", "/chat/close", json=data)

    def get_dh_params(self, chat_id):
        return self._request("get", f"/key/{chat_id}/dh_params")

    def store_public_key(self, chat_id, user_id, public_key):
        data = {"chat_id": chat_id, "user_id": user_id, "public_key": public_key}
        return self._request("post", "/key/public_key", json=data)

    def get_participant_key(self, chat_id, user_id):
        params = {"user_id": user_id}
        return self._request("get", f"/key/{chat_id}/participant_key", params=params)
    
    def get_encryption_status(self, chat_id, user_id):
        params = {"chat_id": chat_id, "user_id": user_id}
        return self._request("get", f"/chat/{chat_id}/{user_id}/encryption_status", params=params)

    def send_message(self, chat_id, user_id, encrypted_message, iv_nonce,
                     encryption_mode, padding_mode, timestamp, is_file=False, file_name=None):
        data = {
            "chat_id": chat_id,
            "user_id": user_id,
            "encrypted_message": encrypted_message,
            "iv_nonce": iv_nonce,
            "encryption_mode": encryption_mode,
            "padding_mode": padding_mode,
            "is_file": is_file,
            "file_name": file_name if is_file else None,
            "timestamp": timestamp
        }
        return self._request("post", "/message/send", json=data)
