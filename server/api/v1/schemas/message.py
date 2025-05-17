from pydantic import BaseModel, validator
from typing import Optional


class SendMessageRequest(BaseModel):
    chat_id: str
    user_id: str
    encrypted_message: str  # Зашифрованное сообщение в hex-формате
    iv_nonce: str  # IV/nonce в hex-формате
    encryption_mode: str  # Режим шифрования (ECB, CBC, и т.д.)
    padding_mode: str  # Режим набивки (Zeros, PKCS7, и т.д.)
    is_file: bool
    file_name: Optional[str]
