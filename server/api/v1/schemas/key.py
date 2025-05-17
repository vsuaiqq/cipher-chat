from pydantic import BaseModel, validator


class DHParamsResponse(BaseModel):
    p: int
    g: int

class DHPublicKeyResponse(BaseModel):
    public_key: int

class DHPublicKeyRequest(BaseModel):
    chat_id: str
    user_id: str
    public_key: int
    
    @validator('public_key')
    def validate_public_key(cls, v):
        if v < 2:
            raise ValueError('Public key must be greater than 1')
        return v
