from pydantic import BaseModel


class CreateChatRequest(BaseModel):
    user_id: str
    algorithm: str
    encryption_mode: str
    padding_mode: str

class JoinChatRequest(BaseModel):
    chat_id: str
    user_id: str
