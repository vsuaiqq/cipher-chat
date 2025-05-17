import asyncio
import logging
from datetime import datetime
from typing import Dict, Optional
from uuid import uuid4

from diffie_hellman.diffie_hellman import DiffieHellman

logger = logging.getLogger(__name__)


class ChatService:
    def __init__(self):
        self.chats: Dict[str, Dict] = {}
        self.lock = asyncio.Lock()

    async def create_chat(self, user_id: str, algorithm: str, encryption_mode: str, padding_mode: str) -> str:
        async with self.lock:
            chat_id = str(uuid4())
            p, g = DiffieHellman.generate_dh_parameters()
            
            self.chats[chat_id] = {
                "creator": user_id,
                "participants": [user_id],
                "algorithm": algorithm,
                "encryption_mode": encryption_mode,
                "padding_mode": padding_mode,
                "status": "waiting",
                "dh_params": {"p": p, "g": g},
                "keys": {user_id: {"public_key": None}}, # Теперь храним только публичные ключи
                "created_at": datetime.utcnow()
            }
            
            logger.info(f"Chat {chat_id} created by user {user_id}")
            return chat_id

    async def join_chat(self, chat_id: str, user_id: str) -> bool:
        async with self.lock:
            if chat_id not in self.chats:
                print(f"Chat {chat_id} not found")
                logger.warning(f"Chat {chat_id} not found")
                return False
            
            if user_id in self.chats[chat_id]["participants"]:
                print(f"User {user_id} already in chat {chat_id}")
                logger.warning(f"User {user_id} already in chat {chat_id}")
                return False
            
            if len(self.chats[chat_id]["participants"]) >= 2:
                print(f"Chat {chat_id} is full (max 2 participants)")
                logger.warning(f"Chat {chat_id} is full (max 2 participants)")
                return False
            
            self.chats[chat_id]["participants"].append(user_id)
            self.chats[chat_id]["keys"][user_id] = {"public_key": None}
            
            if len(self.chats[chat_id]["participants"]) == 2:
                self.chats[chat_id]["status"] = "active"
            
            logger.info(f"User {user_id} joined chat {chat_id}")
            return True

    async def leave_chat(self, chat_id: str, user_id: str) -> bool:
        async with self.lock:
            if chat_id not in self.chats:
                return False
            
            if user_id not in self.chats[chat_id]["participants"]:
                return False
            
            self.chats[chat_id]["participants"].remove(user_id)
            if user_id in self.chats[chat_id]["keys"]:
                del self.chats[chat_id]["keys"][user_id]
            
            # Сбрасываем статус шифрования
            self.chats[chat_id]["status"] = "waiting"
            
            if len(self.chats[chat_id]["participants"]) == 0:
                del self.chats[chat_id]
                logger.info(f"Chat {chat_id} deleted - no participants left")
            
            logger.info(f"User {user_id} left chat {chat_id}")
            return True
    
    async def close_chat(self, chat_id: str, user_id: str) -> bool:
        async with self.lock:
            if chat_id not in self.chats:
                logger.warning(f"Chat {chat_id} not found")
                return False
            
            if self.chats[chat_id]["creator"] != user_id:
                logger.warning(f"User {user_id} is not the creator of chat {chat_id}")
                return False
            
            del self.chats[chat_id]
            logger.info(f"Chat {chat_id} closed by creator {user_id}")
            return True

    async def get_chat(self, chat_id: str) -> Optional[Dict]:
        async with self.lock:
            return self.chats.get(chat_id)

    async def store_public_key(self, chat_id: str, user_id: str, public_key: int):
        async with self.lock:
            if chat_id in self.chats and user_id in self.chats[chat_id]["keys"]:
                self.chats[chat_id]["keys"][user_id]["public_key"] = public_key
                logger.info(f"Public key stored for user {user_id} in chat {chat_id}")
                
                # Проверяем, все ли участники обменялись публичными ключами
                all_have_public_keys = all(
                    user_data.get("public_key") is not None 
                    for user_data in self.chats[chat_id]["keys"].values())
                
                if all_have_public_keys:
                    self.chats[chat_id]["status"] = "secure"
                    logger.info(f"Chat {chat_id} is now in secure state - all participants have exchanged keys")
                
                return all_have_public_keys
            return False
    
    async def get_public_key(self, chat_id: str, user_id: str) -> Optional[int]:
        """Получить публичный ключ пользователя"""
        async with self.lock:
            chat = self.chats.get(chat_id)
            if not chat:
                return None
            
            user_data = chat["keys"].get(user_id)
            if not user_data:
                return None
                
            return user_data.get("public_key")
    
    async def get_chat_participant(self, chat_id: str, exclude_user_id: str) -> Optional[str]:
        """Получить другого участника чата"""
        async with self.lock:
            chat = self.chats.get(chat_id)
            if not chat:
                return None
                
            for participant in chat["participants"]:
                if participant != exclude_user_id:
                    return participant
            return None
    
    async def is_chat_ready(self, chat_id: str) -> bool:
        """Проверить, готов ли чат для обмена сообщениями"""
        async with self.lock:
            chat = self.chats.get(chat_id)
            if not chat:
                return False
                
            return chat.get("status") == "secure"
