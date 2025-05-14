import asyncio
import json
import logging
from datetime import datetime
from uuid import uuid4
from collections import defaultdict
from typing import Dict, Any, Optional, List, Tuple

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, status, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, constr, validator
from kafka import KafkaProducer, KafkaConsumer
from kafka.errors import KafkaError
import os
import random
from abc import ABC, abstractmethod

# Diffie-Hellman implementation (unchanged)
class DiffieHellman:
    
    @staticmethod
    def is_prime(n: int, k: int = 128) -> bool:
        if n <= 1:
            return False
        elif n <= 3:
            return True
        elif n % 2 == 0:
            return False
        
        small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31]
        for p in small_primes:
            if n % p == 0:
                return n == p
        
        d = n - 1
        s = 0
        while d % 2 == 0:
            d //= 2
            s += 1
        
        for _ in range(k):
            a = random.randint(2, n - 2)
            x = pow(a, d, n)
            if x == 1 or x == n - 1:
                continue
            for __ in range(s - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    @staticmethod
    def generate_large_prime(bits: int = 2048) -> int:
        if bits < 8:
            raise ValueError("Количество бит должно быть не менее 8")
            
        while True:
            num = random.getrandbits(bits)
            
            num |= (1 << bits - 1) | 1
            
            if DiffieHellman.is_prime(num):
                return num

    @staticmethod
    def prime_factors(n: int) -> set:
        factors = set()
        
        while n % 2 == 0:
            factors.add(2)
            n = n // 2

        i = 3
        max_factor = int(n**0.5) + 1
        while i <= max_factor:
            while n % i == 0:
                factors.add(i)
                n = n // i
                max_factor = int(n**0.5) + 1
            i += 2
        
        if n > 1:
            factors.add(n)
        return factors

    @staticmethod
    def find_primitive_root(p: int) -> int:
        if not DiffieHellman.is_prime(p):
            raise ValueError("Модуль p должен быть простым числом")
        
        if p == 2:
            return 1
        
        phi = p - 1
        factors = DiffieHellman.prime_factors(phi)
        
        for g in range(2, p):
            if all(pow(g, phi // factor, p) != 1 for factor in factors):
                return g
        raise ValueError(f"Первообразный корень по модулю {p} не найден")

    @staticmethod
    def generate_dh_parameters(bits: int = 64) -> Tuple[int, int]:
        p = DiffieHellman.generate_large_prime(bits)
        g = DiffieHellman.find_primitive_root(p)
        return p, g

    @staticmethod
    def generate_private_key(p: int) -> int:
        return random.randint(2, p - 2)

    @staticmethod
    def generate_public_key(p: int, g: int, private_key: int) -> int:
        return pow(g, private_key, p)

    @staticmethod
    def generate_shared_secret(p: int, public_key: int, private_key: int) -> int:
        return pow(public_key, private_key, p)

# Настройка логгирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Pydantic модели для запросов
class CreateChatRequest(BaseModel):
    user_id: str
    algorithm: str

class JoinChatRequest(BaseModel):
    chat_id: str
    user_id: str

class SendMessageRequest(BaseModel):
    chat_id: str
    user_id: str
    encrypted_message: str  # Зашифрованное сообщение в hex-формате
    iv_nonce: str  # IV/nonce в hex-формате
    encryption_mode: str  # Режим шифрования (ECB, CBC, и т.д.)
    padding_mode: str  # Режим набивки (Zeros, PKCS7, и т.д.)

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

class ConnectionManager:
    def __init__(self):
        self.active_connections: Dict[str, Dict[str, WebSocket]] = defaultdict(dict)
        self.lock = asyncio.Lock()

    async def connect(self, chat_id: str, user_id: str, websocket: WebSocket):
        async with self.lock:
            await websocket.accept()
            self.active_connections[chat_id][user_id] = websocket
            logger.info(f"User {user_id} connected to chat {chat_id}")

    async def disconnect(self, chat_id: str, user_id: str):
        async with self.lock:
            if chat_id in self.active_connections and user_id in self.active_connections[chat_id]:
                del self.active_connections[chat_id][user_id]
                logger.info(f"User {user_id} disconnected from chat {chat_id}")

    async def send_message(self, chat_id: str, user_id: str, message: str):
        async with self.lock:
            if chat_id in self.active_connections:
                for uid, websocket in self.active_connections[chat_id].items():
                    if uid != user_id:  # Отправляем всем, кроме отправителя
                        try:
                            await websocket.send_text(message)
                        except Exception as e:
                            logger.error(f"Error sending message to {uid}: {e}")
                            await self.disconnect(chat_id, uid)

class ChatService:
    def __init__(self):
        self.chats: Dict[str, Dict] = {}
        self.lock = asyncio.Lock()

    async def create_chat(self, user_id: str, algorithm: str) -> str:
        async with self.lock:
            chat_id = str(uuid4())
            p, g = DiffieHellman.generate_dh_parameters()
            
            self.chats[chat_id] = {
                "creator": user_id,
                "participants": [user_id],
                "algorithm": algorithm,
                "status": "waiting",
                "dh_params": {"p": p, "g": g},
                "keys": {user_id: {"public_key": None}}, # Теперь храним только публичные ключи
                "created_at": datetime.utcnow(),
                "messages": []
            }
            
            logger.info(f"Chat {chat_id} created by user {user_id}")
            return chat_id

    async def join_chat(self, chat_id: str, user_id: str) -> bool:
        async with self.lock:
            if chat_id not in self.chats:
                logger.warning(f"Chat {chat_id} not found")
                return False
            
            if user_id in self.chats[chat_id]["participants"]:
                logger.warning(f"User {user_id} already in chat {chat_id}")
                return False
            
            if len(self.chats[chat_id]["participants"]) >= 2:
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
    
    async def add_message(self, chat_id: str, message_data: Dict):
        """Добавить сообщение в историю чата"""
        async with self.lock:
            chat = self.chats.get(chat_id)
            if chat:
                if "messages" not in chat:
                    chat["messages"] = []
                chat["messages"].append(message_data)
                
                # Ограничиваем количество хранимых сообщений (опционально)
                if len(chat["messages"]) > 100:
                    chat["messages"] = chat["messages"][-100:]
                    
    async def get_user_chats(self, user_id: str) -> List[Dict]:
        """Получить все чаты пользователя"""
        async with self.lock:
            user_chats = []
            for chat_id, chat in self.chats.items():
                if user_id in chat["participants"]:
                    user_chats.append({
                        "chat_id": chat_id,
                        "algorithm": chat["algorithm"],
                        "status": chat["status"],
                        "created_at": chat["created_at"].isoformat(),
                        "participants": chat["participants"],
                        "is_creator": chat["creator"] == user_id
                    })
            return user_chats

class KafkaManager:
    def __init__(self):
        self.producer = None
        self.consumer = None
        self.initialize_producer()
        
    def initialize_producer(self):
        try:
            self.producer = KafkaProducer(
                bootstrap_servers=["localhost:9092"],
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                retries=5,
                acks='all'
            )
            logger.info("Kafka producer initialized successfully")
        except KafkaError as e:
            logger.error(f"Failed to initialize Kafka producer: {e}")
            # Не поднимаем исключение, чтобы приложение могло запуститься без Kafka
            self.producer = None

    def initialize_consumer(self):
        try:
            self.consumer = KafkaConsumer(
                "chat_messages",
                bootstrap_servers=["localhost:9092"],
                auto_offset_reset="earliest",
                enable_auto_commit=True,
                value_deserializer=lambda x: json.loads(x.decode("utf-8")),
                consumer_timeout_ms=1000
            )
            logger.info("Kafka consumer initialized successfully")
        except KafkaError as e:
            logger.error(f"Failed to initialize Kafka consumer: {e}")
            # Не поднимаем исключение, чтобы приложение могло запуститься без Kafka
            self.consumer = None

    async def send_message(self, topic: str, message: Dict[str, Any]):
        if not self.producer:
            self.initialize_producer()
            
        if not self.producer:
            logger.error("Kafka producer not available")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Message service unavailable")
            
        try:
            future = self.producer.send(topic, message)
            future.add_callback(
                lambda m: logger.info(f"Message sent to {m.topic} partition {m.partition}"))
            future.add_errback(
                lambda e: logger.error(f"Failed to send message: {e}"))
            await asyncio.get_event_loop().run_in_executor(None, future.get)
        except Exception as e:
            logger.error(f"Error sending message to Kafka: {e}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Message service unavailable")

    async def consume_messages(self, callback):
        if not self.consumer:
            self.initialize_consumer()
            
        if not self.consumer:
            logger.warning("Kafka consumer not available, message consumption disabled")
            return
            
        try:
            while True:
                # Используем poll вместо простого цикла по consumer для лучшего управления
                messages = self.consumer.poll(timeout_ms=1000)
                if not messages:
                    await asyncio.sleep(1)  # Избегаем 100% CPU использования
                    continue
                    
                for topic_partition, msg_list in messages.items():
                    for message in msg_list:
                        await callback(message.value)
                        
        except Exception as e:
            logger.error(f"Error consuming messages: {e}")
            # Не поднимаем исключение, а продолжаем работу

    async def close(self):
        if self.producer:
            self.producer.close()
        if self.consumer:
            self.consumer.close()
        logger.info("Kafka connections closed")

app = FastAPI()

# Инициализация сервисов
chat_service = ChatService()
kafka_manager = KafkaManager()
connection_manager = ConnectionManager()

# Настройка CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
async def startup_event():
    async def process_kafka_message(message):
        try:
            if isinstance(message, dict) and message.get("type") == "new_message":
                chat = await chat_service.get_chat(message["chat_id"])
                if not chat:
                    logger.warning(f"Chat {message['chat_id']} not found for message processing")
                    return
                    
                await connection_manager.send_message(
                    message["chat_id"],
                    message["sender"],
                    json.dumps({
                        "type": "message",
                        "data": message["message"]
                    })
                )
                logger.info(f"Message {message['message'].get('message_id')} processed for chat {message['chat_id']}")
                
        except Exception as e:
            logger.error(f"Error processing Kafka message: {e}")

    # Запуск потребителя Kafka в фоне
    asyncio.create_task(kafka_manager.consume_messages(process_kafka_message))
    logger.info("Application startup completed")

@app.on_event("shutdown")
async def shutdown_event():
    await kafka_manager.close()
    logger.info("Application shutdown completed")

@app.post("/api/chat/create", status_code=status.HTTP_201_CREATED)
async def create_chat(request: CreateChatRequest):
    try:
        # Проверяем поддерживаемые алгоритмы
        supported_algorithms = ["magenta", "camellia"]
        if request.algorithm.lower() not in supported_algorithms:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported algorithm. Supported: {', '.join(supported_algorithms)}"
            )
            
        chat_id = await chat_service.create_chat(request.user_id, request.algorithm)
        return {"chat_id": chat_id, "status": "created"}
    except Exception as e:
        logger.error(f"Error creating chat: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create chat")

@app.post("/api/chat/join")
async def join_chat(request: JoinChatRequest):
    if not await chat_service.join_chat(request.chat_id, request.user_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot join chat")
    
    # Отправка уведомления о присоединении пользователя
    chat = await chat_service.get_chat(request.chat_id)
    notification = json.dumps({
        "type": "user_joined",
        "chat_id": request.chat_id,
        "user_id": request.user_id,
        "status": chat["status"]
    })
    await connection_manager.send_message(request.chat_id, "system", notification)
    
    return {"status": "success"}

@app.post("/api/chat/leave")
async def leave_chat(request: JoinChatRequest):
    if not await chat_service.leave_chat(request.chat_id, request.user_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot leave chat")
    
    # Отправка уведомления об уходе пользователя
    notification = json.dumps({
        "type": "user_left",
        "chat_id": request.chat_id,
        "user_id": request.user_id
    })
    await connection_manager.send_message(request.chat_id, "system", notification)
    
    return {"status": "success"}

@app.post("/api/chat/close")
async def close_chat(request: JoinChatRequest):
    if not await chat_service.close_chat(request.chat_id, request.user_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot close chat")
    
    notification = json.dumps({
        "type": "chat_closed",
        "chat_id": request.chat_id,
        "closed_by": request.user_id,
        "timestamp": datetime.utcnow().isoformat()
    })
    await connection_manager.send_message(request.chat_id, "system", notification)

    return {"status": "success"}

@app.get("/api/chat/{chat_id}/dh_params")
async def get_dh_params(chat_id: str):
    chat = await chat_service.get_chat(chat_id)
    if not chat or not chat["dh_params"]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat not found or DH params not generated")
    return DHParamsResponse(**chat["dh_params"])

@app.post("/api/chat/public_key")
async def store_public_key(request: DHPublicKeyRequest):
    print('\n\n\n\n')
    chat = await chat_service.get_chat(request.chat_id)
    if not chat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat not found")
    
    # Сохраняем публичный ключ
    all_keys_exchanged = await chat_service.store_public_key(
        request.chat_id, request.user_id, request.public_key)
    
    # Получаем другого участника чата
    other_participant = await chat_service.get_chat_participant(request.chat_id, request.user_id)
    other_public_key = None
    
    if other_participant:
        other_public_key = await chat_service.get_public_key(request.chat_id, other_participant)
    
    # Отправляем уведомление через WebSocket, если все ключи обменяны
    if all_keys_exchanged:
        notification = json.dumps({
            "type": "encryption_ready",
            "chat_id": request.chat_id
        })
        await connection_manager.send_message(request.chat_id, "system", notification)
    
    return {
        "status": "success",
        "encryption_ready": all_keys_exchanged,
        "other_participant": other_participant,
        "other_public_key": other_public_key
    }

@app.get("/api/chat/{chat_id}/participant_key")
async def get_participant_key(chat_id: str, user_id: str):
    chat = await chat_service.get_chat(chat_id)
    if not chat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat not found")
    
    # Получаем другого участника
    other_participant = await chat_service.get_chat_participant(chat_id, user_id)
    if not other_participant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No other participant found")
    
    # Получаем публичный ключ другого участника
    other_public_key = await chat_service.get_public_key(chat_id, other_participant)
    if not other_public_key:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Other participant's public key not available")
    
    return {
        "participant_id": other_participant,
        "public_key": other_public_key
    }

@app.post("/api/chat/send")
async def send_message(request: SendMessageRequest):
    chat = await chat_service.get_chat(request.chat_id)
    if not chat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat not found")
    
    if request.user_id not in chat["participants"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a participant")
    
    # Проверяем, готов ли чат для обмена сообщениями
    if not await chat_service.is_chat_ready(request.chat_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Encryption not established for this chat")
    
    try:
        # Формируем объект сообщения
        message = {
            "message_id": str(uuid4()),
            "chat_id": request.chat_id,
            "sender": request.user_id,
            "encrypted_message": request.encrypted_message,
            "iv_nonce": request.iv_nonce,
            "encryption_mode": request.encryption_mode,
            "padding_mode": request.padding_mode,
            "algorithm": chat["algorithm"],
            "timestamp": datetime.utcnow().isoformat()
        }
    
        # Добавляем сообщение в историю чата
        await chat_service.add_message(request.chat_id, message)
        
        # Отправляем через Kafka
        await kafka_manager.send_message("chat_messages", {
            "type": "new_message",
            "chat_id": request.chat_id,
            "sender": request.user_id,
            "message": message
        })
        
        return {"status": "success", "message_id": message["message_id"]}
    except Exception as e:
        logger.error(f"Failed to send message: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to send message: {str(e)}")

@app.get("/api/chat/{chat_id}/messages")
async def get_chat_messages(
    chat_id: str,
    since: Optional[str] = Query(None),
    user_id: Optional[str] = Query(None)
):
    chat = await chat_service.get_chat(chat_id)
    if not chat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, 
            detail="Chat not found")
    
    if user_id and user_id not in chat["participants"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, 
            detail="Not a participant")
    
    try:
        # Фильтруем сообщения по времени
        since_dt = datetime.fromisoformat(since) if since else datetime.min
        messages = []
        for msg in chat.get("messages", []):
            try:
                msg_time = datetime.fromisoformat(msg["timestamp"])
                if msg_time > since_dt:
                    messages.append(msg)
            except (ValueError, KeyError) as e:
                logger.warning(f"Invalid message format: {e}")
                
        return messages
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, 
            detail="Invalid timestamp format")

@app.get("/api/user/{user_id}/chats")
async def get_user_chats(user_id: str):
    """Получение списка всех чатов пользователя"""
    chats = await chat_service.get_user_chats(user_id)
    return {"chats": chats}

@app.websocket("/ws/{chat_id}/{user_id}")
async def websocket_endpoint(websocket: WebSocket, chat_id: str, user_id: str):
    chat = await chat_service.get_chat(chat_id)
    if not chat or user_id not in chat["participants"]:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    
    await connection_manager.connect(chat_id, user_id, websocket)
    
    try:
        # Отправляем начальное состояние чата
        is_ready = await chat_service.is_chat_ready(chat_id)
        await websocket.send_text(json.dumps({
            "type": "chat_status",
            "chat_id": chat_id, 
            "encryption_ready": is_ready
        }))
        
        # Обрабатываем сообщения от клиента
        while True:
            data = await websocket.receive_text()
            try:
                message = json.loads(data)
                
                # Проверяем, что пользователь все еще участник чата
                chat = await chat_service.get_chat(chat_id)
                if not chat or user_id not in chat["participants"]:
                    await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                    return
                
                # Обрабатываем различные типы сообщений
                if message.get("type") == "ack":
                    logger.info(f"Message {message.get('message_id')} acknowledged by {user_id}")
                elif message.get("type") == "ping":
                    await websocket.send_text(json.dumps({"type": "pong"}))
                    
            except json.JSONDecodeError:
                logger.warning(f"Invalid JSON received from {user_id}")
                
    except WebSocketDisconnect:
        logger.info(f"WebSocket disconnected for user {user_id}")
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
    finally:
        await connection_manager.disconnect(chat_id, user_id)

# Если нужно запустить сервер напрямую через Python
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)