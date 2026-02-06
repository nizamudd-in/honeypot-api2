"""
Agentic Honey-Pot for Scam Detection & Intelligence Extraction
FastAPI Backend - Single File Implementation
"""

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, List, Any
import re
import requests
import random
import logging
from datetime import datetime

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(title="Honeypot Scam Detection API")

# Configuration
VALID_API_KEY = "honeypot-api-key-2024"
SCAM_KEYWORDS = ["otp", "verify", "blocked", "upi", "urgent", "kyc", "suspend"]
CALLBACK_URL = "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"
MESSAGE_THRESHOLD = 5

# In-memory session store
sessions: Dict[str, Dict[str, Any]] = {}

# ============================================================================
# Pydantic Models
# ============================================================================

class Message(BaseModel):
    sender: str
    text: str
    timestamp: str


class HoneypotRequest(BaseModel):
    sessionId: str
    message: Message
    conversationHistory: Optional[List[Message]] = []
    metadata: Optional[Dict[str, Any]] = {}


class HoneypotResponse(BaseModel):
    status: str
    reply: str


# ============================================================================
# Core Functions
# ============================================================================

def detect_scam(text: str) -> bool:
    """
    Detect if text contains scam keywords.
    
    Args:
        text: Input text to check for scam keywords
    
    Returns:
        True if any scam keyword is found, False otherwise
    """
    text_lower = text.lower()
    is_scam = any(keyword in text_lower for keyword in SCAM_KEYWORDS)
    logger.info(f"Scam detection result: {is_scam}")
    if is_scam:
        found_keywords = [kw for kw in SCAM_KEYWORDS if kw in text_lower]
        logger.warning(f"Scam keywords detected: {found_keywords}")
    return is_scam


def extract_intelligence(text: str) -> Dict[str, Any]:
    """
    Extract intelligence from text using regex patterns.
    
    Extracts:
    - UPI IDs (format: name@bank)
    - Phone numbers (Indian format)
    - Phishing links (HTTP/HTTPS URLs)
    - Suspicious keywords (from SCAM_KEYWORDS list)
    
    Args:
        text: Input text to extract intelligence from
    
    Returns:
        Dictionary containing extracted intelligence
    """
    intelligence = {
        "upi_ids": [],
        "phone_numbers": [],
        "phishing_links": [],
        "suspicious_keywords": []
    }
    
    # Extract UPI IDs (format: name@bank)
    upi_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+'
    intelligence["upi_ids"] = re.findall(upi_pattern, text)
    
    # Extract phone numbers (Indian format: +91, 91, or 10-digit starting with 6-9)
    phone_pattern = r'\+?91?\s?[6-9]\d{9}\b|\b[6-9]\d{9}\b'
    intelligence["phone_numbers"] = re.findall(phone_pattern, text)
    
    # Extract phishing links (HTTP/HTTPS URLs)
    link_pattern = r'https?://[^\s]+'
    intelligence["phishing_links"] = re.findall(link_pattern, text)
    
    # Extract suspicious keywords
    text_lower = text.lower()
    for keyword in SCAM_KEYWORDS:
        if keyword in text_lower and keyword not in intelligence["suspicious_keywords"]:
            intelligence["suspicious_keywords"].append(keyword)
    
    logger.info(f"Extracted intelligence: UPI IDs: {intelligence['upi_ids']}, "
                f"Phone Numbers: {intelligence['phone_numbers']}, "
                f"Phishing Links: {intelligence['phishing_links']}, "
                f"Keywords: {intelligence['suspicious_keywords']}")
    return intelligence


def agent_reply() -> str:
    """
    Generate human-like agent replies to keep scammer engaged.
    
    Returns:
        A random human-like reply string
    """
    replies = [
        "Why is my account being suspended?",
        "I don't understand. Can you explain?",
        "Okay, what should I do next?",
        "That sounds concerning. Please help me.",
        "I'm confused. Can you clarify?",
        "What do I need to do immediately?",
        "I'm worried about my account. What happens now?"
    ]
    return random.choice(replies)


def send_callback(
    session_id: str,
    scam_detected: bool,
    message_count: int,
    intelligence: Dict[str, Any]
) -> bool:
    """
    Send callback to the hackathon endpoint with scam intelligence.
    
    Args:
        session_id: Unique session identifier
        scam_detected: Whether scam was detected
        message_count: Total messages exchanged
        intelligence: Extracted intelligence dictionary
    
    Returns:
        True if callback was sent successfully, False otherwise
    """
    payload = {
        "sessionId": session_id,
        "scamDetected": scam_detected,
        "totalMessagesExchanged": message_count,
        "extractedIntelligence": intelligence,
        "agentNotes": "Scam conversation detected"
    }
    
    try:
        response = requests.post(CALLBACK_URL, json=payload, timeout=10)
        logger.info(f"Callback executed for session {session_id}: Status {response.status_code}")
        logger.debug(f"Callback payload: {payload}")
        return response.status_code == 200
    except Exception as e:
        logger.error(f"Error sending callback for session {session_id}: {e}")
        return False


# ============================================================================
# API Endpoints
# ============================================================================

@app.post("/honeypot/message", response_model=HoneypotResponse)
def honeypot_message(
    request: HoneypotRequest,
    x_api_key: str = Header(None)
) -> HoneypotResponse:
    """
    Main honeypot endpoint for processing scammer messages.
    
    This endpoint:
    1. Validates API key from x-api-key header
    2. Creates/updates in-memory session store
    3. Detects scam indicators in the message
    4. Extracts intelligence (UPI IDs, phone numbers, links, keywords)
    5. Generates human-like replies to keep conversation going
    6. Sends callback after 5 messages with scam detection
    
    Args:
        request: HoneypotRequest containing sessionId, message, history, metadata
        x_api_key: API key from request header
    
    Returns:
        HoneypotResponse with status and generated agent reply
    
    Raises:
        HTTPException: 401 if API key is invalid
    """
    
    # Validate API key
    if x_api_key != VALID_API_KEY:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key"
        )
    
    session_id = request.sessionId
    message_text = request.message.text
    
    logger.info(f"Incoming message - Session: {session_id}, Sender: {request.message.sender}")
    logger.debug(f"Message text: {message_text}")
    
    # Initialize session if it doesn't exist
    if session_id not in sessions:
        sessions[session_id] = {
            "message_count": 0,
            "scam_detected": False,
            "intelligence": {
                "upi_ids": [],
                "phone_numbers": [],
                "phishing_links": [],
                "suspicious_keywords": []
            },
            "created_at": datetime.now().isoformat(),
            "conversation_history": []
        }
        logger.info(f"New session created: {session_id}")
    
    # Increment message counter
    sessions[session_id]["message_count"] += 1
    
    # Store message in conversation history
    sessions[session_id]["conversation_history"].append({
        "sender": request.message.sender,
        "text": message_text,
        "timestamp": request.message.timestamp
    })
    
    # Detect scam in message
    if detect_scam(message_text):
        sessions[session_id]["scam_detected"] = True
    
    # Extract intelligence from message
    extracted = extract_intelligence(message_text)
    
    # Merge extracted intelligence into session
    for key, values in extracted.items():
        for value in values:
            if value not in sessions[session_id]["intelligence"][key]:
                sessions[session_id]["intelligence"][key].append(value)
    
    # Check if callback should be triggered
    # (After MESSAGE_THRESHOLD messages AND scam detected)
    if (sessions[session_id]["message_count"] >= MESSAGE_THRESHOLD and
        sessions[session_id]["scam_detected"]):
        
        send_callback(
            session_id,
            sessions[session_id]["scam_detected"],
            sessions[session_id]["message_count"],
            sessions[session_id]["intelligence"]
        )
    
    # Generate human-like reply
    reply = agent_reply()
    
    return HoneypotResponse(
        status="success",
        reply=reply
    )


@app.get("/health")
def health_check() -> Dict[str, str]:
    """
    Health check endpoint.
    
    Returns:
        Status: running
    """
    logger.debug("Health check requested")
    return {"status": "running"}


@app.get("/sessions")
def get_sessions() -> Dict[str, Any]:
    """
    Get all active sessions (for debugging/monitoring).
    
    Returns:
        Dictionary of all sessions with their state
    """
    return {
        "total_sessions": len(sessions),
        "sessions": sessions
    }


@app.get("/sessions/{session_id}")
def get_session(session_id: str) -> Dict[str, Any]:
    """
    Get details of a specific session.
    
    Args:
        session_id: The session ID to retrieve
    
    Returns:
        Session details or error message
    """
    if session_id not in sessions:
        raise HTTPException(status_code=404, detail="Session not found")
    
    return sessions[session_id]


if __name__ == "__main__":
    import uvicorn
    print("Starting Honeypot Scam Detection API...")
    print(f"Valid API Key: {VALID_API_KEY}")
    print(f"Callback URL: {CALLBACK_URL}")
    uvicorn.run(app, host="0.0.0.0", port=8000)
