from encryption.hashing import generate_hash
from datetime import datetime


def create_packet(sender, encrypted_message):

    packet = {

        "sender": sender,

        "encrypted_message": encrypted_message,

        "hash": generate_hash(encrypted_message),

        "timestamp": str(datetime.now())

    }

    return packet