from encryption.hashing import generate_hash


def validate_packet(packet):

    new_hash = generate_hash(packet["encrypted_message"])

    if new_hash == packet["hash"]:

        return True

    return False