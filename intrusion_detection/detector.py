attempts = 0


def detect_intrusion(is_secure, message):

    global attempts


    suspicious_words = [

        "hack",

        "attack",

        "virus",

        "malware",

        "breach"

    ]


    if not isinstance(message, str):

        return "SYSTEM SECURE"


    for word in suspicious_words:

        if word in message.lower():

            return "THREAT DETECTED"


    if not is_secure:

        attempts += 1

    else:

        attempts = 0


    if attempts >= 3:

        return "INTRUSION DETECTED"


    return "SYSTEM SECURE"