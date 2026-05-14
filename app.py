from flask import Flask, render_template, request

from encryption.caesar import encrypt, decrypt

from packet_security.packet import create_packet

from packet_security.validator import validate_packet

from intrusion_detection.detector import detect_intrusion

from logs.logger import save_log, read_logs


app = Flask(__name__)


@app.route('/', methods=['GET', 'POST'])

def home():

    encrypted_text = ""

    decrypted_text = ""

    hash_value = ""

    timestamp = ""

    packet_status = ""

    alert_message = ""

    logs_data = read_logs()


    if request.method == 'POST':

        message = request.form['message']

        shift = int(request.form['shift'])

        action = request.form.get('action', 'encrypt')


        if action == "encrypt":

            encrypted_text = encrypt(message, shift)

            decrypted_text = ""


        elif action == "decrypt":

            decrypted_text = decrypt(message, shift)

            encrypted_text = ""


        packet = create_packet("Vector", message)

        is_secure = validate_packet(packet)

        alert_message = detect_intrusion(is_secure, message)


        if is_secure:

            packet_status = "SECURE"

        else:

            packet_status = "TAMPERED"


        hash_value = packet["hash"]

        timestamp = packet["timestamp"]


        log_message = f"""

MESSAGE: {message}

ENCRYPTED: {encrypted_text}

DECRYPTED: {decrypted_text}

STATUS: {packet_status}

ALERT: {alert_message}

TIME: {timestamp}

-------------------------

"""

        save_log(log_message)

        logs_data = read_logs()


    return render_template(

        "index.html",

        encrypted_text=encrypted_text,

        decrypted_text=decrypted_text,

        hash_value=hash_value,

        timestamp=timestamp,

        packet_status=packet_status,

        alert_message=alert_message,

        logs_data=logs_data

    )


if __name__ == "__main__":

    app.run(debug=True)