def save_log(message):

    file = open("logs/security_log.txt", "a")

    file.write(message + "\n")

    file.close()


def read_logs():

    file = open("logs/security_log.txt", "r")

    data = file.readlines()

    file.close()

    return data
