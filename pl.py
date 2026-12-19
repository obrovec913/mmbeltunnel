import socket
import threading
from flask import Flask, request, Response

# Настройки
TUNNEL_SERVER_HOST = "0.0.0.0"
TUNNEL_SERVER_PORT = 5432
HTTP_SERVER_HOST = "127.0.0.1"
HTTP_SERVER_PORT = 8080

app = Flask(__name__)
tunnel_socket = None  # Глобальная переменная для туннельного сокета


def start_web_server():
    """
    Запуск HTTP-сервера Flask.
    """
    print("Запуск веб-сервера...")
    app.run(host=HTTP_SERVER_HOST, port=HTTP_SERVER_PORT, threaded=True)


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"])
def handle_http_request(path):
    """
    Принимает HTTP-запрос от браузера, пересылает его через туннель и возвращает ответ.
    """
    global tunnel_socket
    if not tunnel_socket:
        return Response("Туннель не установлен", status=500)

    # Формируем HTTP-запрос в сыром виде
    http_request = f"{request.method} /{path} HTTP/1.1\r\n"
    http_request += "".join([f"{key}: {value}\r\n" for key, value in request.headers.items()])
    http_request += "\r\n"
    http_request = http_request.encode() + request.get_data()

    try:
        # Отправляем запрос через туннель
        tunnel_socket.sendall(http_request)

        # Получаем ответ от туннеля
        response_data = b""
        while True:
            chunk = tunnel_socket.recv(4096)
            if not chunk:
                break
            response_data += chunk

        # Возвращаем ответ клиенту
        return Response(response_data, status=200)

    except Exception as e:
        print(f"Ошибка при отправке через туннель: {e}")
        return Response("Ошибка при работе с туннелем", status=500)


def wait_for_tunnel_connection():
    """
    Ожидает подключения от сервера туннеля и сохраняет сокет.
    """
    global tunnel_socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind((TUNNEL_SERVER_HOST, TUNNEL_SERVER_PORT))
        server_socket.listen(1)
        print(f"Ожидание подключения туннеля на {TUNNEL_SERVER_HOST}:{TUNNEL_SERVER_PORT}...")
        tunnel_socket, addr = server_socket.accept()
        print(f"Соединение с сервером туннеля установлено: {addr}")

        # После подключения запускаем веб-сервер
        start_web_server()


if __name__ == "__main__":
    try:
        wait_for_tunnel_connection()
    except KeyboardInterrupt:
        print("Завершение работы.")
    finally:
        if tunnel_socket:
            tunnel_socket.close()
