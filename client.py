import os
import socket
import sys
import threading
import time
from config import SERVER_HOST, PORT, DOWNLOAD_DIR, FILE_CHUNK_SIZE
from protocol import LineReader, frame_message, sha256_file

send_lock = threading.Lock()
pending_uploads: dict[str, str] = {}
stopping = threading.Event()


def send_to_server(sock: socket.socket, message: str) -> None:
    with send_lock:
        sock.sendall(frame_message(message))


def show(text: str) -> None:
    print("\n<", text)
    print("> ", end="", flush=True)


def receive_download(sock, reader, filename, size, expected_hash) -> None:
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)
    path = os.path.join(DOWNLOAD_DIR, os.path.basename(filename))
    temp_path = path + ".part"
    try:
        with open(temp_path, "wb") as file:
            for chunk in reader.read_chunks(size):
                file.write(chunk)
    except (ConnectionError, OSError):
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise
    actual_hash = sha256_file(temp_path)
    if actual_hash == expected_hash.lower():
        os.replace(temp_path, path)
        show(f"FILE_OK|{filename} saved to {path}\n"
             f"  Expected SHA-256: {expected_hash}\n"
             f"  Actual SHA-256:   {actual_hash}\n"
             f"  Hashes match - download complete.")
        send_to_server(sock, f"FILE_OK|{filename}")
    else:
        os.remove(temp_path)
        show(f"FILE_ERROR|{filename} - Integrity error: SHA-256 mismatch!\n"
             f"  Expected SHA-256: {expected_hash}\n"
             f"  Actual SHA-256:   {actual_hash}\n"
             f"  Download failed and the file was deleted.")
        send_to_server(sock, f"FILE_ERROR|{filename}")


def send_upload(sock: socket.socket, filename: str) -> None:
    path = pending_uploads.pop(filename, None)
    if path is None:
        return
    with send_lock:
        with open(path, "rb") as file:
            while True:
                chunk = file.read(FILE_CHUNK_SIZE)
                if not chunk:
                    break
                sock.sendall(chunk)


def receive_messages(sock: socket.socket) -> None:
    reader = LineReader(sock)
    try:
        while True:
            message = reader.read_line()
            if not message:
                continue
            parts = message.split("|")
            if parts[0] == "FILE" and len(parts) == 4 and parts[2].isdigit():
                receive_download(sock, reader, parts[1], int(parts[2]), parts[3])
            elif parts[0] == "READY" and len(parts) == 2:
                send_upload(sock, parts[1])
            elif parts[0] == "FILE_OK" and len(parts) == 3:
                show(f"Upload complete: {parts[1]}\n"
                     f"  Server SHA-256: {parts[2]}\n"
                     f"  Hashes match - upload verified.")
            elif parts[0] == "FILE_ERROR" and len(parts) >= 2:
                show(f"Upload FAILED: {parts[1]} - {'|'.join(parts[2:])}")
            else:
                show(message)
    except ConnectionError:
        if not stopping.is_set():
            print("\nServer disconnected.")
    except OSError:
        pass


def prepare_upload(message: str):
    path = message.split("|", 1)[1].strip().strip('"')
    if not os.path.isfile(path):
        print("File not found:", path)
        return None
    filename = os.path.basename(path)
    size = os.path.getsize(path)
    file_hash = sha256_file(path)
    pending_uploads[filename] = path
    print(f"Local SHA-256 of {filename}: {file_hash}")
    return f"UPLOAD|{filename}|{size}|{file_hash}"


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else SERVER_HOST
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.connect((host, PORT))
    except (ConnectionRefusedError, OSError):
        print("Could not connect. Make sure server.py is running.")
        return

    threading.Thread(target=receive_messages, args=(sock,), daemon=True).start()

    print(f"Connected to {host}:{PORT}.")
    print("Commands:")
    print("  LOGIN|name")
    print("  MSG|text")
    print("  PRIVATE|name|text")
    print("  USERS")
    print("  LIST_FILES")
    print("  UPLOAD|path/to/file")
    print("  DOWNLOAD|filename")
    print("  RUN|TIME   (TIME, HOSTNAME, SERVER_INFO, LIST_FILES)")
    print("  HELP")
    print("  LOGOUT")

    try:
        while True:
            message = input("> ").strip()
            if not message:
                continue
            if message.upper().startswith("UPLOAD|"):
                message = prepare_upload(message)
                if message is None:
                    continue
            send_to_server(sock, message)
            if message.upper() == "LOGOUT":
                time.sleep(0.5)
                break
    except (KeyboardInterrupt, EOFError, OSError):
        pass
    finally:
        stopping.set()
        sock.close()


if __name__ == "__main__":
    main()