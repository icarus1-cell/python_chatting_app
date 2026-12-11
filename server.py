import logging
import os
import platform
import socket
import threading
from datetime import datetime
from config import HOST, PORT, SERVER_FILES_DIR, LOG_FILE, FILE_CHUNK_SIZE
from protocol import (LineReader, build_message, parse_message,
                      validate_command, frame_message, sha256_file)
from security import (
    ReceiveLimiter,
    SecurityError,
    get_upload_paths,
    normalize_command,
    resolve_safe_path,
    setup_security_logging,
    validate_message,
    validate_run_command,
    validate_upload,
    validate_username,
    verify_file_integrity,
)

clients: dict[socket.socket, str] = {}
clients_lock = threading.Lock()
send_locks: dict[socket.socket, threading.Lock] = {}


def list_server_files() -> list[str]:
    names = [n for n in os.listdir(SERVER_FILES_DIR)
             if os.path.isfile(os.path.join(SERVER_FILES_DIR, n)) and not n.endswith(".part")]
    return sorted(names)


def cmd_time() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def cmd_hostname() -> str:
    return socket.gethostname()


def cmd_server_info() -> str:
    return f"{platform.system()} {platform.release()}, Python {platform.python_version()}"


def cmd_list_files() -> str:
    return ",".join(list_server_files()) or "(no files)"


ALLOWED_COMMANDS = {
    "TIME": cmd_time,
    "HOSTNAME": cmd_hostname,
    "SERVER_INFO": cmd_server_info,
    "LIST_FILES": cmd_list_files,
}


def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.FileHandler(LOG_FILE, encoding="utf-8"), logging.StreamHandler()],
    )
    setup_security_logging()


def get_local_ip() -> str:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("8.8.8.8", 80))
        return probe.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        probe.close()


def send_line(sock: socket.socket, message: str) -> None:
    with clients_lock:
        lock = send_locks.get(sock)
    if lock is None:
        raise OSError("Client is not connected")
    with lock:
        sock.sendall(frame_message(message))


def send_file(sock: socket.socket, header: str, path: str) -> None:
    with clients_lock:
        lock = send_locks.get(sock)
    if lock is None:
        raise OSError("Client is not connected")
    with open(path, "rb") as file, lock:
        sock.sendall(frame_message(header))
        while True:
            chunk = file.read(FILE_CHUNK_SIZE)
            if not chunk:
                break
            sock.sendall(chunk)


def get_username(sock: socket.socket):
    with clients_lock:
        return clients.get(sock)


def broadcast(message: str, exclude: socket.socket | None = None) -> None:
    with clients_lock:
        targets = list(clients.keys())
    for sock in targets:
        if sock is exclude:
            continue
        try:
            send_line(sock, message)
        except OSError:
            try:
                sock.close()
            except OSError:
                pass


def handle_upload(sock: socket.socket, reader: LineReader, args: list[str]) -> None:
    username = get_username(sock)
    if not username:
        logging.warning("Upload rejected (not logged in)")
        send_line(sock, build_message("ERROR", "Please LOGIN first"))
        return
    filename, size_text, expected_hash = (a.strip() for a in args)
    expected_hash = expected_hash.lower()
    try:
        size = int(size_text)
    except ValueError:
        logging.warning("Upload failed from %s: invalid size %r", username, size_text)
        send_line(sock, build_message("ERROR", "Invalid file size"))
        return
    error = validate_upload(filename, size, expected_hash)
    if error:
        logging.warning("Upload rejected from %s (%s): %s", username, filename, error)
        send_line(sock, build_message("ERROR", error))
        return
    try:
        final_path, temp_path = get_upload_paths(filename, SERVER_FILES_DIR)
        limiter = ReceiveLimiter(size)
    except (SecurityError, FileExistsError) as exc:
        logging.warning("Upload rejected from %s (%s): %s", username, filename, exc)
        send_line(sock, build_message("ERROR", str(exc)))
        return
    logging.info("Upload started: %s uploads %s (%d bytes)", username, filename, size)
    send_line(sock, build_message("READY", filename))
    try:
        with open(temp_path, "wb") as file:
            for chunk in reader.read_chunks(size):
                limiter.add(len(chunk))
                file.write(chunk)
        limiter.finish()
    except ConnectionError:
        temp_path.unlink(missing_ok=True)
        logging.error("Upload interrupted: %s from %s", filename, username)
        raise
    except (SecurityError, OSError) as exc:
        temp_path.unlink(missing_ok=True)
        logging.error("Upload error for %s from %s: %s", filename, username, exc)
        send_line(sock, build_message("FILE_ERROR", filename, str(exc)))
        return
    result = verify_file_integrity(temp_path, expected_hash, expected_size=size)
    if result.ok:
        os.replace(temp_path, final_path)
        logging.info("Upload OK: %s from %s (SHA-256 %s)", filename, username, result.actual_hash)
        send_line(sock, build_message("FILE_OK", filename, result.actual_hash))
    else:
        temp_path.unlink(missing_ok=True)
        logging.error("Upload INTEGRITY ERROR: %s from %s (expected %s, got %s)",
                      filename, username, expected_hash, result.actual_hash)
        send_line(sock, build_message("FILE_ERROR", filename,
                                      result.error or "Integrity error: SHA-256 mismatch"))


def handle_download(sock: socket.socket, args: list[str]) -> None:
    username = get_username(sock)
    if not username:
        logging.warning("Download rejected (not logged in)")
        send_line(sock, build_message("ERROR", "Please LOGIN first"))
        return
    filename = args[0].strip()
    try:
        path = resolve_safe_path(filename, SERVER_FILES_DIR)
    except SecurityError as exc:
        logging.warning("Download rejected for %s (%s): %s", username, filename, exc)
        send_line(sock, build_message("ERROR", str(exc)))
        return
    if not path.is_file():
        logging.warning("Download failed: %s requested missing file %s", username, filename)
        send_line(sock, build_message("ERROR", f"File not found: {filename}"))
        return
    size = path.stat().st_size
    file_hash = sha256_file(str(path))
    logging.info("Download started: %s downloads %s (%d bytes, SHA-256 %s)",
                 username, filename, size, file_hash)
    send_file(sock, build_message("FILE", filename, size, file_hash), str(path))


def handle_command(sock: socket.socket, command: str, args: list[str]):
    if command == "LOGIN":
        username = args[0].strip()
        error = validate_username(username)
        if error:
            logging.warning("Login rejected (invalid username %r): %s", username, error)
            return build_message("ERROR", error), False
        with clients_lock:
            if sock in clients:
                return build_message("ERROR", "Already logged in"), False
            if username in clients.values():
                logging.warning("Login rejected (duplicate username): %s", username)
                return build_message("ERROR", "Username already in use"), False
            clients[sock] = username
        logging.info("Login: %s", username)
        broadcast(build_message("INFO", f"{username} joined"), exclude=sock)
        return build_message("OK", f"Welcome {username}"), False
    if command == "HELP":
        return build_message("HELP", "LOGIN,MSG,PRIVATE,USERS,LIST_FILES,UPLOAD,DOWNLOAD,RUN,LOGOUT"), False
    username = get_username(sock)
    if not username:
        logging.warning("Command %s rejected (client not logged in)", command)
        return build_message("ERROR", "Please LOGIN first"), False
    if command == "MSG":
        error = validate_message(args[0])
        if error:
            return build_message("ERROR", error), False
        logging.info("Public message from %s", username)
        broadcast(build_message("MSG", username, args[0]), exclude=sock)
        return build_message("OK", "Message sent"), False
    if command == "PRIVATE":
        target_name, text = args[0].strip(), args[1]
        error = validate_message(text)
        if error:
            return build_message("ERROR", error), False
        with clients_lock:
            target = next((s for s, n in clients.items() if n == target_name), None)
        if target is None:
            logging.warning("Private message failed: %s -> missing user %s", username, target_name)
            return build_message("ERROR", "User not found"), False
        try:
            send_line(target, build_message("PRIVATE", username, text))
        except OSError:
            return build_message("ERROR", "User not reachable"), False
        logging.info("Private message: %s -> %s", username, target_name)
        return build_message("OK", "Private message sent"), False
    if command == "USERS":
        with clients_lock:
            names = sorted(clients.values())
        logging.info("Users list requested by %s", username)
        return build_message("USERS", ",".join(names)), False
    if command == "LIST_FILES":
        logging.info("File list requested by %s", username)
        return build_message("FILES", cmd_list_files()), False
    if command == "RUN":
        error = validate_run_command(args[0])
        if error:
            logging.warning("Rejected command from %s: RUN %s", username, args[0])
            return build_message("ERROR", error), False
        name = normalize_command(args[0])
        function = ALLOWED_COMMANDS.get(name)
        if function is None:
            logging.warning("Rejected command from %s: RUN %s", username, args[0])
            return build_message("ERROR", f"Command not allowed: {args[0]}"), False
        output = function()
        logging.info("Command executed: %s ran %s", username, name)
        return build_message("RESULT", name, output), False
    if command == "FILE_OK":
        logging.info("Download verified by %s: %s (SHA-256 match)", username, args[0].strip())
        return None, False
    if command == "FILE_ERROR":
        logging.error("Download INTEGRITY ERROR reported by %s: %s", username, args[0].strip())
        return None, False
    if command == "LOGOUT":
        return build_message("OK", "Goodbye"), True
    return build_message("ERROR", "Unhandled command"), False


def remove_client(sock: socket.socket, clean_logout: bool = False) -> None:
    with clients_lock:
        username = clients.pop(sock, None)
        send_locks.pop(sock, None)
    try:
        sock.close()
    except OSError:
        pass
    if username:
        event = "Logout" if clean_logout else "Connection lost"
        logging.info("%s: %s", event, username)
        broadcast(build_message("INFO", f"{username} left"))


def handle_client(sock: socket.socket, address) -> None:
    reader = LineReader(sock)
    clean_logout = False
    try:
        while True:
            raw = reader.read_line()
            command, args = parse_message(raw)
            if not command:
                continue
            ok, error = validate_command(command, args)
            if not ok:
                logging.warning("Invalid request from %s: %r (%s)", address, raw, error)
                send_line(sock, error)
                continue
            try:
                if command == "UPLOAD":
                    handle_upload(sock, reader, args)
                    continue
                if command == "DOWNLOAD":
                    handle_download(sock, args)
                    continue
                reply, close_now = handle_command(sock, command, args)
            except (ConnectionError, OSError):
                raise
            except Exception:
                logging.exception("Error processing %s from %s", command, address)
                send_line(sock, build_message("ERROR", "Server error while processing request"))
                continue
            if reply is not None:
                send_line(sock, reply)
            if close_now:
                clean_logout = True
                return
    except (ConnectionError, OSError) as error:
        logging.info("Connection closed from %s: %s", address, error)
    except Exception:
        logging.exception("Unexpected error with client %s", address)
    finally:
        remove_client(sock, clean_logout)
        logging.info("Disconnected: %s", address)


def main() -> None:
    setup_logging()
    os.makedirs(SERVER_FILES_DIR, exist_ok=True)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((HOST, PORT))
    except OSError as error:
        logging.error("Could not bind to %s:%d (%s)", HOST, PORT, error)
        print(f"Error: Port {PORT} is already in use.")
        server.close()
        return
    server.listen()
    server.settimeout(1.0)
    local_ip = get_local_ip()
    logging.info("Server started on %s:%d (clients connect to %s:%d)",
                 HOST, PORT, local_ip, PORT)
    print(f"Server listening on {HOST}:{PORT}...")
    print(f"Clients should connect to: {local_ip}:{PORT}")
    try:
        while True:
            try:
                client_socket, address = server.accept()
            except socket.timeout:
                continue
            logging.info("Connected: %s", address)
            with clients_lock:
                send_locks[client_socket] = threading.Lock()
            threading.Thread(
                target=handle_client,
                args=(client_socket, address),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        logging.info("Server stopped")
    finally:
        server.close()


if __name__ == "__main__":
    main()