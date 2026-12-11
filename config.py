import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

HOST = "0.0.0.0"
SERVER_HOST = "127.0.0.1"
PORT = 5000

ENCODING = "utf-8"
RECV_SIZE = 4096
FILE_CHUNK_SIZE = 4096
HASH_CHUNK_SIZE = 4096

# Storage and log paths
SERVER_FILES_DIR = os.path.join(BASE_DIR, "server_files")
DOWNLOAD_DIR = os.path.join(BASE_DIR, "downloads")
LOG_FILE = os.path.join(BASE_DIR, "server.log")
SECURITY_LOG_FILE = os.path.join(BASE_DIR, "security.log")

# Validation and security limits
MAX_FILE_SIZE = 50 * 1024 * 1024
USERNAME_MIN_LENGTH = 3
USERNAME_MAX_LENGTH = 20
MAX_FILENAME_LENGTH = 100
MAX_MESSAGE_LENGTH = 500
MAX_LINE_LENGTH = 2048
ALLOWED_EXTENSIONS = {
    ".txt", ".md", ".csv", ".json", ".pdf", ".png", ".jpg",
    ".jpeg", ".gif", ".docx", ".xlsx", ".pptx", ".zip",
}