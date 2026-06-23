import socket
import json
import logging
import threading
import os
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s: %(message)s')

class DFSMasterServer:
    def __init__(self, host='0.0.0.0', port=8443):
        self.host = host
        self.port = port
        self.SHARED_SECRET = b"SuperSecretPreSharedKeyForAES256"  # 32 bytes
        
        # Mapping of authorized Debian nodes and their respective LUKS keys
        self.DATABASE = {
            "Debian_Node_03": "edgedevice2",
            "Debian_Node_04": "edgedevice3",
            "Debian_Node_05": "edgedevice4",
        }
        
        # Replication storage directory on the Windows HDD
        self.STORAGE_DIR = r"F:\DFS replica server"
        try:
            os.makedirs(self.STORAGE_DIR, exist_ok=True)
            logging.info(f"[+] Replication directory is ready: {self.STORAGE_DIR}")
        except Exception as e:
            logging.error(f"[-] Failed to create directory on drive F: {e}")
        
        # In-memory distributed file index
        self.FILE_INDEX = {} 
        self.index_lock = threading.Lock()

    def encrypt_data(self, plain_text: bytes) -> dict:
        iv = get_random_bytes(16)
        cipher = AES.new(self.SHARED_SECRET, AES.MODE_CBC, iv)
        encrypted_bytes = cipher.encrypt(pad(plain_text, AES.block_size))
        return {"iv": iv.hex(), "payload": encrypted_bytes.hex()}

    def decrypt_data(self, cipher_data: dict) -> bytes:
        iv = bytes.fromhex(cipher_data["iv"])
        payload = bytes.fromhex(cipher_data["payload"])
        cipher = AES.new(self.SHARED_SECRET, AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(payload), AES.block_size)

    def get_primary_node(self, filename: str) -> str:
        """Determines the target node using the hash % N formula"""
        nodes = list(self.DATABASE.keys())
        file_hash = abs(hash(filename))
        node_index = file_hash % len(nodes)
        return nodes[node_index]

    def handle_client(self, client_socket):
        try:
            client_socket.settimeout(15)
            raw_data = client_socket.recv(4096).decode('utf-8')
            if not raw_data:
                return
                
            packet = json.loads(raw_data)
            action = packet.get("action")
            
            # 1. Heartbeat check (Ping)
            if action == "ping":
                response = {"status": "PONG"}
                client_socket.send(json.dumps(response).encode('utf-8'))
                return

            # 2. Key Exchange & Authentication Handshake
            elif action == "init_handshake":
                device_id = packet.get("device_id")
                client_nonce = packet.get("nonce")
                logging.info(f"[*] Handshake requested by device: {device_id}")

                if device_id not in self.DATABASE:
                    logging.warning(f"[-] Unauthorized device_id: {device_id}")
                    client_socket.close()
                    return

                server_nonce = get_random_bytes(16).hex()
                server_data = {"client_nonce": client_nonce, "server_nonce": server_nonce}
                encrypted_server_data = self.encrypt_data(json.dumps(server_data).encode('utf-8'))
                client_socket.send(json.dumps(encrypted_server_data).encode('utf-8'))

                raw_confirmation = client_socket.recv(4096).decode('utf-8')
                confirmation_packet = json.loads(raw_confirmation)
                decrypted_confirmation = json.loads(self.decrypt_data(confirmation_packet).decode('utf-8'))

                if decrypted_confirmation.get("server_nonce") != server_nonce:
                    logging.error(f"[-] Validation failed for node {device_id} (Nonce mismatch)!")
                    client_socket.close()
                    return

                logging.info(f"[+] Node {device_id} successfully authenticated!")
                
                luks_key = self.DATABASE[device_id]
                key_payload = {"status": "AUTH_OK", "luks_key": luks_key}
                encrypted_key_packet = self.encrypt_data(json.dumps(key_payload).encode('utf-8'))
                client_socket.send(json.dumps(encrypted_key_packet).encode('utf-8'))
                return

            # 3. Synchronize global index with the node agent
            elif action == "get_index":
                with self.index_lock:
                    encrypted_index = self.encrypt_data(json.dumps(self.FILE_INDEX).encode('utf-8'))
                client_socket.send(json.dumps(encrypted_index).encode('utf-8'))
                return

            # 4. Handle file upload (Replication to Windows storage)
            elif action == "upload_file":
                filename = packet.get("filename")
                filesize = packet.get("size")
                
                client_socket.send(json.dumps({"status": "READY"}).encode('utf-8'))
                
                server_file_path = os.path.join(self.STORAGE_DIR, filename)
                os.makedirs(os.path.dirname(server_file_path), exist_ok=True)
                
                received_bytes = 0
                with open(server_file_path, "wb") as f:
                    while received_bytes < filesize:
                        chunk = client_socket.recv(4096)
                        if not chunk:
                            break
                        f.write(chunk)
                        received_bytes += len(chunk)
                
                primary_node = self.get_primary_node(filename)
                with self.index_lock:
                    self.FILE_INDEX[filename] = {
                        "size": filesize,
                        "primary_node": primary_node
                    }
                
                logging.info(f"[+] File replicated: {filename} ({filesize} bytes). Assigned primary node: {primary_node}")
                client_socket.send(json.dumps({"status": "SUCCESS"}).encode('utf-8'))
                return

            # 5. Handle file download (Serving files to non-primary nodes)
            elif action == "download_file":
                filename = packet.get("filename")
                server_file_path = os.path.join(self.STORAGE_DIR, filename)
                
                if not os.path.exists(server_file_path):
                    client_socket.send(json.dumps({"status": "NOT_FOUND"}).encode('utf-8'))
                    return
                
                filesize = os.path.getsize(server_file_path)
                client_socket.send(json.dumps({"status": "FOUND", "size": filesize}).encode('utf-8'))
                
                ack = json.loads(client_socket.recv(1024).decode('utf-8'))
                if ack.get("status") == "START":
                    with open(server_file_path, "rb") as f:
                        while chunk := f.read(4096):
                            client_socket.sendall(chunk)
                return

        except Exception as e:
            logging.error(f"[-] Socket session error: {str(e)}")
        finally:
            client_socket.close()

    def start(self):
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen(15)
        logging.info(f"[+] DFS Master Server running on port {self.port}...")

        try:
            while True:
                client_sock, client_address = server_socket.accept()
                client_thread = threading.Thread(
                    target=self.handle_client, 
                    args=(client_sock,), 
                    daemon=True
                )
                client_thread.start()
        except KeyboardInterrupt:
            logging.info("[!] Server execution stopped by user.")
        finally:
            server_socket.close()

if __name__ == "__main__":
    server = DFSMasterServer()
    server.start()