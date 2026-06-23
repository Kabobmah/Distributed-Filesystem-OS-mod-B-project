import socket
import json
import os
import sys
import time
import subprocess
import threading
import hashlib

from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import pad, unpad
from Cryptodome.Random import get_random_bytes
# Используем PollingObserver для стабильной работы watchdog внутри виртуалки
from watchdog.observers.polling import PollingObserver as Observer
from watchdog.events import FileSystemEventHandler

class NodeWatchdog(FileSystemEventHandler):
    def __init__(self, agent_instance):
        self.agent = agent_instance

    def on_created(self, event): # Изменили обратно на on_created для теста
        if event.is_directory:
            return
        filename = os.path.relpath(event.src_path, self.agent.mount_point)
        if filename.startswith(".") or "/." in filename:
            return

        # Временно отключаем IF шардинга, чтобы увидеть ЛЮБОЙ файл
        print(f"[Watchdog] New local file detected: {filename}. Initiating replication...")
        threading.Thread(target=self.agent.upload_file, args=(filename,), daemon=True).start()

class DFSNodeAgent:
    def __init__(self, server_ip='192.168.56.1', server_port=8443):
        self.server_ip = server_ip
        self.server_port = server_port
        self.SHARED_SECRET = b"SuperSecretPreSharedKeyForAES256"
        
        self.device_name = "sdb"  
        self.device = f"/dev/{self.device_name}"
        self.mapper = "my_secret_disk"
        
        self.local_storage = "/mnt/crypto_storage"
        self.mount_point = "/mnt/shared"
        
        # Меняйте этот ID на каждой ВМ (Debian_Node_03, Debian_Node_04, Debian_Node_05)
        self.device_id = "Debian_Node_03" 
        
        self.is_mounted = False
        self.observer = None

    def check_root(self):
        if os.geteuid() != 0:
            print("[-] Execution denied. This script must be run with sudo privileges!")
            sys.exit(1)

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

    def is_primary_node(self, filename: str) -> bool:
        nodes = ["Debian_Node_03", "Debian_Node_04", "Debian_Node_05"]
        # Заменяем hash() на стабильный md5, чтобы распределение совпадало с Windows
        hash_object = hashlib.md5(filename.encode('utf-8'))
        file_hash = int(hash_object.hexdigest(), 16)
        node_index = file_hash % len(nodes)
        return nodes[node_index] == self.device_id

    def send_request(self, packet: dict) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self.server_ip, self.server_port))
        sock.send(json.dumps(packet).encode('utf-8'))
        return sock

    def mount_luks(self, luks_key):
        print("[*] Passing key material to kernel LUKS subsystem...")
        try:
            os.makedirs(self.local_storage, exist_ok=True)
            os.makedirs(self.mount_point, exist_ok=True)
            
            # 1. Открытие LUKS контейнера
            open_cmd = f"echo -n '{luks_key}' | cryptsetup open {self.device} {self.mapper} --key-file -"
            subprocess.run(open_cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
            # 2. Монтирование открытого LUKS в crypto_storage
            mount_cmd = f"mount /dev/mapper/{self.mapper} {self.local_storage}"
            subprocess.run(mount_cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
            # 3. Аппаратный BIND MOUNT (связываем хранилище с общей папкой для работы watchdog)
            bind_cmd = f"mount --bind {self.local_storage} {self.mount_point}"
            subprocess.run(bind_cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            
            self.is_mounted = True
            print(f"[+] Secure storage successfully mounted and bound to {self.mount_point}")
            
            self.start_dfs_logic()

        except subprocess.CalledProcessError as e:
            print(f"[-] Storage deployment failed: {e}")
            self.emergency_lock(exit_program=True)

    def start_dfs_logic(self):
        self.observer = Observer()
        self.observer.schedule(NodeWatchdog(self), path=self.mount_point, recursive=True)
        self.observer.start()
        
        threading.Thread(target=self.sync_and_heartbeat_loop, daemon=True).start()

    def sync_and_heartbeat_loop(self):
        while self.is_mounted:
            try:
                # 1. Connectivity Check
                sock = self.send_request({"action": "ping"})
                res = json.loads(sock.recv(1024).decode('utf-8'))
                sock.close()
                if res.get("status") != "PONG":
                    raise Exception("Invalid server heartbeat response")

                # 2. Get Global Cluster Index
                sock = self.send_request({"action": "get_index"})
                raw_res = json.loads(sock.recv(4096).decode('utf-8'))
                decrypted_index = json.loads(self.decrypt_data(raw_res).decode('utf-8'))
                sock.close()

                self.build_virtual_tree(decrypted_index)
                time.sleep(5)
            except Exception as e:
                print(f"[🚨] Connection to Master Server lost! Reason: {e}")
                self.emergency_lock(exit_program=True)

    def build_virtual_tree(self, server_index: dict):
        for filename, info in server_index.items():
            target_path = os.path.join(self.mount_point, filename)
            os.makedirs(os.path.dirname(target_path), exist_ok=True)

            if info["primary_node"] == self.device_id:
                real_path = os.path.join(self.local_storage, filename)
                if os.path.exists(real_path) and not os.path.exists(target_path):
                    os.link(real_path, target_path)
            else:
                if not os.path.exists(target_path):
                    with open(target_path, "w") as f:
                        f.write(f"__DFS_REMOTE__:{filename}")

    def upload_file(self, filename):
        import traceback
        try:
            # Читаем файл из виртуальной папки монтирования
            local_path = os.path.join(self.mount_point, filename)
            
            # Небольшое ожидание дескриптора ОС
            time.sleep(0.3) 
            
            if not os.path.exists(local_path): 
                print(f"[-] File not found on client path: {local_path}")
                return
            
            filesize = os.path.getsize(local_path)
            print(f"[*] Initiating replication for {filename} ({filesize} bytes)...")
            
            sock = self.send_request({"action": "upload_file", "filename": filename, "size": filesize})
            
            raw_status = sock.recv(1024).decode('utf-8')
            if not raw_status:
                print("[-] Server closed connection during upload request.")
                sock.close()
                return
                
            status = json.loads(raw_status)
            print(f"[*] Server status response: {status}")
            
            if status.get("status") == "READY":
                print(f"[*] Uploading bytes to Master Server...")
                with open(local_path, "rb") as f:
                    while chunk := f.read(4096):
                        sock.sendall(chunk)
                
                res = json.loads(sock.recv(1024).decode('utf-8'))
                if res.get("status") == "SUCCESS":
                    print(f"[+] File {filename} successfully replicated to Master Server.")
            sock.close()
        except Exception as e:
            print(f"[-] CRITICAL ERROR during upload of {filename}: {e}")
            traceback.print_exc()

    def emergency_lock(self, exit_program=True):
        print(f"\n[🚨] EMERGENCY LOCK ACTIVATED FOR DEVICE {self.device_name}...")
        
        if self.observer:
            self.observer.stop()
            
        subprocess.run("sync", shell=True)
        
        # Безопасно размонтируем обе связанные точки монтирования
        subprocess.run(f"umount -f -l {self.mount_point}", shell=True, stderr=subprocess.DEVNULL)
        subprocess.run(f"umount -f -l {self.local_storage}", shell=True, stderr=subprocess.DEVNULL)

        subprocess.run("pkill -9 -x thunar", shell=True, stderr=subprocess.DEVNULL)
        subprocess.run("pkill -9 -f gvfs", shell=True, stderr=subprocess.DEVNULL)
        time.sleep(0.2)

        subprocess.run(f"cryptsetup close {self.mapper}", shell=True, stderr=subprocess.DEVNULL)
        subprocess.run(f"dmsetup remove {self.mapper}", shell=True, stderr=subprocess.DEVNULL)
        subprocess.run(f"blockdev --flushbufs {self.device}", shell=True, stderr=subprocess.DEVNULL)

        print("[+] Cache purged. LUKS device locked down. Node isolation complete.")
        self.is_mounted = False
        if exit_program:
            sys.exit(0)

    def init_handshake(self):
        print(f"[*] Connecting to DFS Master Server at {self.server_ip}:{self.server_port}...")
        try:
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.connect((self.server_ip, self.server_port))

            client_nonce = get_random_bytes(16).hex()
            handshake_packet = {"action": "init_handshake", "device_id": self.device_id, "nonce": client_nonce}
            client_socket.send(json.dumps(handshake_packet).encode('utf-8'))

            raw_server_packet = client_socket.recv(4096).decode('utf-8')
            server_packet = json.loads(raw_server_packet)
            decrypted_server_data = json.loads(self.decrypt_data(server_packet).decode('utf-8'))

            if decrypted_server_data.get("client_nonce") != client_nonce:
                print("[-] Handshake security error: Server nonce mismatch.")
                client_socket.close()
                self.emergency_lock(exit_program=True)

            server_nonce = decrypted_server_data.get("server_nonce")
            print("[+] Master Server cryptographic identity verified.")
            
            confirmation_payload = {"server_nonce": server_nonce}
            encrypted_confirmation = self.encrypt_data(json.dumps(confirmation_payload).encode('utf-8'))
            client_socket.send(json.dumps(encrypted_confirmation).encode('utf-8'))
            
            raw_key_packet = client_socket.recv(4096).decode('utf-8')
            key_packet = json.loads(raw_key_packet)
            decrypted_key_data = json.loads(self.decrypt_data(key_packet).decode('utf-8'))
            
            if decrypted_key_data.get("status") == "AUTH_OK":
                print("[+] Node authenticated successfully. LUKS volume key received.")
                luks_key = decrypted_key_data.get("luks_key")
                client_socket.close()
                
                self.emergency_lock(exit_program=False)
                self.mount_luks(luks_key)
            else:
                print("[-] Access denied by Master Server.")
                client_socket.close()
                self.emergency_lock(exit_program=True)
                
        except Exception as e:
            print(f"[-] Connection error: {e}")
            self.emergency_lock(exit_program=True)

if __name__ == "__main__":
    agent = DFSNodeAgent(server_ip='192.168.56.1') 
    agent.check_root()
    agent.init_handshake()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        agent.emergency_lock(exit_program=True)
