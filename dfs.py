import os
import sys
import time
import json
import base64
import hashlib
import threading
import argparse
import errno
import stat as statmod
import socket
from xmlrpc.server import SimpleXMLRPCServer, SimpleXMLRPCRequestHandler
from xmlrpc.client import ServerProxy

from fuse import FUSE, FuseOSError, Operations

# ─────────────────────────────────────────────
# Cluster-wide constants
# ─────────────────────────────────────────────
REPLICATION  = 2
TOTAL_RAW_GB = 60
USABLE_GB    = TOTAL_RAW_GB // REPLICATION   # 30 GB reported to OS
BLOCK_SIZE   = 4096
USABLE_BYTES = USABLE_GB * 1024 ** 3
LOCK_TTL     = 10    # seconds before a stale write lock expires
WRITE_RETRY  = 5     # lock-acquire attempts before giving up

socket.setdefaulttimeout(3)


# ─────────────────────────────────────────────
# XML-RPC helpers
# ─────────────────────────────────────────────
class _QuietHandler(SimpleXMLRPCRequestHandler):
    """Suppress per-request HTTP log lines."""
    def log_message(self, *a, **kw):
        pass


# ─────────────────────────────────────────────
# Core node — RPC server + cluster logic
# ─────────────────────────────────────────────
class DFSNode:
    """
    One instance runs per VM.  Responsibilities:
      • answer XML-RPC calls from peer nodes
      • own the authoritative metadata table (persisted to _meta.json)
      • manage local chunk storage under data_dir
      • run the background gossip / heartbeat loop
    """

    def __init__(self, node_id: str, peers: dict, data_dir: str):
        self.node_id   = node_id
        self.peers     = peers                    # {id: "ip:port"}
        self.all_nodes = list(peers.keys())
        self.data_dir  = data_dir
        os.makedirs(data_dir, exist_ok=True)

        self.alive         = {n: True for n in self.all_nodes}
        self.meta_lock     = threading.RLock()
        self.locks         = {}                   # {filename: (owner, timestamp)}
        self.lock_lock     = threading.Lock()
        self._proxy_cache  = {}

        # ── persistent metadata ──────────────────
        self.meta_path = os.path.join(data_dir, '_meta.json')
        self.meta      = self._load_meta()        # load from disk first
        self._recover_orphaned_chunks()           # then patch missing entries

    # ─────────────────────────────────────────
    # Metadata persistence
    # ─────────────────────────────────────────
    def _load_meta(self) -> dict:
        """
        Read _meta.json from data_dir on startup.
        Returns {} if the file does not exist or is corrupt.
        """
        if os.path.exists(self.meta_path):
            try:
                with open(self.meta_path, 'r') as f:
                    data = json.load(f)
                print(f"[{self.node_id}] Loaded {len(data)} metadata "
                      f"entries from disk.")
                return data
            except (json.JSONDecodeError, OSError) as exc:
                print(f"[{self.node_id}] WARNING: cannot read "
                      f"{self.meta_path}: {exc} — starting fresh.")
        return {}

    def _save_meta(self):
        """
        Atomically write self.meta to _meta.json.
        Uses a tmp file + os.replace() so a mid-write crash never
        produces a truncated or corrupt JSON file.
        Must be called while self.meta_lock is already held.
        """
        tmp = self.meta_path + '.tmp'
        try:
            with open(tmp, 'w') as f:
                json.dump(self.meta, f)
            os.replace(tmp, self.meta_path)
        except OSError as exc:
            print(f"[{self.node_id}] WARNING: failed to persist "
                  f"metadata: {exc}")

    def _recover_orphaned_chunks(self):
        """
        Scan data_dir for chunk files that exist on disk but have no
        entry in meta — e.g. because the process was killed between
        writing the chunk and writing the JSON, or meta.json was deleted.

        Reconstructs a minimal version-1 entry for each orphan so it
        re-appears in readdir immediately.  The gossip loop will
        overwrite version-1 with the real authoritative version from a
        live peer within 2 seconds if a better version exists.
        """
        recovered = 0
        for fname in os.listdir(self.data_dir):
            if fname.startswith('_'):
                continue                          # skip _meta.json, etc.
            logical = fname.replace('__', '/')
            if logical not in self.meta:
                full = os.path.join(self.data_dir, fname)
                try:
                    self.meta[logical] = {
                        'size':     os.path.getsize(full),
                        'version':  1,
                        'mtime':    os.path.getmtime(full),
                        'replicas': [self.node_id],
                    }
                    recovered += 1
                except OSError:
                    pass
        if recovered:
            print(f"[{self.node_id}] Recovered {recovered} orphaned "
                  f"chunk(s) from data_dir.")
            with self.meta_lock:
                self._save_meta()

    # ─────────────────────────────────────────
    # Internal helpers
    # ─────────────────────────────────────────
    def proxy(self, node_id: str) -> ServerProxy:
        if node_id not in self._proxy_cache:
            self._proxy_cache[node_id] = ServerProxy(
                f"http://{self.peers[node_id]}/", allow_none=True)
        return self._proxy_cache[node_id]

    def alive_nodes(self) -> list:
        return [n for n, ok in self.alive.items() if ok]

    def replicas_for(self, filename: str) -> list:
        """
        Rendezvous / Highest-Random-Weight hashing.
        Ranks all nodes by sha1(node_id + filename) and returns the
        top REPLICATION alive nodes.  Deterministic, no ring state needed.
        """
        ranked = sorted(
            self.all_nodes,
            key=lambda n: hashlib.sha1(
                (n + filename).encode()).hexdigest())
        alive = set(self.alive_nodes())
        return [n for n in ranked if n in alive][:REPLICATION]

    def local_path(self, filename: str) -> str:
        """Map a logical filename to an absolute path in data_dir."""
        return os.path.join(self.data_dir, filename.replace('/', '__'))

    # ─────────────────────────────────────────
    # RPC — heartbeat
    # ─────────────────────────────────────────
    def ping(self) -> bool:
        return True

    # ─────────────────────────────────────────
    # RPC — metadata exchange
    # ─────────────────────────────────────────
    def get_meta_snapshot(self) -> dict:
        with self.meta_lock:
            return self.meta.copy()

    def push_meta(self, remote_meta: dict) -> bool:
        """
        Merge incoming metadata from a peer.
        A remote entry wins only when its version is strictly higher
        than what we already hold — last writer (by version) wins.
        Persists to disk if any entry was actually updated.
        """
        changed = False
        with self.meta_lock:
            for fname, info in remote_meta.items():
                local = self.meta.get(fname)
                if local is None or info['version'] > local['version']:
                    self.meta[fname] = info
                    changed = True
            if changed:
                self._save_meta()
        return True

    def announce_meta(self, filename: str, info: dict) -> bool:
        """
        Synchronous broadcast called by the writer immediately after a
        successful write.  Updates + persists local meta first, then
        pushes to every alive peer so the directory listing on all VMs
        updates within one network round-trip (not waiting for gossip).
        """
        with self.meta_lock:
            self.meta[filename] = info
            self._save_meta()
        for n in self.all_nodes:
            if n == self.node_id or not self.alive.get(n):
                continue
            try:
                self.proxy(n).push_meta({filename: info})
            except Exception:
                pass
        return True

    # ─────────────────────────────────────────
    # RPC — chunk I/O
    # ─────────────────────────────────────────
    def store_chunk(self, filename: str, data_b64: str,
                    version: int) -> bool:
        """
        Write raw bytes to local storage and update + persist metadata.
        Both the chunk file and the metadata JSON are on disk before
        this call returns — the two together form a durable write.
        """
        data = base64.b64decode(data_b64)
        with open(self.local_path(filename), 'wb') as f:
            f.write(data)
        with self.meta_lock:
            info     = self.meta.get(filename, {})
            replicas = set(info.get('replicas', []))
            replicas.add(self.node_id)
            info.update({
                'size':     len(data),
                'version':  version,
                'mtime':    time.time(),
                'replicas': list(replicas),
            })
            self.meta[filename] = info
            self._save_meta()   # ← atomic flush: chunk + meta both durable
        return True

    def fetch_chunk(self, filename: str):
        """Return base64-encoded chunk bytes, or None if not held locally."""
        p = self.local_path(filename)
        if not os.path.exists(p):
            return None
        with open(p, 'rb') as f:
            return base64.b64encode(f.read()).decode()

    def delete_chunk(self, filename: str) -> bool:
        """Remove the local chunk file and purge the metadata entry."""
        p = self.local_path(filename)
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass
        with self.meta_lock:
            self.meta.pop(filename, None)
            self._save_meta()
        return True

    # ─────────────────────────────────────────
    # RPC — distributed lock
    # ─────────────────────────────────────────
    def acquire_lock(self, filename: str, requester: str) -> bool:
        """
        Grant a write lock for filename to requester.
        Refuses if another owner holds a non-expired lock.
        Lock state lives only in RAM — a crashed node's locks
        expire automatically via LOCK_TTL.
        """
        with self.lock_lock:
            entry = self.locks.get(filename)
            now   = time.time()
            if (entry
                    and (now - entry[1]) < LOCK_TTL
                    and entry[0] != requester):
                return False
            self.locks[filename] = (requester, now)
            return True

    def release_lock(self, filename: str, requester: str) -> bool:
        with self.lock_lock:
            entry = self.locks.get(filename)
            if entry and entry[0] == requester:
                del self.locks[filename]
            return True

    # ─────────────────────────────────────────
    # Background gossip / heartbeat
    # ─────────────────────────────────────────
    def gossip_loop(self):
        """
        Runs forever in a daemon thread.  Every 2 seconds:
          1. Ping each peer → mark alive/dead.
          2. On peer revival → bidirectional metadata resync.
          3. Full metadata pull from all alive peers (eventual
             consistency safety net for any missed announce_meta call).
        """
        while True:
            for n in self.all_nodes:
                if n == self.node_id:
                    continue
                try:
                    self.proxy(n).ping()
                    was_dead    = not self.alive[n]
                    self.alive[n] = True
                    if was_dead:
                        # node just rejoined — exchange full snapshots
                        try:
                            remote = self.proxy(n).get_meta_snapshot()
                            self.push_meta(remote)
                            self.proxy(n).push_meta(
                                self.get_meta_snapshot())
                        except Exception:
                            pass
                except Exception:
                    self.alive[n] = False

            # periodic full resync with every alive peer
            for n in self.all_nodes:
                if n != self.node_id and self.alive.get(n):
                    try:
                        remote = self.proxy(n).get_meta_snapshot()
                        self.push_meta(remote)
                    except Exception:
                        pass

            time.sleep(2)


def _serve_rpc(node: DFSNode, port: int):
    """Expose all RPC methods via SimpleXMLRPCServer (blocking)."""
    srv = SimpleXMLRPCServer(
        ('0.0.0.0', port),
        requestHandler=_QuietHandler,
        allow_none=True,
        logRequests=False)
    for name in (
        'ping',
        'get_meta_snapshot', 'push_meta', 'announce_meta',
        'store_chunk', 'fetch_chunk', 'delete_chunk',
        'acquire_lock', 'release_lock',
    ):
        srv.register_function(getattr(node, name), name)
    srv.serve_forever()


# ─────────────────────────────────────────────
# FUSE layer
# ─────────────────────────────────────────────
class DFSFuse(Operations):
    """
    Translates Linux VFS syscalls into cluster-wide P2P operations.
    Files are buffered in RAM during an open→write→release cycle;
    the actual network I/O happens only in release() once the writer
    has closed the file handle.
    """

    def __init__(self, node: DFSNode):
        self.node       = node
        self.buffers    = {}          # path → bytearray  (in-flight writes)
        self._fh_ctr    = 1000
        self._fh_lock   = threading.Lock()

    # ── private helpers ──────────────────────
    def _fname(self, path: str) -> str:
        return path.lstrip('/')

    def _next_fh(self) -> int:
        with self._fh_lock:
            self._fh_ctr += 1
            return self._fh_ctr

    def _read_full(self, filename: str) -> bytes:
        """
        Retrieve complete file contents from whichever alive replica
        responds first.  Falls back gracefully if the first candidate
        is dead or missing the chunk.
        """
        info = self.node.meta.get(filename)
        if info is None:
            return b''
        candidates = (info.get('replicas')
                      or self.node.replicas_for(filename))
        for n in candidates:
            if not self.node.alive.get(n, False):
                continue
            try:
                if n == self.node.node_id:
                    raw = self.node.fetch_chunk(filename)
                else:
                    raw = self.node.proxy(n).fetch_chunk(filename)
                if raw is not None:
                    return base64.b64decode(raw)
            except Exception:
                continue
        return b''

    def _acquire_distributed_lock(self, filename: str,
                                   targets: list) -> bool:
        """
        Two-phase: acquire on every target, roll back all if any refuses.
        Retries WRITE_RETRY times with linear back-off.
        """
        requester = self.node.node_id
        for attempt in range(WRITE_RETRY):
            granted = []
            ok      = True
            for n in targets:
                try:
                    result = (
                        self.node.acquire_lock(filename, requester)
                        if n == self.node.node_id
                        else self.node.proxy(n).acquire_lock(
                            filename, requester))
                except Exception:
                    result = False
                if result:
                    granted.append(n)
                else:
                    ok = False
                    break
            if ok:
                return True
            # roll back partial grants
            for n in granted:
                try:
                    (self.node.release_lock(filename, requester)
                     if n == self.node.node_id
                     else self.node.proxy(n).release_lock(
                         filename, requester))
                except Exception:
                    pass
            time.sleep(0.2 * (attempt + 1))
        return False

    def _release_distributed_lock(self, filename: str, targets: list):
        requester = self.node.node_id
        for n in targets:
            try:
                (self.node.release_lock(filename, requester)
                 if n == self.node.node_id
                 else self.node.proxy(n).release_lock(
                     filename, requester))
            except Exception:
                pass

    # ── FUSE syscall implementations ─────────
    def getattr(self, path: str, fh=None) -> dict:
        now = time.time()
        uid = os.getuid()
        gid = os.getgid()
        if path == '/':
            return dict(
                st_mode=(statmod.S_IFDIR | 0o755), st_nlink=2,
                st_size=0, st_ctime=now, st_mtime=now, st_atime=now,
                st_uid=uid, st_gid=gid)
        filename = self._fname(path)
        info = self.node.meta.get(filename)
        if info is None and path not in self.buffers:
            raise FuseOSError(errno.ENOENT)
        size  = info['size']  if info else len(self.buffers.get(path, b''))
        mtime = info['mtime'] if info else now
        return dict(
            st_mode=(statmod.S_IFREG | 0o644), st_nlink=1,
            st_size=size, st_ctime=mtime, st_mtime=mtime, st_atime=mtime,
            st_uid=uid, st_gid=gid)

    def readdir(self, path: str, fh) -> list:
        names = list(self.node.meta.keys())
        return ['.', '..'] + [f for f in names if '/' not in f]

    def create(self, path: str, mode: int, fi=None) -> int:
        self.buffers[path] = bytearray()
        return self._next_fh()

    def open(self, path: str, flags: int) -> int:
        if path not in self.buffers:
            self.buffers[path] = bytearray(
                self._read_full(self._fname(path)))
        return self._next_fh()

    def read(self, path: str, size: int, offset: int, fh: int) -> bytes:
        buf = self.buffers.get(path)
        if buf is None:
            buf = bytearray(self._read_full(self._fname(path)))
            self.buffers[path] = buf
        return bytes(buf[offset: offset + size])

    def write(self, path: str, data: bytes,
              offset: int, fh: int) -> int:
        buf = self.buffers.setdefault(path, bytearray())
        end = offset + len(data)
        if len(buf) < end:
            buf.extend(b'\x00' * (end - len(buf)))
        buf[offset:end] = data
        return len(data)

    def truncate(self, path: str, length: int, fh=None):
        buf = self.buffers.setdefault(
            path,
            bytearray(self._read_full(self._fname(path))))
        if length < len(buf):
            del buf[length:]
        else:
            buf.extend(b'\x00' * (length - len(buf)))

    def release(self, path: str, fh: int) -> int:
        """
        Called when the last file handle to a path is closed.
        This is where the actual distributed write takes place:
          1. Determine replica targets via rendezvous hashing.
          2. Acquire a distributed write lock on all targets.
          3. Concurrently stream the buffer to every target replica.
          4. Broadcast updated metadata to the whole cluster.
          5. Release locks and discard the in-RAM buffer.
        """
        if path not in self.buffers:
            return 0

        filename = self._fname(path)
        data     = bytes(self.buffers[path])
        targets  = self.node.replicas_for(filename)

        if not targets:
            raise FuseOSError(errno.EIO)

        if not self._acquire_distributed_lock(filename, targets):
            raise FuseOSError(errno.EAGAIN)

        try:
            old     = self.node.meta.get(filename)
            version = (old['version'] + 1) if old else 1
            b64     = base64.b64encode(data).decode()
            errors  = []

            def _push(n):
                try:
                    if n == self.node.node_id:
                        self.node.store_chunk(filename, b64, version)
                    else:
                        self.node.proxy(n).store_chunk(
                            filename, b64, version)
                except Exception as exc:
                    errors.append((n, exc))

            threads = [threading.Thread(target=_push, args=(n,),
                                        daemon=True)
                       for n in targets]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            if len(errors) == len(targets):
                # every replica rejected the write
                raise FuseOSError(errno.EIO)

            info = {
                'size':     len(data),
                'version':  version,
                'mtime':    time.time(),
                'replicas': targets,
            }
            self.node.announce_meta(filename, info)

        finally:
            self._release_distributed_lock(filename, targets)
            self.buffers.pop(path, None)

        return 0

    def unlink(self, path: str) -> int:
        """
        Delete a file cluster-wide.
        Calls delete_chunk on EVERY node (not just replicas) to
        guarantee no orphaned bytes or stale metadata remain anywhere.
        """
        filename = self._fname(path)
        if filename not in self.node.meta:
            raise FuseOSError(errno.ENOENT)
        for n in self.node.all_nodes:
            try:
                (self.node.delete_chunk(filename)
                 if n == self.node.node_id
                 else self.node.proxy(n).delete_chunk(filename))
            except Exception:
                pass
        return 0

    def rename(self, old: str, new: str):
        old_name = self._fname(old)
        data     = self._read_full(old_name)
        self.buffers[new] = bytearray(data)
        self.release(new, 0)
        self.unlink(old)

    def statfs(self, path: str) -> dict:
        """
        Report exactly USABLE_BYTES (30 GB) total capacity to the OS.
        Free space is derived from actual metadata so df(1) stays accurate.
        """
        with self.node.meta_lock:
            used = sum(info['size'] for info in self.node.meta.values())
        free   = max(USABLE_BYTES - used, 0)
        blocks = USABLE_BYTES // BLOCK_SIZE
        bfree  = free         // BLOCK_SIZE
        return dict(
            f_bsize=BLOCK_SIZE, f_frsize=BLOCK_SIZE,
            f_blocks=blocks,    f_bfree=bfree,  f_bavail=bfree,
            f_files=len(self.node.meta) + 10,
            f_ffree=1_000_000,  f_namemax=255)

    # ── no-op stubs required by FUSE ─────────
    def chmod(self, path, mode):          return 0
    def chown(self, path, uid, gid):      return 0
    def utimens(self, path, times=None):  return 0
    def flush(self, path, fh):            return 0
    def fsync(self, path, fdatasync, fh): return 0


# ─────────────────────────────────────────────
# CLI entry-point
# ─────────────────────────────────────────────
def _parse_peers(s: str) -> dict:
    peers = {}
    for entry in s.split(','):
        nid, addr = entry.strip().split('=')
        peers[nid.strip()] = addr.strip()
    return peers


def main():
    ap = argparse.ArgumentParser(
        description='P2P Distributed File System — FUSE + XML-RPC')
    ap.add_argument('--id',       required=True,
                    help="This node's unique id, e.g. node1")
    ap.add_argument('--port',     required=True, type=int,
                    help='XML-RPC listen port, e.g. 9001')
    ap.add_argument('--peers',    required=True,
                    help='node1=ip1:port1,node2=ip2:port2,... (include self)')
    ap.add_argument('--mount',    required=True,
                    help='FUSE mountpoint, e.g. /mount/shared')
    ap.add_argument('--data-dir', required=True,
                    help='Local directory for chunk files + metadata')
    args = ap.parse_args()

    peers = _parse_peers(args.peers)
    if args.id not in peers:
        sys.exit(f"ERROR: --id '{args.id}' not found in --peers list.")

    node = DFSNode(args.id, peers, args.data_dir)

    threading.Thread(
        target=_serve_rpc, args=(node, args.port),
        daemon=True, name='rpc-server').start()

    threading.Thread(
        target=node.gossip_loop,
        daemon=True, name='gossip').start()

    os.makedirs(args.mount, exist_ok=True)

    print(f"[{args.id}] XML-RPC  : 0.0.0.0:{args.port}")
    print(f"[{args.id}] Mount    : {args.mount}  ({USABLE_GB} GB usable)")
    print(f"[{args.id}] Data dir : {args.data_dir}")
    print(f"[{args.id}] Peers    : {list(peers.keys())}")
    print(f"[{args.id}] Meta     : {len(node.meta)} file(s) restored from disk")
    print(f"[{args.id}] Ready.")

    FUSE(
        DFSFuse(node),
        args.mount,
        foreground=True,
        allow_other=True,
        nothreads=False,
        big_writes=True,
    )


if __name__ == '__main__':
    main()