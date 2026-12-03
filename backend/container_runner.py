"""Host-side launcher for the isolated PDF worker. Excluded from the parser image."""
import json
import shutil
import subprocess
import tempfile
import threading
import uuid

from backend.security_engine.validation import read_pdf_bytes


def run_container(path, rules, timeout, memory, max_reply, error):
    docker = shutil.which("docker")
    if not docker:
        raise error("Parser confinement unavailable")
    name = "pdfguard-" + uuid.uuid4().hex
    command = [docker, "run", "--rm", "--pull=never", "--name", name, "--network=none",
               "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
               "--pids-limit=16", "--cpus=1", "--memory", f"{memory}m", "--memory-swap",
               f"{memory}m", "--log-driver=none", "--user=65534:65534", "-i", "pdfguard-parser:local"]
    with tempfile.TemporaryFile() as source:
        source.write(json.dumps(rules).encode("ascii") + b"\n")
        source.write(read_pdf_bytes(path))
        source.seek(0)
        with subprocess.Popen(command, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
            reply = bytearray()

            def read_reply():
                reply.extend(child.stdout.read(max_reply + 1))
                if len(reply) > max_reply:
                    child.kill()

            reader = threading.Thread(target=read_reply, daemon=True)
            reader.start()
            try:
                child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                child.kill()
                try:
                    subprocess.run([docker, "rm", "-f", name], timeout=5, capture_output=True)
                finally:
                    child.wait()
                raise error("PDF analysis timed out") from None
            finally:
                reader.join(timeout=3)
            if len(reply) > max_reply:
                subprocess.run([docker, "rm", "-f", name], timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                raise error("PDF analysis failed")
            if child.returncode in (3, 125, 126, 127):
                raise error("Parser confinement unavailable")
            if child.returncode == 137:
                raise error("PDF analysis memory limit exceeded")
            if child.returncode or reader.is_alive() or len(reply) > max_reply:
                raise error("PDF analysis failed")
            try:
                result = json.loads(reply)
            except (ValueError, RecursionError):
                raise error("PDF analysis failed") from None
            if not isinstance(result, dict):
                raise error("PDF analysis failed")
            return result
