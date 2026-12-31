import argparse
import base64
import hashlib
import hmac
import io
import json
import math
import os
import secrets
import uuid

from pathlib import Path

import requests
from flask import Flask, request, jsonify, send_file
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Configuration
BASE_URL = "https://127.0.0.1:5000"
CHUNK_SIZE = 1024 * 1024  # 1 MB
STORAGE = Path("storage")


def encode(data):
    return base64.b64encode(data).decode("utf-8")


def decode(data):
    return base64.b64decode(data)


def read_json(filename):
    with open(filename, "r", encoding="utf-8") as file:
        return json.load(file)


def generate_keys():
    """Generate separate client and server key files."""

    aes_key = AESGCM.generate_key(bit_length=256)
    hmac_key = secrets.token_bytes(32)
    token = secrets.token_urlsafe(32)

    client_keys = {
        "aes_key": encode(aes_key),
        "hmac_key": encode(hmac_key),
        "token": token
    }

    server_keys = {
        "hmac_key": encode(hmac_key),
        "token": token
    }

    Path("client_keys.json").write_text(
        json.dumps(client_keys, indent=4)
    )

    Path("server_keys.json").write_text(
        json.dumps(server_keys, indent=4)
    )

    os.chmod("client_keys.json", 0o600)
    os.chmod("server_keys.json", 0o600)

    print("Encryption keys generated successfully.")
    print("Created client_keys.json")
    print("Created server_keys.json")
    print("Keep these key files private.")


def check_transfer_id(transfer_id):
    try:
        return str(uuid.UUID(transfer_id)) == transfer_id
    except ValueError:
        return False


def create_server():
    """Create HTTPS file storage server."""

    keys = read_json("server_keys.json")
    hmac_key = decode(keys["hmac_key"])
    token = keys["token"]

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = CHUNK_SIZE + 128

    STORAGE.mkdir(exist_ok=True)

    def authorized():
        header = request.headers.get("Authorization", "")
        return secrets.compare_digest(
            header, "Bearer " + token
        )

    @app.route("/health", methods=["GET"])
    def health():
        if not authorized():
            return jsonify({"error": "Unauthorized"}), 401

        return jsonify({"status": "Server is running"})

    @app.route(
        "/upload/<transfer_id>/<int:index>/<int:total>",
        methods=["POST"]
    )
    def upload_chunk(transfer_id, index, total):

        if not authorized():
            return jsonify({"error": "Unauthorized"}), 401

        if not check_transfer_id(transfer_id):
            return jsonify({"error": "Invalid transfer ID"}), 400

        if total < 1 or total > 100000:
            return jsonify({"error": "Invalid chunk count"}), 400

        if index < 0 or index >= total:
            return jsonify({"error": "Invalid chunk index"}), 400

        blob = request.get_data(cache=False)

        if len(blob) < 28 or len(blob) > CHUNK_SIZE + 28:
            return jsonify({"error": "Invalid chunk size"}), 400

        supplied_mac = request.headers.get("X-Chunk-HMAC", "")

        expected_mac = hmac.new(
            hmac_key, blob, hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(
            supplied_mac, expected_mac
        ):
            return jsonify({"error": "Integrity check failed"}), 400

        folder = STORAGE / transfer_id
        folder.mkdir(exist_ok=True)

        manifest_path = folder / "manifest.json"

        if manifest_path.exists():
            manifest = json.loads(
                manifest_path.read_text()
            )

            if manifest["total_chunks"] != total:
                return jsonify({"error": "Chunk count mismatch"}), 400

        else:
            if index != 0:
                return jsonify({"error": "First chunk required"}), 400

            manifest = {"total_chunks": total}

            manifest_path.write_text(
                json.dumps(manifest, indent=4)
            )

        chunk_path = folder / f"chunk_{index:06d}.enc"

        if chunk_path.exists():
            return jsonify({"error": "Chunk already exists"}), 409

        chunk_path.write_bytes(blob)

        return jsonify({
            "message": "Encrypted chunk stored",
            "chunk": index + 1,
            "total": total
        })

    @app.route("/manifest/<transfer_id>", methods=["GET"])
    def get_manifest(transfer_id):

        if not authorized():
            return jsonify({"error": "Unauthorized"}), 401

        if not check_transfer_id(transfer_id):
            return jsonify({"error": "Invalid transfer ID"}), 400

        path = STORAGE / transfer_id / "manifest.json"

        if not path.exists():
            return jsonify({"error": "File not found"}), 404

        return jsonify(json.loads(path.read_text()))

    @app.route(
        "/download/<transfer_id>/<int:index>",
        methods=["GET"]
    )
    def download_chunk(transfer_id, index):

        if not authorized():
            return jsonify({"error": "Unauthorized"}), 401

        if not check_transfer_id(transfer_id):
            return jsonify({"error": "Invalid transfer ID"}), 400

        folder = STORAGE / transfer_id
        manifest_path = folder / "manifest.json"

        if not manifest_path.exists():
            return jsonify({"error": "File not found"}), 404

        manifest = json.loads(manifest_path.read_text())

        if index < 0 or index >= manifest["total_chunks"]:
            return jsonify({"error": "Invalid chunk"}), 400

        path = folder / f"chunk_{index:06d}.enc"

        if not path.exists():
            return jsonify({"error": "Chunk missing"}), 404

        blob = path.read_bytes()

        mac = hmac.new(
            hmac_key, blob, hashlib.sha256
        ).hexdigest()

        response = send_file(
            io.BytesIO(blob),
            mimetype="application/octet-stream"
        )

        response.headers["X-Chunk-HMAC"] = mac
        return response

    print("Secure HTTPS server running on port 5000")
    print("Press Ctrl+C to stop.")

    app.run(
        host="127.0.0.1",
        port=5000,
        ssl_context=("cert.pem", "key.pem")
    )


def client_headers(keys, blob):
    """Create authorization and HMAC headers."""

    mac = hmac.new(
        decode(keys["hmac_key"]),
        blob,
        hashlib.sha256
    ).hexdigest()

    return {
        "Authorization": "Bearer " + keys["token"],
        "X-Chunk-HMAC": mac,
        "Content-Type": "application/octet-stream"
    }


def upload_file(filename):
    """Encrypt and upload file in chunks."""

    path = Path(filename)

    if not path.is_file():
        print("File not found.")
        return

    if not Path("cert.pem").exists():
        print("TLS certificate not found.")
        return

    keys = read_json("client_keys.json")
    aes = AESGCM(decode(keys["aes_key"]))

    total_size = path.stat().st_size
    total_chunks = max(1, math.ceil(total_size / CHUNK_SIZE))

    transfer_id = str(uuid.uuid4())

    print("\nStarting secure file upload...")
    print("File:", path.name)
    print("Chunks:", total_chunks)

    try:
        with open(path, "rb") as file:

            for index in range(total_chunks):

                chunk = file.read(CHUNK_SIZE)

                # A fresh random nonce for every chunk
                nonce = secrets.token_bytes(12)

                # AES-256-GCM encryption
                encrypted = nonce + aes.encrypt(
                    nonce, chunk, None
                )

                headers = client_headers(keys, encrypted)

                url = (
                    f"{BASE_URL}/upload/"
                    f"{transfer_id}/{index}/{total_chunks}"
                )

                response = requests.post(
                    url,
                    data=encrypted,
                    headers=headers,
                    verify="cert.pem",
                    timeout=60
                )

                response.raise_for_status()

                print(
                    f"Uploaded chunk {index + 1}/{total_chunks}"
                )

        print("\nUpload completed successfully!")
        print("Transfer ID:", transfer_id)
        print("Save this ID for downloading.")

    except requests.RequestException as error:
        print("Upload failed:", error)


def download_file(transfer_id, output):
    """Verify and decrypt downloaded chunks."""

    if not check_transfer_id(transfer_id):
        print("Invalid transfer ID.")
        return

    keys = read_json("client_keys.json")
    aes = AESGCM(decode(keys["aes_key"]))

    headers = {
        "Authorization": "Bearer " + keys["token"]
    }

    try:
        manifest_url = f"{BASE_URL}/manifest/{transfer_id}"

        response = requests.get(
            manifest_url,
            headers=headers,
            verify="cert.pem",
            timeout=30
        )

        response.raise_for_status()

        total_chunks = response.json()["total_chunks"]

        output_path = Path(output)
        output_path.parent.mkdir(
            parents=True, exist_ok=True
        )

        temp_path = output_path.with_name(
            output_path.name + ".part"
        )

        print("\nStarting secure download...")

        try:
            with open(temp_path, "wb") as file:

                for index in range(total_chunks):

                    url = (
                        f"{BASE_URL}/download/"
                        f"{transfer_id}/{index}"
                    )

                    response = requests.get(
                        url,
                        headers=headers,
                        verify="cert.pem",
                        timeout=60
                    )

                    response.raise_for_status()

                    blob = response.content

                    expected_mac = hmac.new(
                        decode(keys["hmac_key"]),
                        blob,
                        hashlib.sha256
                    ).hexdigest()

                    supplied_mac = response.headers.get(
                        "X-Chunk-HMAC", ""
                    )

                    if not hmac.compare_digest(
                        supplied_mac, expected_mac
                    ):
                        raise ValueError(
                            "HMAC verification failed."
                        )

                    nonce = blob[:12]
                    ciphertext = blob[12:]

                    plaintext = aes.decrypt(
                        nonce, ciphertext, None
                    )

                    file.write(plaintext)

                    print(
                        f"Verified and downloaded "
                        f"{index + 1}/{total_chunks}"
                    )

            os.replace(temp_path, output_path)

        except Exception:
            temp_path.unlink(missing_ok=True)
            raise

        print("\nDownload completed successfully!")
        print("Saved file:", output_path)

    except (requests.RequestException, ValueError,
            KeyError, OSError) as error:
        print("Download failed:", error)


def main():
    parser = argparse.ArgumentParser(
        description="Encrypted File Transfer Application"
    )

    sub = parser.add_subparsers(
        dest="command", required=True
    )

    sub.add_parser("generate-keys")
    sub.add_parser("server")

    upload_parser = sub.add_parser("upload")
    upload_parser.add_argument("file")

    download_parser = sub.add_parser("download")
    download_parser.add_argument("transfer_id")
    download_parser.add_argument("output")

    args = parser.parse_args()

    if args.command == "generate-keys":
        generate_keys()

    elif args.command == "server":
        create_server()

    elif args.command == "upload":
        upload_file(args.file)

    elif args.command == "download":
        download_file(args.transfer_id, args.output)


if __name__ == "__main__":
    main()
