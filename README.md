Encrypted File Transfer & Secure File Storage

Project Information

- Project Title: Encrypted File Transfer & Secure File Storage
- Technology: Python
- Operating System: Ubuntu Linux
- Framework: Flask
- Security: AES Encryption, HTTPS/TLS, SHA-256 Integrity Verification

1. Project Overview

This project implements a secure file transfer system that allows users to upload and download files between a client and server.

Files are encrypted before storage to protect their contents. HTTPS/TLS is used to secure communication between the client and server.

The project also supports chunk-based file transfer and file integrity verification.

2. Project Objectives

- Securely upload and download files.
- Protect files using AES encryption.
- Establish secure HTTPS communication using TLS.
- Verify file integrity using cryptographic hashes.
- Store files in encrypted format.
- Understand secure file storage and transfer concepts.

3. Technologies Used

- Python 3
- Flask
- OpenSSL
- AES Encryption
- HTTPS/TLS
- SHA-256
- Ubuntu Linux

4. Project Structure

encrypted-file-transfer/
│
├── app.py
├── README.md
├── requirements.txt
├── .gitignore
└── screenshots/

5. Installation and Setup

Step 1: Create Virtual Environment

python3 -m venv venv

Step 2: Activate Virtual Environment

source venv/bin/activate

Step 3: Install Dependencies

pip install -r requirements.txt

6. Generate TLS Certificate

Generate a self-signed certificate for local testing:

openssl req -x509 -newkey rsa:2048 \
-keyout key.pem \
-out cert.pem \
-days 365 -nodes \
-subj "/CN=localhost" \
-addext "subjectAltName=IP:127.0.0.1,DNS:localhost"

Keep the private key secure.

7. Run the Project

Start the server:

python3 app.py server

The local HTTPS server runs at:

https://127.0.0.1:5000

Keep the server running while transferring files.

8. File Upload

Create a sample file:

echo "Hello, this is my secure file transfer project." > sample.txt

Upload the file:

python3 app.py upload sample.txt

The application encrypts and transfers the file in chunks.

9. File Download

Use the Transfer ID displayed after successful upload:

python3 app.py download "YOUR_TRANSFER_ID"

The downloaded file is saved in the downloads directory.

10. File Integrity Verification

Compare the original and downloaded files:

sha256sum sample.txt downloads/received.txt

Matching SHA-256 hashes indicate that both files have identical contents.

11. Security Features

- AES Encryption: Protects stored file contents.
- HTTPS/TLS: Protects communication between client and server.
- SHA-256: Helps verify file integrity.
- Chunk-based Transfer: Transfers files in smaller parts.
- Secure Storage: Stores uploaded files in encrypted form.

12. Screenshots

The screenshots folder contains evidence of:

1. TLS certificate generation.
2. HTTPS server running.
3. Successful file upload.
4. Successful file download.
5. File integrity verification.
6. Encrypted file storage.

13. Learning Outcomes

Through this project, I learned:

- Python-based secure file transfer.
- AES encryption concepts.
- TLS certificate generation using OpenSSL.
- HTTPS server configuration.
- File upload and download operations.
- Cryptographic hash verification.
- Secure file storage practices.

14. Conclusion

The Encrypted File Transfer & Secure File Storage project demonstrates how encryption, HTTPS/TLS communication, and integrity verification can be used to improve file-transfer security.

This project was developed as part of the SyntexHub Cyber Security Internship.
