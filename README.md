# Encryption and Decryption Hub

## Overview
This project is an interactive Encryption and Decryption Tool developed for the Information Technology course. The application provides a Graphical User Interface (GUI) that allows users to transform readable plaintext into a secure, unreadable ciphertext format, and reliably restore it back to its original form. 

## Features
* **Multiple Cryptographic Algorithms:**
  * **Caesar Cipher:** A fundamental shift-based encryption requiring an integer key[cite: 1].
  * **Atbash Cipher:** A monoalphabetic substitution cipher that reverses the alphabet.
  * **Vigenère Cipher:** A polyalphabetic cipher utilizing a keyword to determine shift amounts.
  * **XOR Cipher:** A logical bitwise operation comparing characters against an integer key.
* **Real-time Verification:** The system features an automated verification layer that instantly decrypts the generated ciphertext to ensure the output perfectly matches the original input[cite: 1].
* **Graphical User Interface (GUI):** A clean, user-friendly desktop interface built with Python's `tkinter` library.
* **Standalone Executable:** Compiled into a single `.exe` file for easy demonstration without requiring a Python environment.

## Requirements
* **Python 3.x** (If running from source)
* **Tkinter** (Included in standard Python installations)

## Acknowledgments
The core logic, cryptographic algorithms, and overall system design of this project were independently developed and implemented by the author. An AI language model (Google Gemini) was occasionally consulted strictly for minor syntax referencing, `tkinter` GUI layout formatting, and proofreading the documentation. A part of final code was written, tested, and verified by the author.

## Project Structure
```text
encryption-tool-project/
├── encryption_tool.py       # Main Python source code containing logic and GUI
├── dist/
│   └── encryption_tool.exe  # Compiled standalone executable
├── Report.docx              # Academic project report (3-5 pages)
└── README.md                # Project documentation

How to Use
Option 1: Running the Executable (Recommended for Demonstration)
Navigate to the dist folder.

Double-click encryption_tool.exe.

Select your desired cipher method and operation (Encrypt/Decrypt).

Enter your text and the required key, then click PROCESS TEXT.

Option 2: Running from Source
Clone or download this repository.

Open your terminal or command prompt in the project directory.

Run the following command:

python encryption_tool.py


Author
Arda Ulaca
Student, Information Technology Course
Instructor: Lorik Limani

