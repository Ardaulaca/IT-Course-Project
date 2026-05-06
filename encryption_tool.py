import tkinter as tk
from tkinter import messagebox, filedialog
import base64
from datetime import datetime
import os
import re

def process_text(text, key, mode):
    result = ""
    if mode == 'decrypt':
        key = -key
    for char in text:
        if char.isalpha():
            ascii_offset = 65 if char.isupper() else 97
            shifted_char = chr((ord(char) - ascii_offset + key) % 26 + ascii_offset)
            result += shifted_char
        else:
            result += char
    return result

def atbash_cipher(text):
    result = ""
    for char in text:
        if char.isalpha():
            if char.isupper():
                result += chr(155 - ord(char))
            else:
                result += chr(219 - ord(char))
        else:
            result += char
    return result

def vigenere_cipher(text, key_word, mode):
    result = ""
    key_word = key_word.lower()
    key_index = 0
    key_length = len(key_word)
    if key_length == 0: return text

    for char in text:
        if char.isalpha():
            shift = ord(key_word[key_index]) - 97
            if mode == 'decrypt':
                shift = -shift
            ascii_offset = 65 if char.isupper() else 97
            shifted_char = chr((ord(char) - ascii_offset + shift) % 26 + ascii_offset)
            result += shifted_char
            key_index = (key_index + 1) % key_length
        else:
            result += char
    return result

def xor_cipher(text, key):
    result = ""
    for char in text:
        result += chr(ord(char) ^ key)
    return result

def base64_process(text, mode):
    try:
        if mode == 'encrypt': 
            return base64.b64encode(text.encode('utf-8')).decode('utf-8')
        else: 
            return base64.b64decode(text.encode('utf-8')).decode('utf-8')
    except Exception:
        return "ERROR: Invalid Base64 input."

ENGLISH_FREQS = {
    'a': 0.08167, 'b': 0.01492, 'c': 0.02782, 'd': 0.04253, 'e': 0.12702,
    'f': 0.02228, 'g': 0.02015, 'h': 0.06094, 'i': 0.06966, 'j': 0.00153,
    'k': 0.00772, 'l': 0.04025, 'm': 0.02406, 'n': 0.06749, 'o': 0.07507,
    'p': 0.01929, 'q': 0.00095, 'r': 0.05987, 's': 0.06327, 't': 0.09056,
    'u': 0.02758, 'v': 0.00978, 'w': 0.02360, 'x': 0.00150, 'y': 0.01974,
    'z': 0.00074
}

FALLBACK_WORDS = {
    "that", "have", "with", "this", "from", "they", "will", "would", 
    "there", "their", "what", "about", "which", "when", "make", 
    "like", "time", "just", "know", "take", "people", "into", "year", 
    "your", "good", "some", "could", "them", "other", "than", "then", 
    "look", "only", "come", "over", "think", "also", "back", "after", 
    "work", "first", "well", "even", "want", "because", "these", "give", 
    "most", "fruit", "loops", "confidential", "database", "access", 
    "network", "communication", "mandibular", "premolar", "labial", 
    "lingual", "aspect"
}

def load_dictionary():
    word_set = set(FALLBACK_WORDS)
    if os.path.exists("words.txt"):
        try:
            with open("words.txt", "r", encoding="utf-8") as f:
                for line in f:
                    word = line.strip().lower()
                    if word:
                        word_set.add(word)
        except Exception:
            pass
    return word_set

VALID_WORDS = load_dictionary()

def score_text(text):
    if not text:
        return 0

    unprintable = 0
    alpha_count = 0
    weird_chars = 0

    for c in text:
        if ord(c) < 32 and c not in '\n\r\t':
            unprintable += 1
        elif ord(c) == 127:
            unprintable += 1
        elif c.isalpha():
            alpha_count += 1
        elif c.isspace():
            pass
        elif c not in '.,!?\'"-:()':
            weird_chars += 1

    if unprintable > 0 or weird_chars > (len(text) * 0.1):
        return 0

    if alpha_count < (len(text) * 0.5):
        return 0

    words = re.findall(r'\b[a-z]+\b', text.lower())
    dictionary_bonus = 0

    for w in words:
        if w in VALID_WORDS:
            if len(w) >= 4:
                dictionary_bonus += 1000
            elif len(w) == 3:
                dictionary_bonus += 10

    freq_score = 0
    for char in text:
        char_lower = char.lower()
        if char_lower in ENGLISH_FREQS:
            freq_score += ENGLISH_FREQS[char_lower]

    avg_freq_score = freq_score / len(text)
    return avg_freq_score + dictionary_bonus

def analyze_single_chunk(ciphertext):
    best_score = 0
    best_result = ""
    
    try:
        if len(ciphertext) % 4 == 0 or ciphertext.endswith('='):
            b64_res = base64.b64decode(ciphertext.encode('utf-8')).decode('utf-8')
            score = score_text(b64_res)
            if score > 0:
                score += 0.05 
            if score > best_score:
                best_score = score
                best_result = f"[BASE64 DETECTED]\nDecoded Text: {b64_res}"
    except Exception:
        pass
    
    atbash_res = atbash_cipher(ciphertext)
    score = score_text(atbash_res)
    if score > best_score:
        best_score = score
        best_result = f"[ATBASH DETECTED]\nDecrypted Text: {atbash_res}"

    for key in range(1, 26):
        caesar_res = process_text(ciphertext, key, 'decrypt')
        score = score_text(caesar_res)
        if score > best_score:
            best_score = score
            best_result = f"[CAESAR DETECTED] - Key: {key}\nDecrypted Text: {caesar_res}"

    for key in range(1, 256):
        xor_res = xor_cipher(ciphertext, key)
        score = score_text(xor_res)
        if score > best_score:
            best_score = score
            best_result = f"[XOR DETECTED] - Key: {key}\nDecrypted Text: {xor_res}"
            
    if best_score <= 0:
        return "Detection Failed: Text is too short, non-English, or uses complex cipher."
    return best_result

def detect_cipher(ciphertext):
    chunks = re.split(r'\n|\s{3,}', ciphertext)
    valid_chunks = [c for c in chunks if c.strip()]
    
    if len(valid_chunks) <= 1:
        return analyze_single_chunk(ciphertext)
        
    final_results = []
    chunk_num = 1
    
    for chunk in valid_chunks:
        res = analyze_single_chunk(chunk.strip())
        final_results.append(f"--- Part {chunk_num} ---\n{res}")
        chunk_num += 1
        
    return "\n\n".join(final_results)

def run_app():
    root = tk.Tk()
    root.title("Encryption & Decryption Hub Pro")
    root.geometry("1000x820") 
    root.resizable(False, False)

    cipher_method = tk.StringVar(value="1")
    operation_mode = tk.StringVar(value="encrypt")
    
    main_frame = tk.Frame(root)
    main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    
    left_frame = tk.Frame(main_frame)
    left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    
    right_frame = tk.Frame(main_frame)
    right_frame.pack(side=tk.RIGHT, fill=tk.Y, padx=(10, 0))

    def add_log(message):
        time_str = datetime.now().strftime("%H:%M:%S")
        log_entry = f"[{time_str}] {message}\n"
        history_text.config(state=tk.NORMAL)
        history_text.insert(tk.END, log_entry)
        history_text.see(tk.END) 
        history_text.config(state=tk.DISABLED)

    def execute_logic(text, method, mode, key_str):
        result_text = ""
        verification_text = ""
        reverse_mode = 'decrypt' if mode == 'encrypt' else 'encrypt'
        method_name = ""

        if method == "1":
            method_name = "Caesar"
            if not key_str: raise ValueError("Caesar Cipher requires an integer key.")
            key = int(key_str)
            result_text = process_text(text, key, mode)
            verification_text = process_text(result_text, key, reverse_mode)
            
        elif method == "2":
            method_name = "Atbash"
            result_text = atbash_cipher(text)
            verification_text = atbash_cipher(result_text)
            
        elif method == "3":
            method_name = "Vigenere"
            if not key_str.isalpha(): raise ValueError("Vigenere Cipher requires a text key.")
            result_text = vigenere_cipher(text, key_str, mode)
            verification_text = vigenere_cipher(result_text, key_str, reverse_mode)
            
        elif method == "4":
            method_name = "XOR"
            if not key_str: raise ValueError("XOR Cipher requires an integer key.")
            key = int(key_str)
            result_text = xor_cipher(text, key)
            verification_text = xor_cipher(result_text, key)
            
        elif method == "5":
            method_name = "Auto-Detect"
            result_text = detect_cipher(text)
            verification_text = "N/A - Analysis tool."
            
        elif method == "6":
            method_name = "Base64"
            result_text = base64_process(text, mode)
            verification_text = base64_process(result_text, reverse_mode) if "ERROR" not in result_text else "N/A"

        return result_text, verification_text, method_name

    def perform_text_operation():
        text = text_input.get("1.0", tk.END).strip()
        if not text:
            messagebox.showwarning("Input Error", "Please enter some text to process.")
            return

        method = cipher_method.get()
        mode = operation_mode.get()
        key_str = key_input.get().strip()

        try:
            res, ver, m_name = execute_logic(text, method, mode, key_str)
            
            text_output.config(state=tk.NORMAL)
            text_output.delete("1.0", tk.END)
            text_output.insert(tk.END, res)
            text_output.config(state=tk.DISABLED)

            text_verification.config(state=tk.NORMAL)
            text_verification.delete("1.0", tk.END)
            text_verification.insert(tk.END, ver)
            text_verification.config(state=tk.DISABLED)
            
            preview = (text[:30] + '...') if len(text) > 30 else text
            preview = preview.replace("\n", " ")
            add_log(f"{m_name} {mode.capitalize()} | Input: '{preview}'")
            
        except ValueError as e:
            messagebox.showerror("Key Error", str(e))
            add_log(f"Error: Invalid Key Format")

    def perform_file_operation():
        file_path = filedialog.askopenfilename(title="Select File to Process", filetypes=[("Text Files", "*.txt")])
        if not file_path: return

        try:
            with open(file_path, 'r', encoding='utf-8') as file:
                file_content = file.read()
        except Exception as e:
            messagebox.showerror("File Error", f"Could not read file:\n{e}")
            return

        method = cipher_method.get()
        mode = operation_mode.get()
        key_str = key_input.get().strip()

        try:
            res, _, m_name = execute_logic(file_content, method, mode, key_str)
            if "ERROR" in res:
                messagebox.showerror("Process Error", res)
                return

            save_path = filedialog.asksaveasfilename(title="Save Processed File", defaultextension=".txt", filetypes=[("Text Files", "*.txt")])
            if not save_path: return

            with open(save_path, 'w', encoding='utf-8') as file:
                file.write(res)
                
            filename = os.path.basename(file_path)
            messagebox.showinfo("Success", f"File successfully processed and saved!\nMethod: {m_name}")
            add_log(f"{m_name} {mode.capitalize()} | File: '{filename}'")
            
        except ValueError as e:
            messagebox.showerror("Key Error", str(e))
            add_log(f"File Error: Invalid Key")

    tk.Label(left_frame, text="1. Select Cipher Method", font=("Arial", 11, "bold")).pack(pady=(10, 2))
    methods_frame = tk.Frame(left_frame)
    methods_frame.pack()
    tk.Radiobutton(methods_frame, text="Caesar", variable=cipher_method, value="1").grid(row=0, column=0, padx=2)
    tk.Radiobutton(methods_frame, text="Atbash", variable=cipher_method, value="2").grid(row=0, column=1, padx=2)
    tk.Radiobutton(methods_frame, text="Vigenere", variable=cipher_method, value="3").grid(row=0, column=2, padx=2)
    tk.Radiobutton(methods_frame, text="XOR", variable=cipher_method, value="4").grid(row=0, column=3, padx=2)
    tk.Radiobutton(methods_frame, text="Auto-Detect", variable=cipher_method, value="5").grid(row=0, column=4, padx=2)
    tk.Radiobutton(methods_frame, text="Base64", variable=cipher_method, value="6").grid(row=0, column=5, padx=2)

    tk.Label(left_frame, text="2. Select Operation (Ignored for Auto-Detect)", font=("Arial", 11, "bold")).pack(pady=(10, 2))
    modes_frame = tk.Frame(left_frame)
    modes_frame.pack()
    tk.Radiobutton(modes_frame, text="Encrypt/Encode", variable=operation_mode, value="encrypt").pack(side=tk.LEFT, padx=15)
    tk.Radiobutton(modes_frame, text="Decrypt/Decode", variable=operation_mode, value="decrypt").pack(side=tk.LEFT, padx=15)

    tk.Label(left_frame, text="3. Input Text", font=("Arial", 11, "bold")).pack(pady=(10, 2))
    text_input = tk.Text(left_frame, height=5, width=70)
    text_input.pack()

    tk.Label(left_frame, text="4. Key (Ignored for Atbash, Base64 & Auto-Detect)", font=("Arial", 11, "bold")).pack(pady=(10, 2))
    key_input = tk.Entry(left_frame, width=70)
    key_input.pack()

    btn_frame = tk.Frame(left_frame)
    btn_frame.pack(pady=15)
    tk.Button(btn_frame, text="PROCESS TEXT", font=("Arial", 11, "bold"), bg="#4CAF50", fg="white", width=18, command=perform_text_operation).pack(side=tk.LEFT, padx=10)
    tk.Button(btn_frame, text="PROCESS FILE", font=("Arial", 11, "bold"), bg="#2196F3", fg="white", width=18, command=perform_file_operation).pack(side=tk.LEFT, padx=10)

    tk.Label(left_frame, text="Process Result", font=("Arial", 11, "bold"), fg="blue").pack(pady=(2, 2))
    text_output = tk.Text(left_frame, height=5, width=70, state=tk.DISABLED, bg="#e6f2ff")
    text_output.pack()

    tk.Label(left_frame, text="Verification (Reverse Operation Result)", font=("Arial", 11, "bold"), fg="green").pack(pady=(10, 2))
    text_verification = tk.Text(left_frame, height=5, width=70, state=tk.DISABLED, bg="#e6ffe6")
    text_verification.pack()

    tk.Label(right_frame, text="Session Log", font=("Arial", 11, "bold")).pack(pady=(10, 2))
    
    scrollbar = tk.Scrollbar(right_frame)
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
    
    history_text = tk.Text(right_frame, height=40, width=50, state=tk.DISABLED, bg="#333333", fg="#00FF00", font=("Consolas", 9), yscrollcommand=scrollbar.set)
    history_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    scrollbar.config(command=history_text.yview)

    add_log("System Initialized.")
    add_log("Ready for operations.")

    root.mainloop()

if __name__ == "__main__":
    run_app()